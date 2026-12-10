//! SnmpSession (← session.py)

use std::sync::Arc;
use std::time::Duration;

use crate::codec::pdu::{Pdu, PduKind};
use crate::error::Error;
use crate::mib::MibBundle;
use crate::security::SecurityModel;
use crate::time::Rng;
use crate::transport::dispatcher::RequestDispatcher;
use crate::transport::udp::{UdpClient, UdpTransport};
use crate::types::varbind::VarBind;

/// Wire configuration shared by the session constructors.
#[derive(Clone)]
pub struct SessionConfig {
    /// Remote host.
    pub host: String,
    /// Remote UDP port.
    pub port: u16,
    /// The security model wrapping the session.
    pub security: Arc<SecurityModel>,
    /// Optional MIB bundle for symbolic translation and enrichment
    /// (← session.py:SnmpSession.bundle; Phase 6).
    pub bundle: Option<Arc<MibBundle>>,
    /// Per-attempt response timeout.
    pub timeout: Duration,
    /// Retries after the initial attempt.
    pub retries: u32,
    /// Request-id randomness source.
    pub rng: Arc<dyn Rng>,
    /// Skip the security model's `prepare` (USM discovery) during connect.
    /// Trap-capable v3 notifiers set it when a `local_engine` is present
    /// (notify/client.py:open skip_prepare); managers keep it false.
    pub skip_prepare: bool,
}

/// An open SNMP session: security model + transport + dispatcher
/// (← session.py:SnmpSession; §5.5).
///
/// Concurrent callers share the `RequestDispatcher` via its dual-key
/// (`request_id` + `msg_id`) leader-follower demultiplexer; `request_lock` is
/// retained only for one-time lazy USM discovery serialization.
pub struct SnmpSession {
    /// The optional MIB bundle for symbolic translation and enrichment
    /// (← session.py:SnmpSession.bundle; §5.5).
    pub bundle: Option<Arc<MibBundle>>,
    /// The security model (shared with the dispatcher; §5.4 ownership).
    pub security: Arc<SecurityModel>,
    /// The underlying transport.
    pub client: Arc<dyn UdpTransport>,
    /// The request dispatcher.
    pub dispatcher: RequestDispatcher,
    /// Serializes one-time lazy USM discovery probes.
    pub request_lock: tokio::sync::Mutex<()>,
}

impl SnmpSession {
    /// Connects: opens the transport, then lets the security model prepare
    /// (community: no-op).
    pub async fn connect(config: SessionConfig) -> Result<Self, Error> {
        let client: Arc<dyn UdpTransport> = Arc::new(UdpClient::new(config.host, config.port));
        let dispatcher = RequestDispatcher::new(
            Arc::clone(&client),
            Arc::clone(&config.security),
            config.timeout,
            config.retries,
            Arc::clone(&config.rng),
        )?;
        client.open().await.map_err(Error::Transport)?;
        if !config.skip_prepare {
            config.security.prepare(&dispatcher).await?;
        }
        Ok(Self {
            bundle: config.bundle,
            security: config.security,
            client,
            dispatcher,
            request_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Builds a session over a caller-supplied transport (test seam; the
    /// transport is not opened here).
    pub fn from_parts(
        security: Arc<SecurityModel>,
        client: Arc<dyn UdpTransport>,
        dispatcher: RequestDispatcher,
        bundle: Option<Arc<MibBundle>>,
    ) -> Self {
        Self {
            bundle,
            security,
            client,
            dispatcher,
            request_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Exchanges a single request, retrying exactly once on adopted engine
    /// recovery (client.py:150–169, notify/client.py:307–322; §5.4). Shared by
    /// `Manager` and `Notifier::send_inform`.
    pub async fn exchange_with_recovery(
        &self,
        kind: PduKind,
        varbinds: Vec<VarBind>,
        error_status: i32,
        error_index: i32,
    ) -> Result<Pdu, Error> {
        match self
            .dispatcher
            .send_pdu(kind, varbinds.clone(), error_status, error_index)
            .await
        {
            Ok(pdu) => Ok(pdu),
            Err(Error::EngineRecovery(_)) => {
                // The dispatcher already consumed the recovery report (it is
                // carried in the error); the model adopted the peer's state,
                // so retry exactly once. A second REPORT on the retry
                // propagates — one retry, no loop.
                match self
                    .dispatcher
                    .send_pdu(kind, varbinds, error_status, error_index)
                    .await
                {
                    Ok(pdu) => Ok(pdu),
                    Err(Error::EngineRecovery(report)) => {
                        // Clear any residual flag so a later stray datagram
                        // cannot trigger a spurious recovery (client.py:165–169).
                        let _ = self.security.take_recovery();
                        Err(Error::EngineRecovery(report))
                    }
                    Err(other) => Err(other),
                }
            }
            Err(timeout @ Error::Timeout { .. }) => {
                // Risk #14: a REPORT adopted just before the deadline expired
                // must still retry once rather than mis-report a timeout.
                if self.security.take_recovery().is_none() {
                    return Err(timeout);
                }
                self.dispatcher
                    .send_pdu(kind, varbinds, error_status, error_index)
                    .await
            }
            Err(other) => Err(other),
        }
    }
}
