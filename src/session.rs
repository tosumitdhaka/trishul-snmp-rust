//! SnmpSession — open SNMP transport, security model, and dispatcher.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::codec::message::SnmpVersion;
use crate::codec::pdu::{Pdu, PduKind, response_error_status};
use crate::error::{Error, ProtocolError, TransportError};
#[cfg(feature = "mib")]
use crate::mib::MibBundle;
use crate::security::SecurityModel;
use crate::target::Target;
use crate::time::Rng;
use crate::transport::dispatcher::{RequestDispatcher, RetryPolicy};
use crate::transport::shared::SharedUdpTransport;
use crate::transport::udp::{UdpClient, UdpTransport};
use crate::types::oid::Oid;
use crate::types::varbind::{Response, VarBind};

/// Wire configuration shared by session constructors.
#[derive(Clone)]
pub(crate) struct SessionConfig {
    pub host: String,
    pub port: u16,
    pub security: Arc<SecurityModel>,
    #[cfg(feature = "mib")]
    pub bundle: Option<MibBundle>,
    pub timeout: Duration,
    pub retries: u32,
    pub retry_policy: RetryPolicy,
    pub rng: Arc<dyn Rng>,
    pub skip_prepare: bool,
}

async fn resolve_matching_peer(
    host: &str,
    port: u16,
    local_addr: SocketAddr,
) -> Result<SocketAddr, Error> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| Error::Transport(TransportError::io(e)))?
        .collect();
    if addrs.is_empty() {
        return Err(Error::Transport(TransportError::io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("Unable to resolve UDP target {host}:{port}"),
        ))));
    }
    addrs
        .into_iter()
        .find(|addr| addr.is_ipv4() == local_addr.is_ipv4())
        .ok_or_else(|| {
            Error::Transport(TransportError::io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Resolved addresses for {host}:{port} do not match SharedUdpTransport family ({local_addr})"
                ),
            )))
        })
}

/// An open SNMP session: security model + transport + dispatcher.
///
/// Concurrent callers share the `RequestDispatcher` via its dual-key
/// (`request_id` + `msg_id`) leader-follower demultiplexer; `request_lock` is
/// retained only for one-time lazy USM discovery serialization.
pub struct SnmpSession {
    #[cfg(feature = "mib")]
    pub(crate) bundle: Option<MibBundle>,
    pub(crate) security: Arc<SecurityModel>,
    #[allow(dead_code)]
    pub(crate) client: Arc<dyn UdpTransport>,
    pub(crate) dispatcher: RequestDispatcher,
    #[allow(dead_code)]
    pub(crate) request_lock: tokio::sync::Mutex<()>,
}

impl SnmpSession {
    /// Connects a community-based (v1/v2c) session.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn connect_community(
        host: String,
        port: u16,
        community: String,
        timeout: Duration,
        retries: u32,
        retry_policy: RetryPolicy,
        rng: Arc<dyn Rng>,
        version: crate::security::community::CommunityVersion,
    ) -> Result<Self, Error> {
        let security = Arc::new(SecurityModel::Community(
            crate::security::community::CommunityModel::new(
                community.into_bytes(),
                version.into(),
            )?,
        ));
        Self::connect(SessionConfig {
            host,
            port,
            security,
            #[cfg(feature = "mib")]
            bundle: None,
            timeout,
            retries,
            retry_policy,
            rng,
            skip_prepare: false,
        })
        .await
    }

    /// Connects a community-based (v1/v2c) session over a [`SharedUdpTransport`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn connect_community_shared(
        host: String,
        port: u16,
        community: String,
        timeout: Duration,
        retries: u32,
        retry_policy: RetryPolicy,
        rng: Arc<dyn Rng>,
        version: crate::security::community::CommunityVersion,
        shared: &Arc<SharedUdpTransport>,
    ) -> Result<Self, Error> {
        let security = Arc::new(SecurityModel::Community(
            crate::security::community::CommunityModel::new(
                community.into_bytes(),
                version.into(),
            )?,
        ));
        Self::connect_shared(
            SessionConfig {
                host,
                port,
                security,
                #[cfg(feature = "mib")]
                bundle: None,
                timeout,
                retries,
                retry_policy,
                rng,
                skip_prepare: false,
            },
            shared,
        )
        .await
    }

    #[cfg(feature = "v3")]
    fn build_v3_security(config: &crate::security::usm::V3Config) -> Arc<SecurityModel> {
        let mut model = crate::security::usm::UsmModel::new(
            config.user.clone(),
            config.context_name.clone(),
            config.local_engine.clone(),
            Arc::clone(&config.clock),
            Arc::clone(&config.rng),
        );
        if let Some(ref key_cache) = config.key_cache {
            model = model.with_key_cache(key_cache.clone());
        }
        if let Some(ref context_engine_id) = config.context_engine_id {
            model = model.with_context_engine_id(context_engine_id.clone());
        }
        if let Some(ref engine_cache) = config.engine_cache {
            model =
                model.with_engine_cache(Arc::clone(engine_cache), config.host.clone(), config.port);
        }
        Arc::new(SecurityModel::Usm(Box::new(model)))
    }

    /// Connects an SNMPv3 USM session.
    #[cfg(feature = "v3")]
    pub(crate) async fn connect_v3(
        config: crate::security::usm::V3Config,
        skip_prepare: bool,
    ) -> Result<Self, Error> {
        let security = Self::build_v3_security(&config);
        Self::connect(SessionConfig {
            host: config.host,
            port: config.port,
            security,
            #[cfg(feature = "mib")]
            bundle: None,
            timeout: config.timeout,
            retries: config.retries,
            retry_policy: config.retry_policy,
            rng: config.rng,
            skip_prepare,
        })
        .await
    }

    /// Connects an SNMPv3 USM session over a [`SharedUdpTransport`].
    #[cfg(feature = "v3")]
    pub(crate) async fn connect_v3_shared(
        config: crate::security::usm::V3Config,
        skip_prepare: bool,
        shared: &Arc<SharedUdpTransport>,
    ) -> Result<Self, Error> {
        let security = Self::build_v3_security(&config);
        Self::connect_shared(
            SessionConfig {
                host: config.host,
                port: config.port,
                security,
                #[cfg(feature = "mib")]
                bundle: None,
                timeout: config.timeout,
                retries: config.retries,
                retry_policy: config.retry_policy,
                rng: config.rng,
                skip_prepare,
            },
            shared,
        )
        .await
    }

    /// Connects: opens the transport, then lets the security model prepare
    /// (community: no-op; USM: RFC 3414 engine discovery).
    pub(crate) async fn connect(config: SessionConfig) -> Result<Self, Error> {
        let udp_client = Arc::new(UdpClient::new(config.host, config.port));
        let client: Arc<dyn UdpTransport> = udp_client.clone();
        let dispatcher = RequestDispatcher::new_udp(
            udp_client,
            Arc::clone(&config.security),
            config.timeout,
            config.retries,
            Arc::clone(&config.rng),
        )?
        .with_retry_policy(config.retry_policy);
        client.open().await.map_err(Error::Transport)?;
        if !config.skip_prepare
            && let Err(err) = config.security.prepare(&dispatcher).await
        {
            let _ = client.close().await;
            return Err(err);
        }
        Ok(Self {
            #[cfg(feature = "mib")]
            bundle: config.bundle,
            security: config.security,
            client,
            dispatcher,
            request_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Connects over a caller-owned [`SharedUdpTransport`].
    pub(crate) async fn connect_shared(
        config: SessionConfig,
        shared: &Arc<SharedUdpTransport>,
    ) -> Result<Self, Error> {
        let peer = resolve_matching_peer(&config.host, config.port, shared.local_addr()).await?;
        let shared_target = Arc::new(shared.dispatch_target(peer));
        let client: Arc<dyn UdpTransport> = shared_target.clone();
        let dispatcher = RequestDispatcher::new_shared(
            shared_target,
            Arc::clone(&config.security),
            config.timeout,
            config.retries,
            Arc::clone(&config.rng),
        )?
        .with_retry_policy(config.retry_policy);
        client.open().await.map_err(Error::Transport)?;
        if !config.skip_prepare
            && let Err(err) = config.security.prepare(&dispatcher).await
        {
            let _ = client.close().await;
            return Err(err);
        }
        Ok(Self {
            #[cfg(feature = "mib")]
            bundle: config.bundle,
            security: config.security,
            client,
            dispatcher,
            request_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Builds a session over a caller-supplied transport (test seam; the
    /// transport is not opened here).
    #[doc(hidden)]
    pub fn from_parts(
        security: Arc<SecurityModel>,
        client: Arc<dyn UdpTransport>,
        dispatcher: RequestDispatcher,
        #[cfg(feature = "mib")] bundle: Option<MibBundle>,
    ) -> Self {
        Self {
            #[cfg(feature = "mib")]
            bundle,
            security,
            client,
            dispatcher,
            request_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Read-only access to the session's security model.
    #[must_use]
    pub fn security(&self) -> &Arc<SecurityModel> {
        &self.security
    }

    /// Read-only access to the session's MIB bundle, if configured.
    #[cfg(feature = "mib")]
    #[must_use]
    pub fn bundle(&self) -> Option<&MibBundle> {
        self.bundle.as_ref()
    }

    /// Internal test-seam accessor for the request dispatcher.
    #[doc(hidden)]
    #[must_use]
    pub fn dispatcher(&self) -> &RequestDispatcher {
        &self.dispatcher
    }

    /// Clears cached USM peer engine state (including any shared `EngineCache`
    /// entry) and runs a fresh RFC 3414 discovery probe. No-op for v1/v2c.
    pub async fn rediscover_engine(&self) -> Result<(), Error> {
        self.security.rediscover_engine(&self.dispatcher).await
    }

    /// Closes the session and releases its underlying transport resources.
    pub async fn close(&self) {
        let _ = self.client.close().await;
    }

    /// Resolves a single target against the session's MIB bundle (if loaded).
    pub(crate) fn resolve_target(&self, target: &Target) -> Result<Oid, Error> {
        #[cfg(feature = "mib")]
        {
            crate::mib::normalize_target(target, self.bundle.as_ref())
        }
        #[cfg(not(feature = "mib"))]
        {
            match target {
                Target::Numeric(oid) => Ok(oid.clone()),
                Target::Symbolic { .. } => Err(Error::InvalidInput(format!(
                    "symbolic target '{target}' requires the `mib` feature"
                ))),
            }
        }
    }

    /// Resolves multiple targets against the session's MIB bundle (if loaded).
    pub(crate) fn resolve_targets(&self, targets: &[Target]) -> Result<Vec<Oid>, Error> {
        #[cfg(feature = "mib")]
        {
            crate::mib::normalize_targets(targets, self.bundle.as_ref())
        }
        #[cfg(not(feature = "mib"))]
        {
            targets.iter().map(|t| self.resolve_target(t)).collect()
        }
    }

    /// Converts a raw RESPONSE PDU into the public [`Response`] model,
    /// enriching varbinds when a MIB bundle is attached.
    pub(crate) fn response_from_pdu(&self, pdu: Pdu) -> Result<Response, Error> {
        let raw_status = pdu.error_status();
        let raw_index = pdu.error_index();
        let error_status = response_error_status(raw_status)?;
        let error_index = u32::try_from(raw_index).map_err(|_| {
            Error::Protocol(ProtocolError::new(format!(
                "negative error_index in response: {raw_index}"
            )))
        })?;
        let request_id = pdu.request_id();
        let varbinds = pdu.into_varbinds();
        #[cfg(feature = "mib")]
        let varbinds = if self.bundle.is_some() {
            crate::mib::render::enrich_varbinds(self.bundle.as_ref(), varbinds)
        } else {
            varbinds
        };
        Ok(Response {
            request_id,
            error_status,
            error_index,
            varbinds,
        })
    }

    /// Exchanges a single request, retrying exactly once on adopted engine
    /// recovery. Shared by `Manager` and `Notifier::send_inform`.
    pub async fn exchange_with_recovery(
        &self,
        kind: PduKind,
        varbinds: Vec<VarBind>,
        error_status: i32,
        error_index: i32,
    ) -> Result<Pdu, Error> {
        if self.security.version() != SnmpVersion::V3 {
            return self
                .dispatcher
                .send_pdu(kind, varbinds, error_status, error_index)
                .await;
        }
        let prepared =
            self.dispatcher
                .prepare_request(kind, varbinds, error_status, error_index)?;
        match self
            .dispatcher
            .send_prepared_request_recoverable(prepared)
            .await
            .map_err(|boxed| *boxed)
        {
            Ok(pdu) => Ok(pdu),
            Err((Error::EngineRecovery(_), Some(orig_pdu))) => {
                crate::log::debug!(
                    "retrying SNMPv3 request once after engine time-window recovery"
                );
                match self
                    .dispatcher
                    .send_pdu(kind, orig_pdu.into_varbinds(), error_status, error_index)
                    .await
                {
                    Ok(pdu) => Ok(pdu),
                    Err(Error::EngineRecovery(report)) => {
                        let _ = self.security.take_recovery();
                        Err(Error::EngineRecovery(report))
                    }
                    Err(other) => Err(other),
                }
            }
            Err((timeout @ Error::Timeout { .. }, Some(orig_pdu))) => {
                if self.security.take_recovery().is_none() {
                    return Err(timeout);
                }
                crate::log::debug!(
                    "retrying SNMPv3 request once after deferred engine time-window recovery"
                );
                self.dispatcher
                    .send_pdu(kind, orig_pdu.into_varbinds(), error_status, error_index)
                    .await
            }
            Err((other, _)) => Err(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::codec::message::SnmpVersion;
    use crate::error::TransportError;
    use crate::security::community::CommunityModel;
    use crate::time::FastRng;

    struct DummyTransport;

    impl UdpTransport for DummyTransport {
        fn open(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
        fn close(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
        fn send(
            &self,
            _data: &[u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
        fn receive(
            &self,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + '_>> {
            Box::pin(async { Err(TransportError::Timeout) })
        }
    }

    fn dummy_session() -> SnmpSession {
        let security = Arc::new(SecurityModel::Community(
            CommunityModel::new(b"public".to_vec(), SnmpVersion::V2c).unwrap(),
        ));
        let client: Arc<dyn UdpTransport> = Arc::new(DummyTransport);
        let dispatcher = RequestDispatcher::new(
            Arc::clone(&client),
            Arc::clone(&security),
            Duration::from_millis(50),
            0,
            Arc::new(FastRng),
        )
        .unwrap();
        SnmpSession::from_parts(
            security,
            client,
            dispatcher,
            #[cfg(feature = "mib")]
            None,
        )
    }

    #[test]
    fn response_from_pdu_rejects_negative_error_index() {
        let session = dummy_session();
        let pdu = Pdu::response(9, 0, -1, Vec::new());
        let err = session.response_from_pdu(pdu).unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
    }

    #[test]
    fn resolve_target_accepts_numeric_and_rejects_symbolic_without_bundle() {
        let session = dummy_session();
        let numeric = Target::try_from("1.3.6.1.2.1.1.3.0").unwrap();
        assert_eq!(
            session.resolve_target(&numeric).unwrap().display(),
            "1.3.6.1.2.1.1.3.0"
        );

        let symbolic = Target::try_from("IF-MIB::ifDescr.1").unwrap();
        let err = session.resolve_target(&symbolic).unwrap_err();
        #[cfg(feature = "mib")]
        assert!(matches!(err, Error::Translation(_)));
        #[cfg(not(feature = "mib"))]
        assert!(matches!(err, Error::InvalidInput(_)));
    }
}
