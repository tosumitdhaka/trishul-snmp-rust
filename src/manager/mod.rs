//! Async SNMP Manager (`v1`, `v2c`, `v3` constructors, `get`/`get_one`/`get_next`/`get_bulk`/`walk`).
//!
//! [`Manager`] multiplexes concurrent requests over a single UDP socket (or a
//! shared [`crate::SharedUdpTransport`] via [`Manager::connect_v1_shared`],
//! [`Manager::connect_v2c_shared`], and [`Manager::connect_v3_shared`]). Multi-OID
//! `get` and `get_next` calls automatically halve and retry on `tooBig`
//! responses, and [`Manager::rediscover_engine`] refreshes SNMPv3 engine state
//! after agent reboots.

pub mod v1_bulk;
pub mod walk;

use std::sync::Arc;

use crate::codec::message::SnmpVersion;
use crate::codec::pdu::PduKind;
use crate::error::{Error, ProtocolError};
use crate::manager::walk::{WalkOptions, WalkStream};
#[cfg(feature = "mib")]
use crate::mib::MibBundle;
use crate::security::community::{CommunityConfig, CommunityVersion};
use crate::session::SnmpSession;
use crate::target::IntoTarget;
use crate::transport::shared::SharedUdpTransport;
use crate::types::oid::Oid;
use crate::types::value::SnmpValue;
use crate::types::varbind::{ErrorStatus, Response, VarBind};

/// SNMPv1 manager configuration.
pub type V1Config = CommunityConfig;

/// SNMPv2c manager configuration.
pub type V2cConfig = CommunityConfig;

/// SNMP manager for v1/v2c/v3.
///
/// Concurrent callers share the underlying [`SnmpSession`] and its
/// demultiplexing `RequestDispatcher` without single-flight locking.
pub struct Manager {
    pub(crate) session: SnmpSession,
    pub(crate) version: SnmpVersion,
}

impl Manager {
    async fn connect_community(
        config: CommunityConfig,
        version: CommunityVersion,
    ) -> Result<Self, Error> {
        let session = SnmpSession::connect_community(
            config.host,
            config.port,
            config.community,
            config.timeout,
            config.retries,
            config.retry_policy,
            config.rng,
            version,
        )
        .await?;
        Ok(Self {
            session,
            version: version.into(),
        })
    }

    async fn connect_community_shared(
        config: CommunityConfig,
        version: CommunityVersion,
        shared: &Arc<SharedUdpTransport>,
    ) -> Result<Self, Error> {
        let session = SnmpSession::connect_community_shared(
            config.host,
            config.port,
            config.community,
            config.timeout,
            config.retries,
            config.retry_policy,
            config.rng,
            version,
            shared,
        )
        .await?;
        Ok(Self {
            session,
            version: version.into(),
        })
    }

    /// Connects a v1 manager.
    pub async fn connect_v1(config: V1Config) -> Result<Self, Error> {
        Self::connect_community(config, CommunityVersion::V1).await
    }

    /// Connects a v2c manager.
    pub async fn connect_v2c(config: V2cConfig) -> Result<Self, Error> {
        Self::connect_community(config, CommunityVersion::V2c).await
    }

    /// Connects a v3 manager (RFC 3414 discovery runs during connect unless
    /// satisfied by a configured [`crate::EngineCache`]).
    #[cfg(feature = "v3")]
    pub async fn connect_v3(config: crate::security::usm::V3Config) -> Result<Self, Error> {
        let session = SnmpSession::connect_v3(config, false).await?;
        Ok(Self {
            session,
            version: SnmpVersion::V3,
        })
    }

    /// Connects a v1 manager multiplexing over a shared [`SharedUdpTransport`].
    pub async fn connect_v1_shared(
        config: V1Config,
        shared: &Arc<SharedUdpTransport>,
    ) -> Result<Self, Error> {
        Self::connect_community_shared(config, CommunityVersion::V1, shared).await
    }

    /// Connects a v2c manager multiplexing over a shared [`SharedUdpTransport`].
    pub async fn connect_v2c_shared(
        config: V2cConfig,
        shared: &Arc<SharedUdpTransport>,
    ) -> Result<Self, Error> {
        Self::connect_community_shared(config, CommunityVersion::V2c, shared).await
    }

    /// Connects a v3 manager multiplexing over a shared [`SharedUdpTransport`].
    #[cfg(feature = "v3")]
    pub async fn connect_v3_shared(
        config: crate::security::usm::V3Config,
        shared: &Arc<SharedUdpTransport>,
    ) -> Result<Self, Error> {
        let session = SnmpSession::connect_v3_shared(config, false, shared).await?;
        Ok(Self {
            session,
            version: SnmpVersion::V3,
        })
    }

    /// Attaches a MIB bundle to this manager for symbolic resolution and
    /// varbind enrichment.
    #[cfg(feature = "mib")]
    #[must_use]
    pub fn with_bundle(mut self, bundle: MibBundle) -> Self {
        self.session.bundle = Some(bundle);
        self
    }

    /// Builds a manager around an existing session (test seam).
    #[doc(hidden)]
    #[must_use]
    pub fn from_session(session: SnmpSession, version: SnmpVersion) -> Self {
        Self { session, version }
    }

    /// The SNMP protocol version of this manager.
    #[must_use]
    pub fn version(&self) -> SnmpVersion {
        self.version
    }

    /// Internal test-seam accessor for the underlying session.
    #[doc(hidden)]
    #[must_use]
    pub fn session(&self) -> &SnmpSession {
        &self.session
    }

    /// Clears cached SNMPv3 peer engine state (including any shared
    /// [`crate::EngineCache`] entry) and runs a fresh RFC 3414 discovery probe.
    ///
    /// Useful after an agent reboot, engine-ID change, or failover. No-op for
    /// SNMPv1/v2c managers.
    pub async fn rediscover_engine(&self) -> Result<(), Error> {
        self.session.rediscover_engine().await
    }

    /// Closes the manager session.
    pub async fn close(&self) {
        self.session.close().await;
    }

    /// Issues a GET request for one or more targets.
    ///
    /// If a multi-OID batch returns [`ErrorStatus::TooBig`], it is
    /// automatically split in half and retried recursively, stitching the
    /// resulting varbinds back in the original request order. Single-OID
    /// `TooBig` responses are returned as-is.
    pub async fn get(
        &self,
        targets: impl IntoIterator<Item = impl IntoTarget>,
    ) -> Result<Response, Error> {
        self.request_with_toobig_split(PduKind::GetRequest, targets)
            .await
    }

    /// Issues a GET request for a single target and returns its varbind.
    ///
    /// Rejects non-zero SNMP `error_status`, empty responses, and responses
    /// containing more than one varbind.
    pub async fn get_one(&self, target: impl IntoTarget) -> Result<VarBind, Error> {
        let target = target.try_into_target()?;
        let oid = self.session.resolve_target(&target)?;
        let varbinds = vec![VarBind::new(oid, SnmpValue::Null)];
        let pdu = self
            .session
            .exchange_with_recovery(PduKind::GetRequest, varbinds, 0, 0)
            .await?;
        let response = self.session.response_from_pdu(pdu)?;
        if response.error_status != ErrorStatus::NoError {
            return Err(Error::WalkAborted {
                status: response.error_status,
                index: response.error_index,
            });
        }
        let count = response.varbinds.len();
        if count == 0 {
            return Err(Error::Protocol(ProtocolError::new(
                "GET response contained no varbinds for get_one",
            )));
        }
        if count != 1 {
            return Err(Error::Protocol(ProtocolError::new(format!(
                "GET response contained {count} varbinds for get_one, expected exactly 1"
            ))));
        }
        Ok(response
            .varbinds
            .into_iter()
            .next()
            .expect("checked len == 1"))
    }

    /// Issues a GETNEXT request.
    ///
    /// If a multi-OID batch returns [`ErrorStatus::TooBig`], it is
    /// automatically split in half and retried recursively, stitching the
    /// resulting varbinds back in the original request order. Single-OID
    /// `TooBig` responses are returned as-is.
    pub async fn get_next(
        &self,
        targets: impl IntoIterator<Item = impl IntoTarget>,
    ) -> Result<Response, Error> {
        self.request_with_toobig_split(PduKind::GetNextRequest, targets)
            .await
    }

    /// Issues a GETBULK request. For v1 this transparently downgrades to a
    /// GETNEXT composite.
    pub async fn get_bulk(
        &self,
        targets: impl IntoIterator<Item = impl IntoTarget>,
        non_repeaters: u32,
        max_repetitions: u32,
    ) -> Result<Response, Error> {
        if max_repetitions == 0 {
            return Err(Error::InvalidInput(
                "max_repetitions must be greater than 0".to_string(),
            ));
        }
        if self.version == SnmpVersion::V1 {
            v1_bulk::v1_get_bulk(self, targets, non_repeaters, max_repetitions).await
        } else {
            let non_repeaters = i32::try_from(non_repeaters).map_err(|_| {
                Error::InvalidInput(format!("non_repeaters exceeds i32::MAX: {non_repeaters}"))
            })?;
            let max_repetitions = i32::try_from(max_repetitions).map_err(|_| {
                Error::InvalidInput(format!(
                    "max_repetitions exceeds i32::MAX: {max_repetitions}"
                ))
            })?;
            self.request(
                PduKind::GetBulkRequest,
                targets,
                non_repeaters,
                max_repetitions,
            )
            .await
        }
    }

    /// Returns a streaming subtree walker rooted at `root`.
    pub fn walk_stream(
        &self,
        root: impl IntoTarget,
        opts: WalkOptions,
    ) -> Result<WalkStream<'_>, Error> {
        let root = root.try_into_target()?;
        let root_oid = self.session.resolve_target(&root)?;
        WalkStream::new(self, root_oid, opts)
    }

    /// Walks the subtree rooted at `root` (GETNEXT for v1, GETBULK for v2c/v3
    /// unless `bulk` is disabled).
    pub async fn walk(
        &self,
        root: impl IntoTarget,
        opts: WalkOptions,
    ) -> Result<Vec<VarBind>, Error> {
        self.walk_stream(root, opts)?.collect_all().await
    }

    /// Bulk walk (v1 downgrades to GETNEXT walks; enforces `bulk = true`).
    pub async fn bulkwalk(
        &self,
        root: impl IntoTarget,
        mut opts: WalkOptions,
    ) -> Result<Vec<VarBind>, Error> {
        opts.bulk = true;
        self.walk(root, opts).await
    }

    pub(crate) async fn get_oid(
        &self,
        oid: &Oid,
        max_repetitions: Option<u32>,
    ) -> Result<Response, Error> {
        let varbinds = vec![VarBind::new(oid.clone(), SnmpValue::Null)];
        let (kind, error_index) = match max_repetitions {
            Some(count) => {
                let count = i32::try_from(count).map_err(|_| {
                    Error::InvalidInput(format!("max_repetitions exceeds i32::MAX: {count}"))
                })?;
                (PduKind::GetBulkRequest, count)
            }
            None => (PduKind::GetNextRequest, 0),
        };
        let pdu = self
            .session
            .exchange_with_recovery(kind, varbinds, 0, error_index)
            .await?;
        self.session.response_from_pdu(pdu)
    }

    async fn resolve_target_oids(
        &self,
        targets: impl IntoIterator<Item = impl IntoTarget>,
    ) -> Result<Vec<Oid>, Error> {
        let iter = targets.into_iter();
        let mut targets_vec = Vec::with_capacity(iter.size_hint().0);
        for target in iter {
            targets_vec.push(target.try_into_target()?);
        }
        self.session.resolve_targets(&targets_vec)
    }

    async fn request_oids(
        &self,
        kind: PduKind,
        oids: &[Oid],
        error_status: i32,
        error_index: i32,
    ) -> Result<Response, Error> {
        let varbinds: Vec<VarBind> = oids
            .iter()
            .map(|oid| VarBind::new(oid.clone(), SnmpValue::Null))
            .collect();
        let pdu = self
            .session
            .exchange_with_recovery(kind, varbinds, error_status, error_index)
            .await?;
        self.session.response_from_pdu(pdu)
    }

    async fn request_with_toobig_split(
        &self,
        kind: PduKind,
        targets: impl IntoIterator<Item = impl IntoTarget>,
    ) -> Result<Response, Error> {
        let oids = self.resolve_target_oids(targets).await?;
        let first = self.request_oids(kind, &oids, 0, 0).await?;
        if first.error_status != ErrorStatus::TooBig || oids.len() <= 1 {
            return Ok(first);
        }

        // Iterative DFS split preserving exact left-to-right OID order.
        let mid = oids.len() / 2;
        let mut stack: Vec<&[Oid]> = vec![&oids[mid..], &oids[..mid]];
        let mut accumulated: Vec<VarBind> = Vec::with_capacity(oids.len());
        let mut last_request_id = first.request_id;

        while let Some(chunk) = stack.pop() {
            let mut resp = self.request_oids(kind, chunk, 0, 0).await?;
            last_request_id = resp.request_id;
            if resp.error_status == ErrorStatus::TooBig && chunk.len() > 1 {
                let split = chunk.len() / 2;
                stack.push(&chunk[split..]);
                stack.push(&chunk[..split]);
                continue;
            }
            if resp.error_status != ErrorStatus::NoError {
                if resp.error_index > 0 {
                    resp.error_index = resp
                        .error_index
                        .saturating_add(u32::try_from(accumulated.len()).unwrap_or(u32::MAX));
                }
                accumulated.extend(resp.varbinds);
                resp.varbinds = accumulated;
                return Ok(resp);
            }
            accumulated.extend(resp.varbinds);
        }

        Ok(Response {
            request_id: last_request_id,
            error_status: ErrorStatus::NoError,
            error_index: 0,
            varbinds: accumulated,
        })
    }

    async fn request(
        &self,
        kind: PduKind,
        targets: impl IntoIterator<Item = impl IntoTarget>,
        error_status: i32,
        error_index: i32,
    ) -> Result<Response, Error> {
        let oids = self.resolve_target_oids(targets).await?;
        self.request_oids(kind, &oids, error_status, error_index)
            .await
    }
}
