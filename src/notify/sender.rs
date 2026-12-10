//! Notifier (v1/v2c/v3 trap/inform)

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use crate::codec::message::SnmpVersion;
use crate::codec::pdu::{Pdu, PduKind, V1TrapFields};
use crate::error::{Error, ProtocolError};
#[cfg(feature = "mib")]
use crate::mib::MibBundle;
use crate::security::SecurityModel;
use crate::security::community::{CommunityConfig, CommunityModel, CommunityVersion};
use crate::session::{SessionConfig, SnmpSession};
use crate::target::{IntoTarget, Target};
use crate::time::{Rng, SystemRng};
use crate::transport::dispatcher::IdGuard;
use crate::types::oid::Oid;
use crate::types::value::SnmpValue;
use crate::types::varbind::{Response, VarBind};

/// The sysUpTime.0 instance OID.
pub const SYS_UPTIME_OID: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];
/// The snmpTrapOID.0 instance OID.
pub const SNMP_TRAP_OID: [u32; 11] = [1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0];

/// Community-security notifier configuration (defaults to trap port `162`).
#[derive(Clone)]
pub struct NotifierConfig {
    /// Remote host.
    pub host: String,
    /// Remote UDP port (default `162`).
    pub port: u16,
    /// Community string.
    pub community: String,
    /// Per-attempt response timeout (default `2s`).
    pub timeout: Duration,
    /// Retries after the initial attempt (default `1`).
    pub retries: u32,
    /// Randomness seam.
    pub rng: Arc<dyn Rng>,
}

impl NotifierConfig {
    /// Creates a notifier configuration targeting `host` on port `162`.
    #[must_use]
    pub fn new(host: impl Into<String>, community: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            community: community.into(),
            ..Self::default()
        }
    }

    /// Sets the remote UDP port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Sets the per-attempt timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the retry count after the initial attempt.
    #[must_use]
    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    /// Sets the randomness source.
    #[must_use]
    pub fn with_rng(mut self, rng: Arc<dyn Rng>) -> Self {
        self.rng = rng;
        self
    }
}

impl std::fmt::Debug for NotifierConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotifierConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("community", &"<redacted>")
            .field("timeout", &self.timeout)
            .field("retries", &self.retries)
            .finish()
    }
}

impl Default for NotifierConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 162,
            community: "public".to_string(),
            timeout: Duration::from_secs(2),
            retries: 1,
            rng: Arc::new(SystemRng),
        }
    }
}

impl From<CommunityConfig> for NotifierConfig {
    fn from(config: CommunityConfig) -> Self {
        Self {
            host: config.host,
            port: config.port,
            community: config.community,
            timeout: config.timeout,
            retries: config.retries,
            rng: config.rng,
        }
    }
}

/// SNMPv1 notifier configuration (defaults to port `162`).
pub type V1NotifierConfig = NotifierConfig;

/// SNMPv2c notifier configuration (defaults to port `162`).
pub type V2cNotifierConfig = NotifierConfig;

/// v1 TRAP-PDU specification.
#[derive(Clone)]
pub struct V1TrapSpec {
    /// Enterprise OID (default `1.3.6.1.4.1`).
    pub enterprise: Target,
    /// Agent address (default `0.0.0.0`).
    pub agent_addr: Ipv4Addr,
    /// Generic trap number (default `6` = enterpriseSpecific).
    pub generic_trap: u8,
    /// Specific trap number (default `0`).
    pub specific_trap: i32,
    /// sysUpTime timestamp (default `0`).
    pub timestamp: u32,
    /// Additional varbinds.
    pub varbinds: Vec<(Target, SnmpValue)>,
}

impl Default for V1TrapSpec {
    fn default() -> Self {
        Self {
            enterprise: Target::Numeric(Oid::from_arcs(&[1, 3, 6, 1, 4, 1]).expect("fixed OID")),
            agent_addr: Ipv4Addr::UNSPECIFIED,
            generic_trap: 6,
            specific_trap: 0,
            timestamp: 0,
            varbinds: Vec::new(),
        }
    }
}

/// SNMP notification sender for v1/v2c/v3.
pub struct Notifier {
    pub(crate) session: SnmpSession,
    pub(crate) version: SnmpVersion,
}

impl Notifier {
    async fn connect_community(
        config: NotifierConfig,
        version: CommunityVersion,
    ) -> Result<Self, Error> {
        let security = Arc::new(SecurityModel::Community(CommunityModel::new(
            config.community.clone().into_bytes(),
            version.into(),
        )?));
        let session = SnmpSession::connect(SessionConfig {
            host: config.host,
            port: config.port,
            security,
            #[cfg(feature = "mib")]
            bundle: None,
            timeout: config.timeout,
            retries: config.retries,
            rng: config.rng,
            skip_prepare: false,
        })
        .await?;
        Ok(Self {
            session,
            version: version.into(),
        })
    }

    /// Connects a v1 notifier.
    pub async fn connect_v1(config: V1NotifierConfig) -> Result<Self, Error> {
        Self::connect_community(config, CommunityVersion::V1).await
    }

    /// Connects a v2c notifier.
    pub async fn connect_v2c(config: V2cNotifierConfig) -> Result<Self, Error> {
        Self::connect_community(config, CommunityVersion::V2c).await
    }

    /// Connects a v3 notifier. Peer discovery runs during connect unless a
    /// `local_engine` is present; `send_inform` discovers lazily either way.
    #[cfg(feature = "v3")]
    pub async fn connect_v3(config: crate::security::usm::V3Config) -> Result<Self, Error> {
        let model = crate::security::usm::UsmModel::new(
            config.user,
            config.context_name,
            config.local_engine.clone(),
            Arc::clone(&config.clock),
            config.rng.clone(),
        );
        let security = Arc::new(SecurityModel::Usm(Box::new(model)));
        let session = SnmpSession::connect(SessionConfig {
            host: config.host,
            port: config.port,
            security,
            #[cfg(feature = "mib")]
            bundle: None,
            timeout: config.timeout,
            retries: config.retries,
            rng: config.rng,
            skip_prepare: config.local_engine.is_some(),
        })
        .await?;
        Ok(Self {
            session,
            version: SnmpVersion::V3,
        })
    }

    /// Attaches a MIB bundle to this notifier for symbolic resolution and
    /// response enrichment.
    #[cfg(feature = "mib")]
    #[must_use]
    pub fn with_bundle(mut self, bundle: MibBundle) -> Self {
        self.session.bundle = Some(bundle);
        self
    }

    /// Builds a notifier around an existing session (test seam).
    #[doc(hidden)]
    #[must_use]
    pub fn from_session(session: SnmpSession, version: SnmpVersion) -> Self {
        Self { session, version }
    }

    /// The SNMP protocol version of this notifier.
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

    /// Closes the notifier session.
    pub async fn close(&self) {
        self.session.close().await;
    }

    /// Sends a v2c/v3 SNMPv2-TRAP and returns the request id.
    pub async fn send_trap(
        &self,
        notification: impl IntoTarget,
        varbinds: &[(Target, SnmpValue)],
        uptime: u32,
    ) -> Result<i32, Error> {
        if self.version == SnmpVersion::V1 {
            return Err(Error::Protocol(ProtocolError::new(
                "send_trap requires a v2c notifier",
            )));
        }
        let target = notification.try_into_target()?;
        let notification_oid = self.session.resolve_target(&target)?;
        let built = self.build_v2_varbinds(&notification_oid, varbinds, uptime)?;

        let request = self
            .session
            .dispatcher
            .prepare_request(PduKind::SnmpV2Trap, built, 0, 0)?;
        let request_id = request.request_id;
        let _id_guard = IdGuard::new(&self.session.dispatcher, request_id);
        self.session.dispatcher.send_only(&request).await?;
        Ok(request_id)
    }

    /// Sends a v1 TRAP and returns the effective timestamp.
    pub async fn send_v1_trap(&self, spec: V1TrapSpec) -> Result<u32, Error> {
        if self.version != SnmpVersion::V1 {
            return Err(Error::Protocol(ProtocolError::new(
                "send_v1_trap requires a v1 notifier",
            )));
        }
        let enterprise = self.session.resolve_target(&spec.enterprise)?;
        let (varbinds, effective_timestamp) =
            self.build_v1_varbinds(spec.timestamp, &spec.varbinds)?;
        let pdu = Pdu::v1_trap(
            V1TrapFields {
                enterprise,
                agent_addr: spec.agent_addr,
                generic_trap: spec.generic_trap,
                specific_trap: spec.specific_trap,
                timestamp: effective_timestamp,
            },
            varbinds,
        );
        let encoded = self.session.security.wrap_pdu(&pdu)?;

        let request = crate::transport::dispatcher::PreparedRequest {
            request_id: 0,
            encoded_message: encoded,
            msg_id: None,
            pdu: None,
        };
        self.session.dispatcher.send_only(&request).await?;
        Ok(effective_timestamp)
    }

    /// Sends an INFORM and waits for the response (v2c/v3).
    pub async fn send_inform(
        &self,
        notification: impl IntoTarget,
        varbinds: &[(Target, SnmpValue)],
        uptime: u32,
    ) -> Result<Response, Error> {
        if self.version == SnmpVersion::V1 {
            return Err(Error::Protocol(ProtocolError::new(
                "SNMPv1 does not support informs",
            )));
        }
        let target = notification.try_into_target()?;
        let notification_oid = self.session.resolve_target(&target)?;
        let built = self.build_v2_varbinds(&notification_oid, varbinds, uptime)?;

        #[cfg(feature = "v3")]
        if let SecurityModel::Usm(model) = &*self.session.security
            && !model.peer_engine_discovered()
        {
            let _discover_guard = self.session.request_lock.lock().await;
            if !model.peer_engine_discovered() {
                model.prepare(&self.session.dispatcher).await?;
            }
        }
        let pdu = self
            .session
            .exchange_with_recovery(PduKind::InformRequest, built, 0, 0)
            .await?;
        self.session.response_from_pdu(pdu)
    }

    fn build_v2_varbinds(
        &self,
        notification_oid: &Oid,
        varbinds: &[(Target, SnmpValue)],
        uptime: u32,
    ) -> Result<Vec<VarBind>, Error> {
        let mut normalized = Vec::with_capacity(varbinds.len());
        for (target, value) in varbinds {
            let oid = self.session.resolve_target(target)?;
            normalized.push((oid, value.clone()));
        }
        Ok(assemble_v2_varbinds(notification_oid, normalized, uptime))
    }

    fn build_v1_varbinds(
        &self,
        timestamp: u32,
        varbinds: &[(Target, SnmpValue)],
    ) -> Result<(Vec<VarBind>, u32), Error> {
        let mut normalized = Vec::with_capacity(varbinds.len());
        for (target, value) in varbinds {
            let oid = self.session.resolve_target(target)?;
            normalized.push((oid, value.clone()));
        }
        Ok(assemble_v1_varbinds(timestamp, normalized))
    }
}

#[cfg(feature = "mib")]
fn normalize_varbind_targets(
    varbinds: &[(Target, SnmpValue)],
    bundle: Option<&MibBundle>,
) -> Result<Vec<(Oid, SnmpValue)>, Error> {
    let mut out = Vec::with_capacity(varbinds.len());
    for (target, value) in varbinds {
        let oid = crate::mib::normalize_target(target, bundle)?;
        out.push((oid, value.clone()));
    }
    Ok(out)
}

#[cfg(not(feature = "mib"))]
fn normalize_varbind_targets_no_mib(
    varbinds: &[(Target, SnmpValue)],
) -> Result<Vec<(Oid, SnmpValue)>, Error> {
    let mut out = Vec::with_capacity(varbinds.len());
    for (target, value) in varbinds {
        let oid = match target {
            Target::Numeric(oid) => oid.clone(),
            Target::Symbolic { .. } => {
                return Err(Error::InvalidInput(format!(
                    "symbolic target '{target}' requires the `mib` feature"
                )));
            }
        };
        out.push((oid, value.clone()));
    }
    Ok(out)
}

fn sys_uptime_oid() -> Oid {
    Oid::from_arcs(&SYS_UPTIME_OID).expect("fixed OID")
}

fn snmp_trap_oid() -> Oid {
    Oid::from_arcs(&SNMP_TRAP_OID).expect("fixed OID")
}

fn assemble_v2_varbinds(
    notification_oid: &Oid,
    normalized: Vec<(Oid, SnmpValue)>,
    uptime: u32,
) -> Vec<VarBind> {
    let mut sys_uptime = SnmpValue::TimeTicks(uptime);
    let mut trap_oid = SnmpValue::ObjectIdentifier(Box::new(notification_oid.clone()));
    let mut extras: Vec<VarBind> = Vec::new();
    for (oid, value) in normalized {
        if oid == sys_uptime_oid() && matches!(value, SnmpValue::TimeTicks(_)) {
            sys_uptime = value;
            continue;
        }
        if oid == snmp_trap_oid() && matches!(value, SnmpValue::ObjectIdentifier(_)) {
            trap_oid = value;
            continue;
        }
        extras.push(VarBind::new(oid, value));
    }
    let mut out = vec![
        VarBind::new(sys_uptime_oid(), sys_uptime),
        VarBind::new(snmp_trap_oid(), trap_oid),
    ];
    out.extend(extras);
    out
}

fn assemble_v1_varbinds(timestamp: u32, normalized: Vec<(Oid, SnmpValue)>) -> (Vec<VarBind>, u32) {
    let mut effective_timestamp = timestamp;
    let mut out: Vec<VarBind> = Vec::with_capacity(normalized.len());
    for (oid, value) in normalized {
        if oid == sys_uptime_oid()
            && let SnmpValue::TimeTicks(explicit) = value
        {
            effective_timestamp = explicit;
        }
        out.push(VarBind::new(oid, value));
    }
    (out, effective_timestamp)
}

/// Builds the v2c/v3 notification varbind list: `sysUpTime.0`, then
/// `snmpTrapOID.0`, then any extras.
#[cfg(feature = "mib")]
pub fn build_notification_varbinds(
    notification_oid: &Oid,
    varbinds: &[(Target, SnmpValue)],
    uptime: u32,
    bundle: Option<&MibBundle>,
) -> Result<Vec<VarBind>, Error> {
    let normalized = normalize_varbind_targets(varbinds, bundle)?;
    Ok(assemble_v2_varbinds(notification_oid, normalized, uptime))
}

/// Builds the v2c/v3 notification varbind list without a MIB bundle.
#[cfg(not(feature = "mib"))]
pub fn build_notification_varbinds(
    notification_oid: &Oid,
    varbinds: &[(Target, SnmpValue)],
    uptime: u32,
) -> Result<Vec<VarBind>, Error> {
    let normalized = normalize_varbind_targets_no_mib(varbinds)?;
    Ok(assemble_v2_varbinds(notification_oid, normalized, uptime))
}

/// Builds the v1 notification varbind list and returns the effective timestamp.
#[cfg(feature = "mib")]
pub fn build_v1_notification_varbinds(
    timestamp: u32,
    varbinds: &[(Target, SnmpValue)],
    bundle: Option<&MibBundle>,
) -> Result<(Vec<VarBind>, u32), Error> {
    let normalized = normalize_varbind_targets(varbinds, bundle)?;
    Ok(assemble_v1_varbinds(timestamp, normalized))
}

/// Builds the v1 notification varbind list without a MIB bundle.
#[cfg(not(feature = "mib"))]
pub fn build_v1_notification_varbinds(
    timestamp: u32,
    varbinds: &[(Target, SnmpValue)],
) -> Result<(Vec<VarBind>, u32), Error> {
    let normalized = normalize_varbind_targets_no_mib(varbinds)?;
    Ok(assemble_v1_varbinds(timestamp, normalized))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::Target;
    #[cfg(feature = "mib")]
    use std::str::FromStr;
    fn oid(arcs: &[u32]) -> Oid {
        Oid::from_arcs(arcs).unwrap()
    }

    fn target(arcs: &[u32]) -> Target {
        Target::Numeric(oid(arcs))
    }

    #[test]
    fn v2c_notifier_config_defaults_to_port_162() {
        assert_eq!(V2cNotifierConfig::default().port, 162);
        assert_eq!(V2cNotifierConfig::new("127.0.0.1", "public").port, 162);
    }

    #[test]
    fn build_notification_varbinds_adds_standard_bindings() {
        let notification = oid(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 1]);
        let varbinds = vec![
            (
                target(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 7]),
                SnmpValue::Integer(1),
            ),
            (
                target(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 8]),
                SnmpValue::Integer(1),
            ),
        ];
        #[cfg(feature = "mib")]
        let built = build_notification_varbinds(&notification, &varbinds, 123, None).unwrap();
        #[cfg(not(feature = "mib"))]
        let built = build_notification_varbinds(&notification, &varbinds, 123).unwrap();
        assert_eq!(built.len(), 4);
        assert_eq!(built[0].oid, sys_uptime_oid());
        assert_eq!(built[0].value, SnmpValue::TimeTicks(123));
        assert_eq!(built[1].oid, snmp_trap_oid());
        assert_eq!(
            built[1].value,
            SnmpValue::ObjectIdentifier(Box::new(notification))
        );
    }

    #[test]
    fn build_notification_varbinds_overrides_explicit_sys_uptime_and_trap_oid() {
        let notification = oid(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 2]);
        let explicit_trap = oid(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 3]);
        let varbinds = vec![
            (
                target(&[1, 3, 6, 1, 2, 1, 1, 3, 0]),
                SnmpValue::TimeTicks(999),
            ),
            (
                target(&[1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0]),
                SnmpValue::ObjectIdentifier(Box::new(explicit_trap.clone())),
            ),
        ];
        #[cfg(feature = "mib")]
        let built = build_notification_varbinds(&notification, &varbinds, 123, None).unwrap();
        #[cfg(not(feature = "mib"))]
        let built = build_notification_varbinds(&notification, &varbinds, 123).unwrap();
        assert_eq!(built[0].value, SnmpValue::TimeTicks(999));
        assert_eq!(
            built[1].value,
            SnmpValue::ObjectIdentifier(Box::new(explicit_trap))
        );
        assert_eq!(built.len(), 2);
    }

    #[cfg(feature = "mib")]
    #[test]
    fn build_notification_varbinds_rejects_symbolic_without_bundle() {
        let notification = oid(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 1]);
        let symbolic = Target::from_str("IF-MIB::ifDescr.1").unwrap();
        let varbinds = vec![(symbolic, SnmpValue::Integer(1))];
        let err = build_notification_varbinds(&notification, &varbinds, 1, None).unwrap_err();
        assert!(err.to_string().contains("requires a loaded bundle"));
    }

    #[test]
    fn build_v1_notification_varbinds_uses_effective_timestamp() {
        let varbinds = vec![(
            target(&[1, 3, 6, 1, 2, 1, 1, 3, 0]),
            SnmpValue::TimeTicks(456),
        )];
        #[cfg(feature = "mib")]
        let (built, effective) = build_v1_notification_varbinds(123, &varbinds, None).unwrap();
        #[cfg(not(feature = "mib"))]
        let (built, effective) = build_v1_notification_varbinds(123, &varbinds).unwrap();
        assert_eq!(effective, 456);
        assert_eq!(built.len(), 1);
        assert_eq!(built[0].value, SnmpValue::TimeTicks(456));
    }

    #[test]
    fn build_v1_notification_varbinds_defaults_to_input_timestamp() {
        #[cfg(feature = "mib")]
        let (built, effective) = build_v1_notification_varbinds(123, &[], None).unwrap();
        #[cfg(not(feature = "mib"))]
        let (built, effective) = build_v1_notification_varbinds(123, &[]).unwrap();
        assert_eq!(effective, 123);
        assert!(built.is_empty(), "v1 Trap-PDU must not prepend sysUpTime.0");
    }
}
