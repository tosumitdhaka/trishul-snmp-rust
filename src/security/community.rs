//! CommunityModel and CommunityConfig

use std::sync::Arc;
use std::time::Duration;

use subtle::ConstantTimeEq;

use crate::codec::message::{SnmpVersion, decode_message, encode_message_parts};
use crate::codec::pdu::Pdu;
use crate::error::Error;
use crate::security::UnwrapOutcome;
use crate::time::{Rng, SystemRng};
use crate::transport::dispatcher::RetryPolicy;

/// Community-based SNMP version (v1 or v2c), making `SnmpVersion::V3`
/// unrepresentable for community models.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommunityVersion {
    /// SNMPv1.
    V1,
    /// SNMPv2c.
    V2c,
}

impl From<CommunityVersion> for SnmpVersion {
    fn from(v: CommunityVersion) -> Self {
        match v {
            CommunityVersion::V1 => SnmpVersion::V1,
            CommunityVersion::V2c => SnmpVersion::V2c,
        }
    }
}

/// Shared community-security client configuration.
#[derive(Clone)]
pub struct CommunityConfig {
    /// Remote host.
    pub host: String,
    /// Remote UDP port (default 161).
    pub port: u16,
    /// Community string.
    pub community: String,
    /// Per-attempt response timeout (default 2s).
    pub timeout: Duration,
    /// Retries after the initial attempt (default 1).
    pub retries: u32,
    /// Retry backoff policy (default `Fixed { delay: Duration::ZERO }`).
    pub retry_policy: RetryPolicy,
    /// Randomness seam (default SystemRng).
    pub rng: Arc<dyn Rng>,
}

impl CommunityConfig {
    /// Creates a community configuration targeting `host` on port `161`.
    #[must_use]
    pub fn new(host: impl Into<String>, community: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            community: community.into(),
            ..Self::default()
        }
    }

    /// Creates a community configuration targeting `host` on trap port `162`.
    #[must_use]
    pub fn for_notifier(host: impl Into<String>, community: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: 162,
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

    /// Sets the retry backoff policy applied between timed-out attempts.
    #[must_use]
    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Sets the randomness source.
    #[must_use]
    pub fn with_rng(mut self, rng: Arc<dyn Rng>) -> Self {
        self.rng = rng;
        self
    }
}

impl std::fmt::Debug for CommunityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommunityConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("community", &"<redacted>")
            .field("timeout", &self.timeout)
            .field("retries", &self.retries)
            .field("retry_policy", &self.retry_policy)
            .finish()
    }
}

impl Default for CommunityConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 161,
            community: "public".to_string(),
            timeout: Duration::from_secs(2),
            retries: 1,
            retry_policy: RetryPolicy::default(),
            rng: Arc::new(SystemRng),
        }
    }
}

/// Community-based security model for v1/v2c.
#[derive(Clone, PartialEq, Eq)]
pub struct CommunityModel {
    community: Vec<u8>,
    version: SnmpVersion,
}

impl std::fmt::Debug for CommunityModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommunityModel")
            .field("community", &"<redacted>")
            .field("version", &self.version)
            .finish()
    }
}

impl CommunityModel {
    /// Creates a community model for a specific SNMP version (`V1` or `V2c`).
    pub fn new(community: Vec<u8>, version: SnmpVersion) -> Result<Self, Error> {
        if version == SnmpVersion::V3 {
            return Err(Error::InvalidInput(
                "CommunityModel cannot be constructed for SNMPv3".to_string(),
            ));
        }
        Ok(Self { community, version })
    }

    /// Creates a community model from a typed [`CommunityVersion`].
    #[must_use]
    pub fn from_version(community: Vec<u8>, version: CommunityVersion) -> Self {
        Self {
            community,
            version: version.into(),
        }
    }

    /// The community bytes.
    #[must_use]
    pub fn community(&self) -> &[u8] {
        &self.community
    }

    /// The SNMP version this model wraps.
    #[must_use]
    pub fn version(&self) -> SnmpVersion {
        self.version
    }

    /// Wraps a PDU into a v1/v2c message datagram.
    pub fn wrap_pdu(&self, pdu: &Pdu) -> Result<Vec<u8>, Error> {
        encode_message_parts(self.version, &self.community, pdu).map_err(Error::Protocol)
    }

    /// Validates an inbound datagram against this community and version.
    pub fn unwrap_message(&self, data: &[u8]) -> UnwrapOutcome {
        let message = match decode_message(data) {
            Ok(message) => message,
            Err(error) => return UnwrapOutcome::Malformed(error),
        };
        if message.version != self.version {
            return UnwrapOutcome::NotForUs;
        }
        if message.community.ct_eq(&self.community).unwrap_u8() != 1 {
            return UnwrapOutcome::NotForUs;
        }
        UnwrapOutcome::Ok(message.pdu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::message::SnmpVersion;
    use crate::codec::pdu::StandardPduKind;
    use crate::types::oid::Oid;
    use crate::types::value::SnmpValue;
    use crate::types::varbind::VarBind;

    fn test_oid(arcs: &[u32]) -> Oid {
        Oid::from_arcs(arcs).unwrap()
    }

    fn get_pdu(request_id: i32) -> Pdu {
        Pdu::standard(
            StandardPduKind::GetRequest,
            request_id,
            vec![VarBind::new(
                test_oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]),
                SnmpValue::Null,
            )],
        )
    }

    #[test]
    fn wrap_and_unwrap_roundtrip() {
        let model = CommunityModel::new(b"public".to_vec(), SnmpVersion::V2c).unwrap();
        let wrapped = model.wrap_pdu(&get_pdu(7)).unwrap();
        match model.unwrap_message(&wrapped) {
            UnwrapOutcome::Ok(pdu) => assert_eq!(pdu.request_id(), 7),
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    fn wrong_community_is_not_for_us() {
        let model = CommunityModel::new(b"public".to_vec(), SnmpVersion::V2c).unwrap();
        let other = CommunityModel::new(b"private".to_vec(), SnmpVersion::V2c).unwrap();
        let wrapped = other.wrap_pdu(&get_pdu(7)).unwrap();
        assert_eq!(model.unwrap_message(&wrapped), UnwrapOutcome::NotForUs);
    }

    #[test]
    fn wrong_version_is_not_for_us() {
        let v1 = CommunityModel::new(b"public".to_vec(), SnmpVersion::V1).unwrap();
        let v2c = CommunityModel::new(b"public".to_vec(), SnmpVersion::V2c).unwrap();
        let wrapped = v2c.wrap_pdu(&get_pdu(7)).unwrap();
        assert_eq!(v1.unwrap_message(&wrapped), UnwrapOutcome::NotForUs);
    }

    #[test]
    fn malformed_datagram_is_malformed() {
        let model = CommunityModel::new(b"public".to_vec(), SnmpVersion::V2c).unwrap();
        match model.unwrap_message(b"\x02\x01\x01") {
            UnwrapOutcome::Malformed(_) => {}
            other => panic!("expected Malformed, got {other:?}"),
        }
    }

    #[test]
    fn rejects_v3_version() {
        assert!(matches!(
            CommunityModel::new(b"public".to_vec(), SnmpVersion::V3),
            Err(Error::InvalidInput(_))
        ));
    }
}
