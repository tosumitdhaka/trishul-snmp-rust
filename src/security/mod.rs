//! SNMP security models ([`SecurityModel`]: community v1/v2c and v3 USM) and [`UnwrapOutcome`].

pub mod community;
#[cfg(feature = "v3")]
pub mod usm;

use std::future::Future;
use std::pin::Pin;

use crate::codec::message::SnmpVersion;
use crate::codec::pdu::Pdu;
use crate::error::{EngineReport, Error, ProtocolError};
use crate::security::community::CommunityModel;
#[cfg(feature = "v3")]
use crate::security::usm::UsmModel;

/// Typed outcome of `unwrap_message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnwrapOutcome {
    /// The message decoded and passed security checks.
    Ok(Pdu),
    /// Wrong community/user/engine: silently skip.
    NotForUs,
    /// Structurally malformed; listeners count and drop, dispatchers skip.
    Malformed(ProtocolError),
    /// HMAC mismatch; surfaces, never swallowed as `NotForUs`.
    AuthFailed,
    /// `usmStatsNotInTimeWindows` REPORT; the model already adopted the state.
    EngineRecoveryPending,
}

/// Narrow transport seam for security-layer pre-session exchanges (such as USM
/// engine discovery), keeping `security` independent of `transport`.
#[allow(dead_code)]
pub(crate) trait RawExchange: Send + Sync {
    fn send_raw_and_receive<'a>(
        &'a self,
        datagram: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, Error>> + Send + 'a>>;
}

/// The security layer behind the dispatcher's send/receive loop.
#[derive(Clone)]
pub enum SecurityModel {
    /// Community-based security for v1/v2c.
    Community(CommunityModel),
    /// USM security for v3.
    #[cfg(feature = "v3")]
    Usm(Box<UsmModel>),
}

impl SecurityModel {
    /// Wraps a PDU into a ready-to-send datagram.
    pub fn wrap_pdu(&self, pdu: &Pdu) -> Result<Vec<u8>, Error> {
        match self {
            SecurityModel::Community(model) => model.wrap_pdu(pdu),
            #[cfg(feature = "v3")]
            SecurityModel::Usm(model) => model.wrap_pdu(pdu),
        }
    }

    /// Wraps a PDU into a ready-to-send datagram, also returning the SNMPv3
    /// `msgID` directly when using USM (avoiding a redundant BER re-decode).
    pub(crate) fn wrap_pdu_with_msg_id(&self, pdu: &Pdu) -> Result<(Vec<u8>, Option<u32>), Error> {
        match self {
            SecurityModel::Community(model) => model.wrap_pdu(pdu).map(|b| (b, None)),
            #[cfg(feature = "v3")]
            SecurityModel::Usm(model) => model
                .wrap_pdu_with_msg_id(pdu)
                .map(|(b, mid)| (b, Some(mid))),
        }
    }

    /// Validates an inbound datagram and extracts the PDU, if any.
    pub fn unwrap_message(&self, data: &[u8]) -> UnwrapOutcome {
        match self {
            SecurityModel::Community(model) => model.unwrap_message(data),
            #[cfg(feature = "v3")]
            SecurityModel::Usm(model) => model.unwrap_message(data),
        }
    }

    /// Prepares the security layer: USM performs RFC 3414 discovery;
    /// community is a no-op.
    #[allow(unused_variables)]
    pub(crate) async fn prepare(&self, exchange: &dyn RawExchange) -> Result<(), Error> {
        match self {
            SecurityModel::Community(_) => Ok(()),
            #[cfg(feature = "v3")]
            SecurityModel::Usm(model) => model.prepare(exchange).await,
        }
    }

    /// Clears cached peer engine state and re-runs RFC 3414 discovery for USM
    /// sessions; no-op for community sessions.
    #[allow(unused_variables)]
    pub(crate) async fn rediscover_engine(&self, exchange: &dyn RawExchange) -> Result<(), Error> {
        match self {
            SecurityModel::Community(_) => Ok(()),
            #[cfg(feature = "v3")]
            SecurityModel::Usm(model) => model.rediscover_engine(exchange).await,
        }
    }

    /// Claims a pending engine-recovery report (community: never).
    #[must_use]
    pub fn take_recovery(&self) -> Option<EngineReport> {
        match self {
            SecurityModel::Community(_) => None,
            #[cfg(feature = "v3")]
            SecurityModel::Usm(model) => model.take_recovery(),
        }
    }

    /// Claims a pending engine-recovery report for a specific SNMPv3 `msg_id`
    /// (community: never).
    #[must_use]
    pub(crate) fn take_recovery_for_msg_id(
        &self,
        #[cfg_attr(not(feature = "v3"), allow(unused_variables))] msg_id: u32,
    ) -> Option<EngineReport> {
        match self {
            SecurityModel::Community(_) => None,
            #[cfg(feature = "v3")]
            SecurityModel::Usm(model) => model.take_recovery_for_msg_id(msg_id),
        }
    }

    /// The SNMP version this security model speaks.
    #[must_use]
    pub fn version(&self) -> SnmpVersion {
        match self {
            SecurityModel::Community(model) => model.version(),
            #[cfg(feature = "v3")]
            SecurityModel::Usm(model) => model.version(),
        }
    }
}

impl From<CommunityModel> for SecurityModel {
    fn from(model: CommunityModel) -> Self {
        SecurityModel::Community(model)
    }
}

#[cfg(feature = "v3")]
impl From<UsmModel> for SecurityModel {
    fn from(model: UsmModel) -> Self {
        SecurityModel::Usm(Box::new(model))
    }
}
