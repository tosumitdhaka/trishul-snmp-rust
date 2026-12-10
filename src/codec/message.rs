//! v1/v2c SnmpMessage (← message.py)

use rasn::prelude::*;
use rasn::types::OctetString;

use crate::codec::pdu::{Pdu, RawPdu};
use crate::error::ProtocolError;

/// SNMP message version (wire integers 0 | 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnmpVersion {
    /// SNMPv1.
    V1,
    /// SNMPv2c.
    V2c,
    /// SNMPv3 — used as the client flavor tag; v3 messages never flow
    /// through `SnmpMessage` (the v3 envelope is `codec::v3`).
    V3,
}

impl SnmpVersion {
    /// The wire version integer.
    #[must_use]
    pub fn to_wire(self) -> i64 {
        match self {
            Self::V1 => 0,
            Self::V2c => 1,
            // v3 messages use the codec::v3 envelope; to_wire is never
            // reached for V3 (SnmpMessage.encode rejects it defensively).
            Self::V3 => 3,
        }
    }
}

/// Low-level SNMP v1/v2c message.
///
/// The community is bytewise (`Vec<u8>`): there is no latin-1 fallback
/// (locked decision, docs/architecture.md §1 and §8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnmpMessage {
    /// The message version.
    pub version: SnmpVersion,
    /// The community string, bytewise.
    pub community: Vec<u8>,
    /// The enclosed PDU.
    pub pdu: Pdu,
}

/// rasn wire model of the message: INTEGER version, OCTET STRING community,
/// PDU choice.
#[derive(AsnType, Decode, Encode)]
struct RawMessage {
    version: i64,
    community: OctetString,
    pdu: RawPdu,
}

/// Encodes a v1/v2c message to BER bytes (← message.py:encode_message).
pub fn encode_message(message: &SnmpMessage) -> Result<Vec<u8>, ProtocolError> {
    if message.version == SnmpVersion::V3 {
        // v3 messages use the codec::v3 envelope; SnmpMessage is v1/v2c only.
        return Err(ProtocolError::new(
            "SNMPv3 messages use the codec::v3 envelope, not SnmpMessage",
        ));
    }
    let raw = RawMessage {
        version: message.version.to_wire(),
        community: OctetString::from(message.community.clone()),
        pdu: message.pdu.to_raw()?,
    };
    rasn::ber::encode(&raw).map_err(|e| ProtocolError::new(e.to_string()))
}

/// Decodes a BER-encoded v1/v2c message under DER options (indefinite-length
/// and constructed-OCTET-STRING rejection) with a trailing-content shim
/// (← message.py:decode_message, §5.3a).
pub fn decode_message(data: &[u8]) -> Result<SnmpMessage, ProtocolError> {
    if data.is_empty() {
        return Err(ProtocolError::new("BER tag is truncated"));
    }
    let tag = data[0];
    if tag != 0x30 {
        return Err(ProtocolError::new(format!(
            "Expected SNMP message SEQUENCE, found 0x{tag:02x}"
        )));
    }
    let raw = crate::codec::decode_der::<RawMessage>(data)?;
    let version = match raw.version {
        0 => SnmpVersion::V1,
        1 => SnmpVersion::V2c,
        other => {
            return Err(ProtocolError::new(format!(
                "Unsupported SNMP version {other}"
            )));
        }
    };
    let pdu = raw.pdu.into_pdu()?;
    match version {
        SnmpVersion::V1 => {
            if matches!(
                pdu.kind(),
                crate::codec::pdu::PduKind::GetBulkRequest
                    | crate::codec::pdu::PduKind::InformRequest
                    | crate::codec::pdu::PduKind::SnmpV2Trap
                    | crate::codec::pdu::PduKind::Report
            ) {
                return Err(ProtocolError::new(format!(
                    "PDU {:?} is not valid in SNMPv1",
                    pdu.kind()
                )));
            }
            for vb in pdu.varbinds() {
                if matches!(
                    vb.value,
                    crate::types::value::SnmpValue::Counter64(_)
                        | crate::types::value::SnmpValue::NoSuchObject
                        | crate::types::value::SnmpValue::NoSuchInstance
                        | crate::types::value::SnmpValue::EndOfMibView
                ) {
                    return Err(ProtocolError::new(format!(
                        "Value {} is not valid in SNMPv1",
                        vb.value.type_name()
                    )));
                }
            }
        }
        SnmpVersion::V2c => {
            if pdu.kind() == crate::codec::pdu::PduKind::Trap {
                return Err(ProtocolError::new(
                    "SNMPv1 Trap-PDU (0xA4) is not valid in SNMPv2c",
                ));
            }
        }
        SnmpVersion::V3 => {}
    }
    Ok(SnmpMessage {
        version,
        community: raw.community.as_ref().to_vec(),
        pdu,
    })
}
