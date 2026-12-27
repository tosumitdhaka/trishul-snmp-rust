//! v1/v2c SnmpMessage

use crate::codec::pdu::{Pdu, PduKind, decode_pdu_at, write_pdu};
use crate::codec::types_codec::{decode_signed_content, write_signed_tlv};
use crate::codec::{BerWriter, expect_end, expect_tlv, expect_tlv_exact};
use crate::error::ProtocolError;
use crate::types::value::SnmpValue;

const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_SEQUENCE: u8 = 0x30;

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
    #[inline]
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
/// Community strings are treated as raw bytes with no implicit latin-1 decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnmpMessage {
    /// The message version.
    pub version: SnmpVersion,
    /// The community string, bytewise.
    pub community: Vec<u8>,
    /// The enclosed PDU.
    pub pdu: Pdu,
}

fn validate_v1_v2c_message(version: SnmpVersion, pdu: &Pdu) -> Result<(), ProtocolError> {
    match version {
        SnmpVersion::V1 => {
            if matches!(
                pdu.kind(),
                PduKind::GetBulkRequest
                    | PduKind::InformRequest
                    | PduKind::SnmpV2Trap
                    | PduKind::Report
            ) {
                return Err(ProtocolError::new(format!(
                    "PDU {:?} is not valid in SNMPv1",
                    pdu.kind()
                )));
            }
            for vb in pdu.varbinds() {
                if matches!(
                    vb.value,
                    SnmpValue::Counter64(_)
                        | SnmpValue::NoSuchObject
                        | SnmpValue::NoSuchInstance
                        | SnmpValue::EndOfMibView
                ) {
                    return Err(ProtocolError::new(format!(
                        "Value {} is not valid in SNMPv1",
                        vb.value.type_name()
                    )));
                }
            }
        }
        SnmpVersion::V2c => {
            if pdu.kind() == PduKind::Trap {
                return Err(ProtocolError::new(
                    "SNMPv1 Trap-PDU (0xA4) is not valid in SNMPv2c",
                ));
            }
        }
        SnmpVersion::V3 => {}
    }
    Ok(())
}

/// Encodes a v1/v2c message by borrowing `community` and `pdu` into a single
/// `BerWriter` buffer with zero intermediate clones.
pub fn encode_message_parts(
    version: SnmpVersion,
    community: &[u8],
    pdu: &Pdu,
) -> Result<Vec<u8>, ProtocolError> {
    if version == SnmpVersion::V3 {
        // v3 messages use the codec::v3 envelope; SnmpMessage is v1/v2c only.
        return Err(ProtocolError::new(
            "SNMPv3 messages use the codec::v3 envelope, not SnmpMessage",
        ));
    }
    validate_v1_v2c_message(version, pdu)?;
    let expected_body = 24 + community.len() + pdu.varbinds().len() * 28;
    let mut writer = BerWriter::with_capacity(expected_body + 32);
    writer.write_tlv_with_hint(TAG_SEQUENCE, expected_body, |w| {
        write_signed_tlv(w, TAG_INTEGER, version.to_wire())?;
        w.write_tlv(TAG_OCTET_STRING, community)?;
        write_pdu(w, pdu)
    })?;
    Ok(writer.into_vec())
}

/// Encodes a v1/v2c message to BER bytes.
pub fn encode_message(message: &SnmpMessage) -> Result<Vec<u8>, ProtocolError> {
    encode_message_parts(message.version, &message.community, &message.pdu)
}

/// Decodes a BER-encoded v1/v2c message, borrowing the `community` slice
/// directly from `data` without allocating a `Vec<u8>`.
pub(crate) fn decode_message_ref(data: &[u8]) -> Result<(SnmpVersion, &[u8], Pdu), ProtocolError> {
    let content = expect_tlv_exact(data, TAG_SEQUENCE, "SNMP message SEQUENCE")?;

    let (ver_bytes, offset) = expect_tlv(content, 0, TAG_INTEGER, "INTEGER")?;
    let raw_version = decode_signed_content(ver_bytes)?;
    let version = match raw_version {
        0 => SnmpVersion::V1,
        1 => SnmpVersion::V2c,
        other => {
            return Err(ProtocolError::new(format!(
                "Unsupported SNMP version {other}"
            )));
        }
    };

    let (community_bytes, offset) = expect_tlv(content, offset, TAG_OCTET_STRING, "OCTET STRING")?;
    let (pdu, offset) = decode_pdu_at(content, offset)?;
    expect_end(content, offset)?;

    validate_v1_v2c_message(version, &pdu)?;

    Ok((version, community_bytes, pdu))
}

/// Decodes a BER-encoded v1/v2c message using a single-pass zero-copy slice
/// decoder with trailing-content rejection.
pub fn decode_message(data: &[u8]) -> Result<SnmpMessage, ProtocolError> {
    let (version, community_bytes, pdu) = decode_message_ref(data)?;
    Ok(SnmpMessage {
        version,
        community: community_bytes.to_vec(),
        pdu,
    })
}
