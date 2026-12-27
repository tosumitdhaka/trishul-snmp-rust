//! Pdu, PduKind, StandardPduKind, V1TrapFields

use std::net::Ipv4Addr;

use crate::codec::types_codec::{
    decode_ip_address, decode_oid_content, decode_signed_content, decode_unsigned, decode_value_at,
    write_oid_tlv, write_signed_tlv, write_unsigned_tlv, write_value_tlv,
};
use crate::codec::{BerWriter, decode_tlv, expect_end, expect_tlv};
use crate::error::ProtocolError;
use crate::types::oid::Oid;
use crate::types::varbind::{ErrorStatus, VarBind};

const TAG_INTEGER: u8 = 0x02;
const TAG_OBJECT_IDENTIFIER: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_IP_ADDRESS: u8 = 0x40;
const TAG_TIMETICKS: u8 = 0x43;

/// SNMP PDU kinds, one per wire tag 0xA0-0xA8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PduKind {
    /// GetRequest-PDU (0xA0).
    GetRequest,
    /// GetNextRequest-PDU (0xA1).
    GetNextRequest,
    /// Response-PDU (0xA2).
    Response,
    /// SetRequest-PDU (0xA3).
    SetRequest,
    /// SNMPv1 Trap-PDU (0xA4).
    Trap,
    /// GetBulkRequest-PDU (0xA5).
    GetBulkRequest,
    /// InformRequest-PDU (0xA6).
    InformRequest,
    /// SNMPv2-Trap-PDU (0xA7).
    SnmpV2Trap,
    /// Report-PDU (0xA8).
    Report,
}

impl PduKind {
    /// The wire tag byte (0xA0-0xA8) for this kind.
    #[inline]
    #[must_use]
    pub fn to_raw_tag(self) -> u8 {
        0xA0 + self as u8
    }

    /// Maps a wire tag byte to a kind, if supported.
    #[inline]
    #[must_use]
    pub fn from_raw_tag(tag: u8) -> Option<Self> {
        match tag {
            0xA0 => Some(Self::GetRequest),
            0xA1 => Some(Self::GetNextRequest),
            0xA2 => Some(Self::Response),
            0xA3 => Some(Self::SetRequest),
            0xA4 => Some(Self::Trap),
            0xA5 => Some(Self::GetBulkRequest),
            0xA6 => Some(Self::InformRequest),
            0xA7 => Some(Self::SnmpV2Trap),
            0xA8 => Some(Self::Report),
            _ => None,
        }
    }
}

/// Standard (non-Bulk, non-v1-Trap) PDU kinds sharing `(request_id, error_status, error_index)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandardPduKind {
    /// GetRequest-PDU (0xA0).
    GetRequest,
    /// GetNextRequest-PDU (0xA1).
    GetNextRequest,
    /// Response-PDU (0xA2).
    Response,
    /// SetRequest-PDU (0xA3).
    SetRequest,
    /// InformRequest-PDU (0xA6).
    InformRequest,
    /// SNMPv2-Trap-PDU (0xA7).
    SnmpV2Trap,
    /// Report-PDU (0xA8).
    Report,
}

impl From<StandardPduKind> for PduKind {
    #[inline]
    fn from(kind: StandardPduKind) -> Self {
        match kind {
            StandardPduKind::GetRequest => Self::GetRequest,
            StandardPduKind::GetNextRequest => Self::GetNextRequest,
            StandardPduKind::Response => Self::Response,
            StandardPduKind::SetRequest => Self::SetRequest,
            StandardPduKind::InformRequest => Self::InformRequest,
            StandardPduKind::SnmpV2Trap => Self::SnmpV2Trap,
            StandardPduKind::Report => Self::Report,
        }
    }
}

/// v1 Trap-PDU (0xA4, RFC 1157) fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V1TrapFields {
    /// enterprise OID.
    pub enterprise: Oid,
    /// agent-addr.
    pub agent_addr: Ipv4Addr,
    /// generic-trap, validated 0..=6.
    pub generic_trap: u8,
    /// specific-trap.
    pub specific_trap: i32,
    /// timestamp (TimeTicks).
    pub timestamp: u32,
}

/// A decoded/encodable SNMP PDU.
///
/// Algebraic enum ensuring invalid field combinations (such as a v1 `Trap`
/// without `V1TrapFields` or a `GetRequest` with `V1TrapFields`) are
/// unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pdu {
    /// Standard request/response/notification/report PDU.
    Standard {
        /// PDU tag kind.
        kind: StandardPduKind,
        /// Request identifier.
        request_id: i32,
        /// Error status code.
        error_status: i32,
        /// 1-based varbind index of an error, or 0.
        error_index: i32,
        /// Variable bindings.
        varbinds: Vec<VarBind>,
    },
    /// SNMPv2c/v3 GetBulkRequest-PDU (0xA5).
    Bulk {
        /// Request identifier.
        request_id: i32,
        /// Number of non-repeating leading varbinds.
        non_repeaters: i32,
        /// Maximum repetitions for each repeating varbind.
        max_repetitions: i32,
        /// Variable bindings.
        varbinds: Vec<VarBind>,
    },
    /// SNMPv1 Trap-PDU (0xA4).
    V1Trap {
        /// SNMPv1 trap header fields.
        fields: V1TrapFields,
        /// Variable bindings.
        varbinds: Vec<VarBind>,
    },
}

impl Pdu {
    /// Builds a standard PDU with `error_status = 0` and `error_index = 0`.
    #[must_use]
    pub fn standard(kind: StandardPduKind, request_id: i32, varbinds: Vec<VarBind>) -> Self {
        Self::Standard {
            kind,
            request_id,
            error_status: 0,
            error_index: 0,
            varbinds,
        }
    }

    /// Builds a `Response` PDU.
    #[must_use]
    pub fn response(
        request_id: i32,
        error_status: i32,
        error_index: i32,
        varbinds: Vec<VarBind>,
    ) -> Self {
        Self::Standard {
            kind: StandardPduKind::Response,
            request_id,
            error_status,
            error_index,
            varbinds,
        }
    }

    /// Builds a `GetBulkRequest` PDU.
    #[must_use]
    pub fn bulk(
        request_id: i32,
        non_repeaters: i32,
        max_repetitions: i32,
        varbinds: Vec<VarBind>,
    ) -> Self {
        Self::Bulk {
            request_id,
            non_repeaters,
            max_repetitions,
            varbinds,
        }
    }

    /// Builds a v1 `Trap` PDU.
    #[must_use]
    pub fn v1_trap(fields: V1TrapFields, varbinds: Vec<VarBind>) -> Self {
        Self::V1Trap { fields, varbinds }
    }

    /// Builds a `Pdu` from a `PduKind` and raw fields.
    pub fn from_kind(
        kind: PduKind,
        request_id: i32,
        error_status: i32,
        error_index: i32,
        varbinds: Vec<VarBind>,
    ) -> Result<Self, ProtocolError> {
        let std_kind = match kind {
            PduKind::GetRequest => StandardPduKind::GetRequest,
            PduKind::GetNextRequest => StandardPduKind::GetNextRequest,
            PduKind::Response => StandardPduKind::Response,
            PduKind::SetRequest => StandardPduKind::SetRequest,
            PduKind::InformRequest => StandardPduKind::InformRequest,
            PduKind::SnmpV2Trap => StandardPduKind::SnmpV2Trap,
            PduKind::Report => StandardPduKind::Report,
            PduKind::GetBulkRequest => {
                return Ok(Self::Bulk {
                    request_id,
                    non_repeaters: error_status,
                    max_repetitions: error_index,
                    varbinds,
                });
            }
            PduKind::Trap => {
                return Err(ProtocolError::new("Trap PDU requires v1_trap fields"));
            }
        };
        Ok(Self::Standard {
            kind: std_kind,
            request_id,
            error_status,
            error_index,
            varbinds,
        })
    }

    /// The wire [`PduKind`] of this PDU.
    #[inline]
    #[must_use]
    pub fn kind(&self) -> PduKind {
        match self {
            Self::Standard { kind, .. } => (*kind).into(),
            Self::Bulk { .. } => PduKind::GetBulkRequest,
            Self::V1Trap { .. } => PduKind::Trap,
        }
    }

    /// The request id (`0` for v1 `Trap` PDUs).
    #[inline]
    #[must_use]
    pub fn request_id(&self) -> i32 {
        match self {
            Self::Standard { request_id, .. } | Self::Bulk { request_id, .. } => *request_id,
            Self::V1Trap { .. } => 0,
        }
    }

    /// Raw error-status (or `non_repeaters` for `Bulk`, `0` for `V1Trap`).
    #[inline]
    #[must_use]
    pub fn error_status(&self) -> i32 {
        match self {
            Self::Standard { error_status, .. } => *error_status,
            Self::Bulk { non_repeaters, .. } => *non_repeaters,
            Self::V1Trap { .. } => 0,
        }
    }

    /// Raw error-index (or `max_repetitions` for `Bulk`, `0` for `V1Trap`).
    #[inline]
    #[must_use]
    pub fn error_index(&self) -> i32 {
        match self {
            Self::Standard { error_index, .. } => *error_index,
            Self::Bulk {
                max_repetitions, ..
            } => *max_repetitions,
            Self::V1Trap { .. } => 0,
        }
    }

    /// GETBULK non-repeaters, with negative values saturated to 0.
    #[must_use]
    pub fn non_repeaters(&self) -> u32 {
        u32::try_from(self.error_status()).unwrap_or(0)
    }

    /// GETBULK max-repetitions, with negative values saturated to 0.
    #[must_use]
    pub fn max_repetitions(&self) -> u32 {
        u32::try_from(self.error_index()).unwrap_or(0)
    }

    /// Borrowed varbind slice.
    #[inline]
    #[must_use]
    pub fn varbinds(&self) -> &[VarBind] {
        match self {
            Self::Standard { varbinds, .. }
            | Self::Bulk { varbinds, .. }
            | Self::V1Trap { varbinds, .. } => varbinds,
        }
    }

    /// Mutable reference to the varbind list.
    #[inline]
    pub fn varbinds_mut(&mut self) -> &mut Vec<VarBind> {
        match self {
            Self::Standard { varbinds, .. }
            | Self::Bulk { varbinds, .. }
            | Self::V1Trap { varbinds, .. } => varbinds,
        }
    }

    /// Consumes the PDU and returns its varbinds.
    #[inline]
    #[must_use]
    pub fn into_varbinds(self) -> Vec<VarBind> {
        match self {
            Self::Standard { varbinds, .. }
            | Self::Bulk { varbinds, .. }
            | Self::V1Trap { varbinds, .. } => varbinds,
        }
    }

    /// v1 Trap fields if this is [`Pdu::V1Trap`].
    #[must_use]
    pub fn v1_trap_fields(&self) -> Option<&V1TrapFields> {
        match self {
            Self::V1Trap { fields, .. } => Some(fields),
            _ => None,
        }
    }
}

/// Validates v1 trap generic-trap (`0..=6`) and specific-trap (`>= 0`, `i32`).
fn validate_trap_fields(generic_trap: i64, specific_trap: i64) -> Result<(u8, i32), ProtocolError> {
    let generic = u8::try_from(generic_trap)
        .ok()
        .filter(|value| *value <= 6)
        .ok_or_else(|| {
            ProtocolError::new(format!("Unsupported generic-trap value {generic_trap}"))
        })?;
    let specific = i32::try_from(specific_trap)
        .ok()
        .filter(|value| *value >= 0)
        .ok_or_else(|| {
            ProtocolError::new(format!("specific-trap out of range: {specific_trap}"))
        })?;
    Ok((generic, specific))
}

#[inline]
pub(crate) fn write_pdu(writer: &mut BerWriter, pdu: &Pdu) -> Result<(), ProtocolError> {
    match pdu {
        Pdu::V1Trap { fields, varbinds } => {
            validate_trap_fields(
                i64::from(fields.generic_trap),
                i64::from(fields.specific_trap),
            )?;
            writer.write_tlv_with(PduKind::Trap.to_raw_tag(), |w| {
                write_oid_tlv(w, &fields.enterprise)?;
                w.write_byte(TAG_IP_ADDRESS);
                w.write_byte(0x04);
                w.write_bytes(&fields.agent_addr.octets());
                write_signed_tlv(w, TAG_INTEGER, i64::from(fields.generic_trap))?;
                write_signed_tlv(w, TAG_INTEGER, i64::from(fields.specific_trap))?;
                write_unsigned_tlv(w, TAG_TIMETICKS, u64::from(fields.timestamp))?;
                write_varbinds(w, varbinds)
            })
        }
        Pdu::Bulk {
            request_id,
            non_repeaters,
            max_repetitions,
            varbinds,
        } => writer.write_tlv_with(PduKind::GetBulkRequest.to_raw_tag(), |w| {
            write_signed_tlv(w, TAG_INTEGER, i64::from(*request_id))?;
            write_signed_tlv(w, TAG_INTEGER, i64::from(*non_repeaters))?;
            write_signed_tlv(w, TAG_INTEGER, i64::from(*max_repetitions))?;
            write_varbinds(w, varbinds)
        }),
        Pdu::Standard {
            kind,
            request_id,
            error_status,
            error_index,
            varbinds,
        } => {
            let tag = PduKind::from(*kind).to_raw_tag();
            let expected_body = 16 + varbinds.len() * 26;
            writer.write_tlv_with_hint(tag, expected_body, |w| {
                write_signed_tlv(w, TAG_INTEGER, i64::from(*request_id))?;
                write_signed_tlv(w, TAG_INTEGER, i64::from(*error_status))?;
                write_signed_tlv(w, TAG_INTEGER, i64::from(*error_index))?;
                write_varbinds(w, varbinds)
            })
        }
    }
}

#[inline]
fn write_varbinds(writer: &mut BerWriter, varbinds: &[VarBind]) -> Result<(), ProtocolError> {
    let expected_body = varbinds.len() * 24;
    writer.write_tlv_with_hint(TAG_SEQUENCE, expected_body, |w| {
        for vb in varbinds {
            w.write_tlv_with(TAG_SEQUENCE, |w| {
                write_oid_tlv(w, &vb.oid)?;
                write_value_tlv(w, &vb.value)
            })?;
        }
        Ok(())
    })
}

/// Encodes a PDU to BER bytes.
pub fn encode_pdu(pdu: &Pdu) -> Result<Vec<u8>, ProtocolError> {
    let mut writer = BerWriter::with_capacity(64 + pdu.varbinds().len() * 32);
    write_pdu(&mut writer, pdu)?;
    Ok(writer.into_vec())
}

/// Decodes a BER-encoded PDU at `offset`, returning `(pdu, next_offset)`.
#[inline]
pub(crate) fn decode_pdu_at(data: &[u8], offset: usize) -> Result<(Pdu, usize), ProtocolError> {
    let (tag, content, end) = decode_tlv(data, offset)?;
    let pdu = decode_pdu_content(tag, content)?;
    Ok((pdu, end))
}

/// Decodes a PDU from its tag byte and content slice.
#[inline]
pub(crate) fn decode_pdu_content(tag: u8, content: &[u8]) -> Result<Pdu, ProtocolError> {
    let kind = PduKind::from_raw_tag(tag)
        .ok_or_else(|| ProtocolError::new(format!("Unsupported PDU tag 0x{tag:02x}")))?;

    if kind == PduKind::Trap {
        let mut inner = 0usize;
        let (enterprise_bytes, next) =
            expect_tlv(content, inner, TAG_OBJECT_IDENTIFIER, "OBJECT IDENTIFIER")?;
        let enterprise = decode_oid_content(enterprise_bytes)?;
        inner = next;

        let (ip_bytes, next) = expect_tlv(content, inner, TAG_IP_ADDRESS, "IpAddress")?;
        let agent_addr = decode_ip_address(ip_bytes)?;
        inner = next;

        let (generic_raw, next) = decode_int64(content, inner)?;
        inner = next;
        let (specific_raw, next) = decode_int64(content, inner)?;
        inner = next;
        let (generic_trap, specific_trap) = validate_trap_fields(generic_raw, specific_raw)?;

        let (ts_bytes, next) = expect_tlv(content, inner, TAG_TIMETICKS, "TimeTicks")?;
        let timestamp = decode_unsigned(ts_bytes, u64::from(u32::MAX), "TimeTicks")? as u32;
        inner = next;

        let (varbinds, next) = decode_varbind_list(content, inner)?;
        expect_end(content, next)?;
        return Ok(Pdu::V1Trap {
            fields: V1TrapFields {
                enterprise,
                agent_addr,
                generic_trap,
                specific_trap,
                timestamp,
            },
            varbinds,
        });
    }

    let mut inner = 0usize;
    let (req_raw, next) = decode_int64(content, inner)?;
    let request_id = i32::try_from(req_raw)
        .map_err(|_| ProtocolError::new(format!("request-id {req_raw} out of i32 range")))?;
    inner = next;

    let (status_raw, next) = decode_int64(content, inner)?;
    let error_status = i32::try_from(status_raw)
        .map_err(|_| ProtocolError::new(format!("error-status {status_raw} out of i32 range")))?;
    inner = next;

    let (index_raw, next) = decode_int64(content, inner)?;
    let error_index = i32::try_from(index_raw)
        .map_err(|_| ProtocolError::new(format!("error-index {index_raw} out of i32 range")))?;
    inner = next;

    let (varbinds, next) = decode_varbind_list(content, inner)?;
    expect_end(content, next)?;

    Pdu::from_kind(kind, request_id, error_status, error_index, varbinds)
}

#[inline]
fn decode_int64(data: &[u8], offset: usize) -> Result<(i64, usize), ProtocolError> {
    let (content, next) = expect_tlv(data, offset, TAG_INTEGER, "INTEGER")?;
    let val = decode_signed_content(content)?;
    Ok((val, next))
}

#[inline]
fn decode_varbind_list(data: &[u8], offset: usize) -> Result<(Vec<VarBind>, usize), ProtocolError> {
    let (list_content, list_end) = expect_tlv(data, offset, TAG_SEQUENCE, "VarBindList SEQUENCE")?;
    // Typical VarBind is >= 14 bytes; estimate capacity to avoid reallocs
    let mut varbinds = Vec::with_capacity((list_content.len() / 16).max(1));
    let mut pos = 0usize;
    while pos < list_content.len() {
        let (vb_content, vb_end) = expect_tlv(list_content, pos, TAG_SEQUENCE, "VarBind SEQUENCE")?;
        let (oid_bytes, val_offset) =
            expect_tlv(vb_content, 0, TAG_OBJECT_IDENTIFIER, "OBJECT IDENTIFIER")?;
        let oid = decode_oid_content(oid_bytes)?;
        let (value, end_in_vb) = decode_value_at(vb_content, val_offset)?;
        expect_end(vb_content, end_in_vb)?;
        varbinds.push(VarBind::new(oid, value));
        pos = vb_end;
    }
    Ok((varbinds, list_end))
}

/// Decodes a BER-encoded PDU under DER options, with trailing-content rejection.
pub fn decode_pdu(data: &[u8]) -> Result<Pdu, ProtocolError> {
    let (pdu, end) = decode_pdu_at(data, 0)?;
    expect_end(data, end)?;
    Ok(pdu)
}

/// Converts a raw PDU error-status integer to the enum.
pub fn response_error_status(status: i32) -> Result<ErrorStatus, ProtocolError> {
    ErrorStatus::from_raw(status)
        .ok_or_else(|| ProtocolError::new(format!("Unsupported SNMP error-status value {status}")))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::types::oid::Oid;
    use crate::types::value::SnmpValue;

    #[test]
    fn pdu_standard_bulk_and_v1_trap_roundtrip() {
        let oid = Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).unwrap();
        let std_pdu = Pdu::standard(
            StandardPduKind::GetRequest,
            42,
            vec![VarBind::new(oid.clone(), SnmpValue::Null)],
        );
        let buf = encode_pdu(&std_pdu).unwrap();
        let decoded = decode_pdu(&buf).unwrap();
        assert_eq!(decoded, std_pdu);

        let bulk_pdu = Pdu::bulk(77, 1, 10, vec![VarBind::new(oid.clone(), SnmpValue::Null)]);
        let buf = encode_pdu(&bulk_pdu).unwrap();
        let decoded_bulk = decode_pdu(&buf).unwrap();
        assert_eq!(decoded_bulk, bulk_pdu);
        assert_eq!(decoded_bulk.error_status(), 1);
        assert_eq!(decoded_bulk.error_index(), 10);

        let trap = Pdu::v1_trap(
            V1TrapFields {
                enterprise: Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 999]).unwrap(),
                agent_addr: Ipv4Addr::new(192, 0, 2, 1),
                generic_trap: 6,
                specific_trap: 42,
                timestamp: 12345,
            },
            vec![VarBind::new(oid, SnmpValue::Integer(7))],
        );
        let buf = encode_pdu(&trap).unwrap();
        let decoded_trap = decode_pdu(&buf).unwrap();
        assert_eq!(decoded_trap, trap);
    }

    #[test]
    fn decode_pdu_rejects_trailing_bytes_and_unknown_tag() {
        let oid = Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap();
        let pdu = Pdu::standard(
            StandardPduKind::GetNextRequest,
            1,
            vec![VarBind::new(oid, SnmpValue::Null)],
        );
        let mut buf = encode_pdu(&pdu).unwrap();
        buf.push(0x00);
        assert!(decode_pdu(&buf).is_err());

        assert!(decode_pdu(&[0xBF, 0x00]).is_err());
    }

    #[test]
    fn response_error_status_maps_valid_and_rejects_invalid() {
        assert_eq!(response_error_status(0).unwrap(), ErrorStatus::NoError);
        assert_eq!(
            response_error_status(18).unwrap(),
            ErrorStatus::InconsistentName
        );
        assert!(response_error_status(19).is_err());
        assert!(response_error_status(-1).is_err());
    }
}
