//! Pdu, PduKind, StandardPduKind, V1TrapFields

use std::net::Ipv4Addr;

use rasn::prelude::*;
use rasn::types::{Any, Constraints, Identifier, Tag};

use crate::codec::types_codec::{decode_unsigned, encode_unsigned};
use crate::error::ProtocolError;
use crate::types::oid::Oid;
use crate::types::value::SnmpValue;
use crate::types::varbind::{ErrorStatus, VarBind};

const TAG_SEQUENCE: u8 = 0x30;
const TAG_IP_ADDRESS: u8 = 0x40;
const TAG_TIMETICKS: u8 = 0x43;

/// SNMP PDU kinds, one per wire tag 0xA0-0xA8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PduKind {
    GetRequest,
    GetNextRequest,
    Response,
    SetRequest,
    Trap,
    GetBulkRequest,
    InformRequest,
    SnmpV2Trap,
    Report,
}

impl PduKind {
    /// The wire tag byte (0xA0-0xA8) for this kind.
    #[must_use]
    pub fn to_raw_tag(self) -> u8 {
        0xA0 + self as u8
    }

    /// Maps a wire tag byte to a kind, if supported.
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
    GetRequest,
    GetNextRequest,
    Response,
    SetRequest,
    InformRequest,
    SnmpV2Trap,
    Report,
}

impl From<StandardPduKind> for PduKind {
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
        kind: StandardPduKind,
        request_id: i32,
        error_status: i32,
        error_index: i32,
        varbinds: Vec<VarBind>,
    },
    /// SNMPv2c/v3 GetBulkRequest-PDU (0xA5).
    Bulk {
        request_id: i32,
        non_repeaters: i32,
        max_repetitions: i32,
        varbinds: Vec<VarBind>,
    },
    /// SNMPv1 Trap-PDU (0xA4).
    V1Trap {
        fields: V1TrapFields,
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
    #[must_use]
    pub fn kind(&self) -> PduKind {
        match self {
            Self::Standard { kind, .. } => (*kind).into(),
            Self::Bulk { .. } => PduKind::GetBulkRequest,
            Self::V1Trap { .. } => PduKind::Trap,
        }
    }

    /// The request id (`0` for v1 `Trap` PDUs).
    #[must_use]
    pub fn request_id(&self) -> i32 {
        match self {
            Self::Standard { request_id, .. } | Self::Bulk { request_id, .. } => *request_id,
            Self::V1Trap { .. } => 0,
        }
    }

    /// Raw error-status (or `non_repeaters` for `Bulk`, `0` for `V1Trap`).
    #[must_use]
    pub fn error_status(&self) -> i32 {
        match self {
            Self::Standard { error_status, .. } => *error_status,
            Self::Bulk { non_repeaters, .. } => *non_repeaters,
            Self::V1Trap { .. } => 0,
        }
    }

    /// Raw error-index (or `max_repetitions` for `Bulk`, `0` for `V1Trap`).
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
    #[must_use]
    pub fn varbinds(&self) -> &[VarBind] {
        match self {
            Self::Standard { varbinds, .. }
            | Self::Bulk { varbinds, .. }
            | Self::V1Trap { varbinds, .. } => varbinds,
        }
    }

    /// Mutable reference to the varbind list.
    pub fn varbinds_mut(&mut self) -> &mut Vec<VarBind> {
        match self {
            Self::Standard { varbinds, .. }
            | Self::Bulk { varbinds, .. }
            | Self::V1Trap { varbinds, .. } => varbinds,
        }
    }

    /// Consumes the PDU and returns its varbinds.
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

    pub(crate) fn to_raw(&self) -> Result<RawPdu, ProtocolError> {
        match self {
            Self::V1Trap { fields, varbinds } => {
                validate_trap_fields(
                    i64::from(fields.generic_trap),
                    i64::from(fields.specific_trap),
                )?;
                Ok(RawPdu::Trap(RawTrapBody {
                    enterprise: fields.enterprise.clone(),
                    agent_addr: IpAddrWire(fields.agent_addr),
                    generic_trap: i64::from(fields.generic_trap),
                    specific_trap: i64::from(fields.specific_trap),
                    timestamp: TimeTicksWire(fields.timestamp),
                    varbinds: raw_varbinds(varbinds.as_slice()),
                }))
            }
            Self::Bulk {
                request_id,
                non_repeaters,
                max_repetitions,
                varbinds,
            } => Ok(RawPdu::GetBulk(RawBody {
                request_id: i64::from(*request_id),
                error_status: i64::from(*non_repeaters),
                error_index: i64::from(*max_repetitions),
                varbinds: raw_varbinds(varbinds.as_slice()),
            })),
            Self::Standard {
                kind,
                request_id,
                error_status,
                error_index,
                varbinds,
            } => {
                let body = RawBody {
                    request_id: i64::from(*request_id),
                    error_status: i64::from(*error_status),
                    error_index: i64::from(*error_index),
                    varbinds: raw_varbinds(varbinds.as_slice()),
                };
                Ok(match kind {
                    StandardPduKind::GetRequest => RawPdu::Get(body),
                    StandardPduKind::GetNextRequest => RawPdu::GetNext(body),
                    StandardPduKind::Response => RawPdu::Response(body),
                    StandardPduKind::SetRequest => RawPdu::Set(body),
                    StandardPduKind::InformRequest => RawPdu::Inform(body),
                    StandardPduKind::SnmpV2Trap => RawPdu::SnmpV2Trap(body),
                    StandardPduKind::Report => RawPdu::Report(body),
                })
            }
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

/// Encodes a PDU to BER bytes.
pub fn encode_pdu(pdu: &Pdu) -> Result<Vec<u8>, ProtocolError> {
    rasn::ber::encode(&pdu.to_raw()?).map_err(|e| ProtocolError::new(e.to_string()))
}

/// Decodes a BER-encoded PDU under DER options, with trailing-content rejection.
pub fn decode_pdu(data: &[u8]) -> Result<Pdu, ProtocolError> {
    if data.is_empty() {
        return Err(ProtocolError::new("BER tag is truncated"));
    }
    let tag = data[0];
    if !(0xA0..=0xA8).contains(&tag) {
        return Err(ProtocolError::new(format!(
            "Unsupported PDU tag 0x{tag:02x}"
        )));
    }
    let raw = crate::codec::decode_der::<RawPdu>(data)?;
    raw.into_pdu()
}

/// Converts a raw PDU error-status integer to the enum.
pub fn response_error_status(status: i32) -> Result<ErrorStatus, ProtocolError> {
    ErrorStatus::from_raw(status)
        .ok_or_else(|| ProtocolError::new(format!("Unsupported SNMP error-status value {status}")))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IpAddrWire(Ipv4Addr);

impl AsnType for IpAddrWire {
    const TAG: Tag = Tag::new(Class::Application, 0);
    const IDENTIFIER: Identifier = Identifier(Some("IpAddress"));
}

impl Decode for IpAddrWire {
    fn decode_with_tag_and_constraints<D: Decoder>(
        decoder: &mut D,
        tag: Tag,
        constraints: Constraints,
    ) -> Result<Self, D::Error> {
        use rasn::de::Error as _;
        let codec = decoder.codec();
        let any = Any::decode_with_tag_and_constraints(decoder, tag, constraints)?;
        let content = any.as_bytes();
        if content.len() != 4 {
            return Err(D::Error::custom(
                "IpAddress values must contain exactly four octets",
                codec,
            ));
        }
        Ok(Self(Ipv4Addr::new(
            content[0], content[1], content[2], content[3],
        )))
    }
}

impl Encode for IpAddrWire {
    fn encode_with_tag_and_constraints<'b, EN: Encoder<'b>>(
        &self,
        encoder: &mut EN,
        _tag: Tag,
        _constraints: Constraints,
        identifier: Identifier,
    ) -> Result<(), EN::Error> {
        let mut tlv = vec![TAG_IP_ADDRESS, 0x04];
        tlv.extend_from_slice(&self.0.octets());
        encoder
            .encode_any(Tag::EOC, &Any::new(tlv), identifier)
            .map(drop)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TimeTicksWire(u32);

impl AsnType for TimeTicksWire {
    const TAG: Tag = Tag::new(Class::Application, 3);
    const IDENTIFIER: Identifier = Identifier(Some("TimeTicks"));
}

impl Decode for TimeTicksWire {
    fn decode_with_tag_and_constraints<D: Decoder>(
        decoder: &mut D,
        tag: Tag,
        constraints: Constraints,
    ) -> Result<Self, D::Error> {
        use rasn::de::Error as _;
        let codec = decoder.codec();
        let any = Any::decode_with_tag_and_constraints(decoder, tag, constraints)?;
        let value = decode_unsigned(any.as_bytes(), u64::from(u32::MAX), "TimeTicks")
            .map_err(|e| D::Error::custom(e.message, codec))?;
        Ok(Self(value as u32))
    }
}

impl Encode for TimeTicksWire {
    fn encode_with_tag_and_constraints<'b, EN: Encoder<'b>>(
        &self,
        encoder: &mut EN,
        _tag: Tag,
        _constraints: Constraints,
        identifier: Identifier,
    ) -> Result<(), EN::Error> {
        use rasn::enc::Error as _;
        let codec = encoder.codec();
        let content =
            encode_unsigned(u64::from(self.0)).map_err(|e| EN::Error::custom(e.message, codec))?;
        let mut tlv = vec![TAG_TIMETICKS];
        tlv.extend(
            crate::codec::encode_length(content.len())
                .map_err(|e| EN::Error::custom(e.message, codec))?,
        );
        tlv.extend(content);
        encoder
            .encode_any(Tag::EOC, &Any::new(tlv), identifier)
            .map(drop)
    }
}

#[derive(AsnType, Decode, Encode)]
pub(crate) struct RawBody {
    request_id: i64,
    error_status: i64,
    error_index: i64,
    varbinds: RawVarbindList,
}

#[derive(AsnType, Decode, Encode)]
pub(crate) struct RawTrapBody {
    enterprise: Oid,
    agent_addr: IpAddrWire,
    generic_trap: i64,
    specific_trap: i64,
    timestamp: TimeTicksWire,
    varbinds: RawVarbindList,
}

#[derive(AsnType, Decode, Encode)]
#[rasn(choice)]
pub(crate) enum RawPdu {
    #[rasn(tag(Context, 0))]
    Get(RawBody),
    #[rasn(tag(Context, 1))]
    GetNext(RawBody),
    #[rasn(tag(Context, 2))]
    Response(RawBody),
    #[rasn(tag(Context, 3))]
    Set(RawBody),
    #[rasn(tag(Context, 4))]
    Trap(RawTrapBody),
    #[rasn(tag(Context, 5))]
    GetBulk(RawBody),
    #[rasn(tag(Context, 6))]
    Inform(RawBody),
    #[rasn(tag(Context, 7))]
    SnmpV2Trap(RawBody),
    #[rasn(tag(Context, 8))]
    Report(RawBody),
}

#[derive(AsnType, Decode, Encode)]
pub(crate) struct RawVarbind {
    oid: Oid,
    value: SnmpValue,
}

pub(crate) struct RawVarbindList(pub(crate) Vec<RawVarbind>);

impl AsnType for RawVarbindList {
    const TAG: Tag = Tag::SEQUENCE;
    const IDENTIFIER: Identifier = Identifier::SEQUENCE_OF;
}

impl Decode for RawVarbindList {
    fn decode_with_tag_and_constraints<D: Decoder>(
        decoder: &mut D,
        _tag: Tag,
        constraints: Constraints,
    ) -> Result<Self, D::Error> {
        use rasn::de::Error as _;
        let codec = decoder.codec();
        let any = Any::decode_with_tag_and_constraints(decoder, Tag::EOC, constraints)?;
        let tlv = any.as_bytes();
        let (tag, content, end) =
            crate::codec::decode_tlv(tlv, 0).map_err(|e| D::Error::custom(e.message, codec))?;
        if tag != TAG_SEQUENCE {
            return Err(D::Error::custom(
                format!("Expected VarBindList SEQUENCE, found 0x{tag:02x}"),
                codec,
            ));
        }
        if end != tlv.len() {
            return Err(D::Error::custom("Unexpected trailing BER content", codec));
        }

        let mut varbinds = Vec::new();
        let mut offset = 0;
        while offset < content.len() {
            let (element_tag, _element_content, next) =
                crate::codec::decode_tlv(content, offset)
                    .map_err(|e| D::Error::custom(e.message, codec))?;
            if element_tag != TAG_SEQUENCE {
                return Err(D::Error::custom(
                    format!("Expected VarBind SEQUENCE, found 0x{element_tag:02x}"),
                    codec,
                ));
            }
            let element_tlv = &content[offset..next];
            let mut sub =
                rasn::ber::de::Decoder::new(element_tlv, rasn::ber::de::DecoderOptions::der());
            let varbind =
                RawVarbind::decode(&mut sub).map_err(|e| D::Error::custom(e.to_string(), codec))?;
            if !sub.remaining().is_empty() {
                return Err(D::Error::custom("Unexpected trailing BER content", codec));
            }
            varbinds.push(varbind);
            offset = next;
        }
        Ok(Self(varbinds))
    }
}

impl Encode for RawVarbindList {
    fn encode_with_tag_and_constraints<'b, EN: Encoder<'b>>(
        &self,
        encoder: &mut EN,
        _tag: Tag,
        _constraints: Constraints,
        identifier: Identifier,
    ) -> Result<(), EN::Error> {
        use rasn::enc::Error as _;
        let codec = encoder.codec();
        let mut content = Vec::new();
        for varbind in &self.0 {
            content.extend(
                rasn::ber::encode(varbind).map_err(|e| EN::Error::custom(e.to_string(), codec))?,
            );
        }
        let mut tlv = vec![TAG_SEQUENCE];
        tlv.extend(
            crate::codec::encode_length(content.len())
                .map_err(|e| EN::Error::custom(e.message, codec))?,
        );
        tlv.extend(content);
        encoder
            .encode_any(Tag::EOC, &Any::new(tlv), identifier)
            .map(drop)
    }
}

impl RawPdu {
    pub(crate) fn into_pdu(self) -> Result<Pdu, ProtocolError> {
        match self {
            RawPdu::Get(body) => body.into_pdu(PduKind::GetRequest),
            RawPdu::GetNext(body) => body.into_pdu(PduKind::GetNextRequest),
            RawPdu::Response(body) => body.into_pdu(PduKind::Response),
            RawPdu::Set(body) => body.into_pdu(PduKind::SetRequest),
            RawPdu::Trap(body) => body.into_pdu(),
            RawPdu::GetBulk(body) => body.into_pdu(PduKind::GetBulkRequest),
            RawPdu::Inform(body) => body.into_pdu(PduKind::InformRequest),
            RawPdu::SnmpV2Trap(body) => body.into_pdu(PduKind::SnmpV2Trap),
            RawPdu::Report(body) => body.into_pdu(PduKind::Report),
        }
    }
}

impl RawBody {
    fn into_pdu(self, kind: PduKind) -> Result<Pdu, ProtocolError> {
        let request_id = i32::try_from(self.request_id).map_err(|_| {
            ProtocolError::new(format!("request-id {} out of i32 range", self.request_id))
        })?;
        let error_status = i32::try_from(self.error_status).map_err(|_| {
            ProtocolError::new(format!(
                "error-status {} out of i32 range",
                self.error_status
            ))
        })?;
        let error_index = i32::try_from(self.error_index).map_err(|_| {
            ProtocolError::new(format!("error-index {} out of i32 range", self.error_index))
        })?;
        Pdu::from_kind(
            kind,
            request_id,
            error_status,
            error_index,
            self.varbinds.0.into_iter().map(VarBind::from).collect(),
        )
    }
}

impl RawTrapBody {
    fn into_pdu(self) -> Result<Pdu, ProtocolError> {
        let (generic_trap, specific_trap) =
            validate_trap_fields(self.generic_trap, self.specific_trap)?;
        Ok(Pdu::V1Trap {
            fields: V1TrapFields {
                enterprise: self.enterprise,
                agent_addr: self.agent_addr.0,
                generic_trap,
                specific_trap,
                timestamp: self.timestamp.0,
            },
            varbinds: self.varbinds.0.into_iter().map(VarBind::from).collect(),
        })
    }
}

impl From<RawVarbind> for VarBind {
    fn from(raw: RawVarbind) -> Self {
        Self::new(raw.oid, raw.value)
    }
}

impl From<&VarBind> for RawVarbind {
    fn from(varbind: &VarBind) -> Self {
        Self {
            oid: varbind.oid.clone(),
            value: varbind.value.clone(),
        }
    }
}

fn raw_varbinds(varbinds: &[VarBind]) -> RawVarbindList {
    RawVarbindList(varbinds.iter().map(RawVarbind::from).collect())
}
