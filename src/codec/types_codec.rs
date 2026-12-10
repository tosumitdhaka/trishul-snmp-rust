//! BER/DER encoding and decoding for `Oid` and `SnmpValue`.
//!
//! Kept in `codec` rather than `types` so `types` remains a pure leaf module
//! with zero dependencies on `codec` or `error`.

use std::net::Ipv4Addr;

use rasn::prelude::*;
use rasn::types::{Any, Constraints, Identifier, Tag, TagTree};

use crate::error::ProtocolError;
use crate::types::oid::{MAX_OID_ARCS, OID_ARC_MAX, Oid};
use crate::types::value::SnmpValue;

const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OBJECT_IDENTIFIER: u8 = 0x06;
const TAG_IP_ADDRESS: u8 = 0x40;
const TAG_COUNTER32: u8 = 0x41;
const TAG_GAUGE32: u8 = 0x42;
const TAG_TIMETICKS: u8 = 0x43;
const TAG_OPAQUE: u8 = 0x44;
const TAG_COUNTER64: u8 = 0x46;
const TAG_NO_SUCH_OBJECT: u8 = 0x80;
const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
const TAG_END_OF_MIB_VIEW: u8 = 0x82;

impl AsnType for Oid {
    const TAG: Tag = Tag::OBJECT_IDENTIFIER;
    const IDENTIFIER: Identifier = Identifier::OBJECT_IDENTIFIER;
    const TAG_TREE: TagTree = TagTree::Leaf(Tag::OBJECT_IDENTIFIER);
}

impl Decode for Oid {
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
        if tag != 0x06 {
            return Err(D::Error::custom(
                format!("Expected OBJECT IDENTIFIER, found 0x{tag:02x}"),
                codec,
            ));
        }
        if end != tlv.len() {
            return Err(D::Error::custom("Unexpected trailing BER content", codec));
        }
        decode_oid_content(content).map_err(|e| D::Error::custom(e.message, codec))
    }
}

impl Encode for Oid {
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
            encode_oid_content(self.arcs()).map_err(|e| EN::Error::custom(e.message, codec))?;
        let mut tlv = vec![0x06];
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

/// Base-128 (sub-identifier) encoding.
pub(crate) fn encode_base128(mut value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let mut chunks = Vec::new();
    while value != 0 {
        chunks.push((value & 0x7F) as u8);
        value >>= 7;
    }
    chunks.reverse();
    let last = chunks.len() - 1;
    for chunk in &mut chunks[..last] {
        *chunk |= 0x80;
    }
    chunks
}

/// Base-128 (sub-identifier) decoding. Returns `(value, next_offset)`.
pub(crate) fn decode_base128(content: &[u8], offset: usize) -> Result<(u64, usize), ProtocolError> {
    if offset >= content.len() {
        return Err(ProtocolError::new("Truncated base-128 value"));
    }
    if content[offset] == 0x80 {
        return Err(ProtocolError::new(
            "Non-minimal base-128 OID subidentifier (leading 0x80)",
        ));
    }
    let mut value = 0u64;
    let mut offset = offset;
    loop {
        if offset >= content.len() {
            return Err(ProtocolError::new("Truncated base-128 value"));
        }
        let byte = content[offset];
        offset += 1;
        value = value
            .checked_mul(128)
            .and_then(|v| v.checked_add(u64::from(byte & 0x7F)))
            .ok_or_else(|| ProtocolError::new("OID subidentifier overflows u64"))?;
        if byte & 0x80 == 0 {
            return Ok((value, offset));
        }
    }
}

/// Encodes an OID's arcs to OBJECT IDENTIFIER *content* bytes.
pub(crate) fn encode_oid_content(arcs: &[u32]) -> Result<Vec<u8>, ProtocolError> {
    if arcs.len() < 2 {
        return Err(ProtocolError::new(
            "OBJECT IDENTIFIER requires at least two arcs",
        ));
    }
    if arcs.len() > MAX_OID_ARCS {
        return Err(ProtocolError::new(format!(
            "OBJECT IDENTIFIER exceeds maximum of {MAX_OID_ARCS} arcs"
        )));
    }
    if arcs[0] > 2 {
        return Err(ProtocolError::new("First OID arc must be 0, 1, or 2"));
    }
    if arcs[0] < 2 && arcs[1] >= 40 {
        return Err(ProtocolError::new(
            "Second OID arc must be < 40 when the first arc is 0 or 1",
        ));
    }
    let combined = if arcs[0] < 2 {
        u64::from(arcs[0]) * 40 + u64::from(arcs[1])
    } else {
        80 + u64::from(arcs[1])
    };
    let mut content = encode_base128(combined);
    for &arc in &arcs[2..] {
        content.extend(encode_base128(u64::from(arc)));
    }
    Ok(content)
}

/// Decodes OBJECT IDENTIFIER *content* bytes into an `Oid`.
pub(crate) fn decode_oid_content(content: &[u8]) -> Result<Oid, ProtocolError> {
    if content.is_empty() {
        return Err(ProtocolError::new(
            "OBJECT IDENTIFIER content cannot be empty",
        ));
    }
    let (first, mut offset) = decode_base128(content, 0)?;
    let (first_arc, second_arc) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    if second_arc > u64::from(OID_ARC_MAX) {
        return Err(ProtocolError::new(format!(
            "OID subidentifier {second_arc} exceeds maximum {OID_ARC_MAX}"
        )));
    }
    let mut arcs = vec![first_arc, second_arc as u32];
    while offset < content.len() {
        if arcs.len() >= MAX_OID_ARCS {
            return Err(ProtocolError::new(format!(
                "OBJECT IDENTIFIER exceeds maximum of {MAX_OID_ARCS} arcs"
            )));
        }
        let (arc, next) = decode_base128(content, offset)?;
        if arc > u64::from(OID_ARC_MAX) {
            return Err(ProtocolError::new(format!(
                "OID subidentifier {arc} exceeds maximum {OID_ARC_MAX}"
            )));
        }
        arcs.push(arc as u32);
        offset = next;
    }
    Oid::from_arcs(&arcs).map_err(|e| ProtocolError::new(e.0))
}

pub(crate) fn encode_value_tlv(value: &SnmpValue) -> Result<Vec<u8>, ProtocolError> {
    let (tag, content): (u8, Vec<u8>) = match value {
        SnmpValue::Integer(v) => (TAG_INTEGER, encode_signed(i64::from(*v))),
        SnmpValue::OctetString(bytes) => (TAG_OCTET_STRING, bytes.clone()),
        SnmpValue::Null => (TAG_NULL, Vec::new()),
        SnmpValue::ObjectIdentifier(oid) => {
            (TAG_OBJECT_IDENTIFIER, encode_oid_content(oid.arcs())?)
        }
        SnmpValue::IpAddress(addr) => (TAG_IP_ADDRESS, addr.octets().to_vec()),
        SnmpValue::Counter32(v) => (TAG_COUNTER32, encode_unsigned(u64::from(*v))?),
        SnmpValue::Gauge32(v) => (TAG_GAUGE32, encode_unsigned(u64::from(*v))?),
        SnmpValue::TimeTicks(v) => (TAG_TIMETICKS, encode_unsigned(u64::from(*v))?),
        SnmpValue::Opaque(bytes) => (TAG_OPAQUE, bytes.clone()),
        SnmpValue::Counter64(v) => (TAG_COUNTER64, encode_unsigned(*v)?),
        SnmpValue::NoSuchObject => (TAG_NO_SUCH_OBJECT, Vec::new()),
        SnmpValue::NoSuchInstance => (TAG_NO_SUCH_INSTANCE, Vec::new()),
        SnmpValue::EndOfMibView => (TAG_END_OF_MIB_VIEW, Vec::new()),
    };
    let mut tlv = vec![tag];
    tlv.extend(crate::codec::encode_length(content.len())?);
    tlv.extend(content);
    Ok(tlv)
}

impl AsnType for SnmpValue {
    const TAG: Tag = Tag::EOC;
    const IDENTIFIER: Identifier = Identifier::EMPTY;
    const TAG_TREE: TagTree = TagTree::Choice(&[
        TagTree::Leaf(Tag::INTEGER),
        TagTree::Leaf(Tag::OCTET_STRING),
        TagTree::Leaf(Tag::NULL),
        TagTree::Leaf(Tag::OBJECT_IDENTIFIER),
        TagTree::Leaf(Tag::new(Class::Application, 0)), // IpAddress
        TagTree::Leaf(Tag::new(Class::Application, 1)), // Counter32
        TagTree::Leaf(Tag::new(Class::Application, 2)), // Gauge32
        TagTree::Leaf(Tag::new(Class::Application, 3)), // TimeTicks
        TagTree::Leaf(Tag::new(Class::Application, 4)), // Opaque
        TagTree::Leaf(Tag::new(Class::Application, 6)), // Counter64
        TagTree::Leaf(Tag::new(Class::Context, 0)),     // noSuchObject
        TagTree::Leaf(Tag::new(Class::Context, 1)),     // noSuchInstance
        TagTree::Leaf(Tag::new(Class::Context, 2)),     // endOfMibView
    ]);
}

impl Decode for SnmpValue {
    fn decode_with_tag_and_constraints<D: Decoder>(
        decoder: &mut D,
        _tag: Tag,
        constraints: Constraints,
    ) -> Result<Self, D::Error> {
        use rasn::de::Error as _;
        let codec = decoder.codec();
        let any = Any::decode_with_tag_and_constraints(decoder, Tag::EOC, constraints)?;
        decode_value_tlv(any.as_bytes()).map_err(|e| D::Error::custom(e.message, codec))
    }
}

/// Decodes a full value TLV (tag + length + content) into an `SnmpValue`.
pub(crate) fn decode_value_tlv(tlv: &[u8]) -> Result<SnmpValue, ProtocolError> {
    if tlv.is_empty() {
        return Err(ProtocolError::new("BER tag is truncated"));
    }
    let (tag, content, end) = crate::codec::decode_tlv(tlv, 0)?;
    if end != tlv.len() {
        return Err(ProtocolError::new("Unexpected trailing BER content"));
    }
    let value = match tag {
        TAG_INTEGER => {
            let v = decode_signed_content(content)?;
            let v32 = i32::try_from(v).map_err(|_| {
                ProtocolError::new(format!("INTEGER value {v} exceeds Integer32 bounds"))
            })?;
            SnmpValue::Integer(v32)
        }
        TAG_OCTET_STRING => SnmpValue::OctetString(content.to_vec()),
        TAG_NULL => {
            require_empty(content, tag)?;
            SnmpValue::Null
        }
        TAG_OBJECT_IDENTIFIER => {
            SnmpValue::ObjectIdentifier(Box::new(decode_oid_content(content)?))
        }
        TAG_IP_ADDRESS => SnmpValue::IpAddress(decode_ip_address(content)?),
        TAG_COUNTER32 => {
            SnmpValue::Counter32(decode_unsigned(content, u64::from(u32::MAX), "Counter32")? as u32)
        }
        TAG_GAUGE32 => {
            SnmpValue::Gauge32(decode_unsigned(content, u64::from(u32::MAX), "Gauge32")? as u32)
        }
        TAG_TIMETICKS => {
            SnmpValue::TimeTicks(decode_unsigned(content, u64::from(u32::MAX), "TimeTicks")? as u32)
        }
        TAG_OPAQUE => SnmpValue::Opaque(content.to_vec()),
        TAG_COUNTER64 => SnmpValue::Counter64(decode_unsigned(content, u64::MAX, "Counter64")?),
        TAG_NO_SUCH_OBJECT => {
            require_empty(content, tag)?;
            SnmpValue::NoSuchObject
        }
        TAG_NO_SUCH_INSTANCE => {
            require_empty(content, tag)?;
            SnmpValue::NoSuchInstance
        }
        TAG_END_OF_MIB_VIEW => {
            require_empty(content, tag)?;
            SnmpValue::EndOfMibView
        }
        other => {
            return Err(ProtocolError::new(format!(
                "Unsupported SNMP value tag 0x{other:02x}"
            )));
        }
    };
    Ok(value)
}

impl Encode for SnmpValue {
    fn encode_with_tag_and_constraints<'b, EN: Encoder<'b>>(
        &self,
        encoder: &mut EN,
        _tag: Tag,
        _constraints: Constraints,
        identifier: Identifier,
    ) -> Result<(), EN::Error> {
        use rasn::enc::Error as _;
        let codec = encoder.codec();
        let tlv = encode_value_tlv(self).map_err(|e| EN::Error::custom(e.message, codec))?;
        encoder
            .encode_any(Tag::EOC, &Any::new(tlv), identifier)
            .map(drop)
    }
}

/// Signed INTEGER *content* encoding (minimal length, leading `00`/`FF` trimmed).
pub(crate) fn encode_signed(value: i64) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let bit_len = (64 - value.unsigned_abs().leading_zeros()) as usize;
    let len = ((bit_len + 8) / 8).clamp(1, 8);
    let mut encoded = value.to_be_bytes()[8 - len..].to_vec();
    while encoded.len() > 1
        && ((encoded[0] == 0x00 && encoded[1] & 0x80 == 0)
            || (encoded[0] == 0xFF && encoded[1] & 0x80 == 0x80))
    {
        encoded.remove(0);
    }
    encoded
}

/// Signed INTEGER *content* decoding.
pub(crate) fn decode_signed_content(content: &[u8]) -> Result<i64, ProtocolError> {
    if content.is_empty() {
        return Err(ProtocolError::new("INTEGER content cannot be empty"));
    }
    if content.len() > 8 {
        return Err(ProtocolError::new("INTEGER content exceeds i64 bounds"));
    }
    if content.len() > 1
        && ((content[0] == 0x00 && content[1] & 0x80 == 0)
            || (content[0] == 0xFF && content[1] & 0x80 == 0x80))
    {
        return Err(ProtocolError::new(
            "INTEGER content is not minimally encoded",
        ));
    }
    let mut buf = [if content[0] & 0x80 != 0 { 0xFF } else { 0x00 }; 8];
    buf[8 - content.len()..].copy_from_slice(content);
    Ok(i64::from_be_bytes(buf))
}

/// Unsigned INTEGER *content* encoding.
pub(crate) fn encode_unsigned(value: u64) -> Result<Vec<u8>, ProtocolError> {
    if value == 0 {
        return Ok(vec![0]);
    }
    let len = ((64 - value.leading_zeros()) + 7) as usize / 8;
    let mut bytes = value.to_be_bytes()[8 - len..].to_vec();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    Ok(bytes)
}

/// Unsigned INTEGER *content* decoding.
pub(crate) fn decode_unsigned(content: &[u8], max: u64, field: &str) -> Result<u64, ProtocolError> {
    if content.is_empty() {
        return Err(ProtocolError::new(
            "Unsigned integer content cannot be empty",
        ));
    }
    if content.len() > 9 {
        return Err(ProtocolError::new(format!(
            "{field} value exceeds maximum {max}"
        )));
    }
    let mut value = 0u128;
    for &byte in content {
        value = (value << 8) | u128::from(byte);
    }
    if value > u128::from(u64::MAX) {
        return Err(ProtocolError::new(format!(
            "{field} value {value} exceeds maximum {max}"
        )));
    }
    let value = value as u64;
    if content != encode_unsigned(value)? {
        return Err(ProtocolError::new(format!(
            "{field} content is not minimally encoded"
        )));
    }
    if value > max {
        return Err(ProtocolError::new(format!(
            "{field} value {value} exceeds maximum {max}"
        )));
    }
    Ok(value)
}

fn decode_ip_address(content: &[u8]) -> Result<Ipv4Addr, ProtocolError> {
    if content.len() != 4 {
        return Err(ProtocolError::new(
            "IpAddress values must contain exactly four octets",
        ));
    }
    Ok(Ipv4Addr::new(
        content[0], content[1], content[2], content[3],
    ))
}

fn require_empty(content: &[u8], tag: u8) -> Result<(), ProtocolError> {
    if content.is_empty() {
        Ok(())
    } else {
        Err(ProtocolError::new(format!(
            "Zero-length value expected for tag 0x{tag:02x}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arcs(oid: &Oid) -> Vec<u32> {
        oid.arcs().to_vec()
    }

    #[test]
    fn encode_and_decode_base128_values() {
        assert_eq!(encode_base128(0), vec![0x00]);
        assert_eq!(encode_base128(128), vec![0x81, 0x00]);
        assert_eq!(decode_base128(&[0x81, 0x00], 0).unwrap(), (128, 2));
        assert_eq!(encode_base128(99999), vec![0x86, 0x8D, 0x1F]);
        assert_eq!(decode_base128(&[0x86, 0x8D, 0x1F], 0).unwrap(), (99999, 3));
    }

    #[test]
    fn decode_base128_rejects_truncation() {
        let err = decode_base128(&[0x81], 0).unwrap_err();
        assert_eq!(err.message, "Truncated base-128 value");
    }

    #[test]
    fn decode_oid_handles_all_first_arc_ranges_and_rejects_empty_content() {
        assert_eq!(arcs(&decode_oid_content(&[0x03]).unwrap()), [0, 3]);
        assert_eq!(arcs(&decode_oid_content(&[0x2D]).unwrap()), [1, 5]);
        assert_eq!(arcs(&decode_oid_content(&[0x51]).unwrap()), [2, 1]);
        assert_eq!(arcs(&decode_oid_content(&[0x81, 0x34]).unwrap()), [2, 100]);
        let err = decode_oid_content(&[]).unwrap_err();
        assert_eq!(err.message, "OBJECT IDENTIFIER content cannot be empty");
    }

    #[test]
    fn encode_and_decode_oid_round_trips() {
        for oid in [&[2u32, 39][..], &[2, 40], &[2, 47], &[2, 48], &[2, 100]] {
            assert_eq!(
                arcs(&decode_oid_content(&encode_oid_content(oid).unwrap()).unwrap()),
                oid
            );
        }
        let encoded = encode_base128(80 + u64::from(u32::MAX));
        assert_eq!(encode_oid_content(&[2, u32::MAX]).unwrap(), encoded);
        assert_eq!(arcs(&decode_oid_content(&encoded).unwrap()), [2, u32::MAX]);
    }

    #[test]
    fn decode_oid_rejects_oversized_arcs() {
        let err = decode_oid_content(&encode_base128(80 + (1u64 << 32))).unwrap_err();
        assert_eq!(
            err.message,
            format!("OID subidentifier 4294967296 exceeds maximum {OID_ARC_MAX}")
        );
        let mut content = vec![0x2B];
        content.extend(encode_base128(1u64 << 32));
        let err = decode_oid_content(&content).unwrap_err();
        assert_eq!(
            err.message,
            format!("OID subidentifier 4294967296 exceeds maximum {OID_ARC_MAX}")
        );
    }

    #[test]
    fn encode_and_decode_signed_integers() {
        assert_eq!(encode_signed(-128), vec![0x80]);
        assert_eq!(encode_signed(-32768), vec![0x80, 0x00]);
        assert_eq!(encode_signed(0), vec![0x00]);
        assert_eq!(encode_signed(128), vec![0x00, 0x80]);
        assert_eq!(encode_signed(-1), vec![0xFF]);
        assert_eq!(encode_signed(i64::MIN), vec![0x80, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            decode_signed_content(&[]).unwrap_err().message,
            "INTEGER content cannot be empty"
        );
        // Integer32 bounds on SnmpValue::Integer
        let over_i32 = [0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00];
        assert!(decode_value_tlv(&over_i32).is_err());
    }

    #[test]
    fn encode_and_decode_unsigned_integers() {
        assert_eq!(encode_unsigned(0).unwrap(), vec![0x00]);
        assert_eq!(encode_unsigned(128).unwrap(), vec![0x00, 0x80]);
        assert_eq!(
            decode_unsigned(&[], u32::MAX.into(), "Counter32")
                .unwrap_err()
                .message,
            "Unsigned integer content cannot be empty"
        );
        assert_eq!(
            encode_unsigned(u64::from(u32::MAX)).unwrap(),
            vec![0x00, 0xFF, 0xFF, 0xFF, 0xFF]
        );
        assert_eq!(
            encode_unsigned(u64::MAX).unwrap(),
            [vec![0x00], vec![0xFF; 8]].concat()
        );
        for content in [
            &[0x00u8, 0x01][..],
            &[0x00, 0x00],
            &[0x00, 0x00, 0x80],
            &[0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF],
        ] {
            assert_eq!(
                decode_unsigned(content, u64::MAX, "Unsigned integer")
                    .unwrap_err()
                    .message,
                "Unsigned integer content is not minimally encoded"
            );
        }
        let content = [0x01, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            decode_unsigned(&content, u64::MAX, "Counter64")
                .unwrap_err()
                .message,
            "Counter64 value 18446744073709551616 exceeds maximum 18446744073709551615"
        );
    }
}
