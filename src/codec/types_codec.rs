//! Zero-copy BER/DER encoding and decoding for `Oid` and `SnmpValue`.
//!
//! Kept in `codec` rather than `types` so `types` remains a pure leaf module
//! with zero dependencies on `codec` or `error`.

use std::net::Ipv4Addr;

use crate::codec::{BerWriter, decode_tlv, expect_end};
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

/// Base-128 (sub-identifier) encoding into a 10-byte stack buffer.
#[inline]
pub(crate) fn encode_base128_stack(mut value: u64) -> ([u8; 10], usize) {
    let mut buf = [0u8; 10];
    if value == 0 {
        return (buf, 1);
    }
    let mut idx = 10usize;
    while value != 0 {
        idx -= 1;
        let low = (value & 0x7F) as u8;
        buf[idx] = if idx == 9 { low } else { low | 0x80 };
        value >>= 7;
    }
    let len = 10 - idx;
    buf.copy_within(idx..10, 0);
    (buf, len)
}

/// Base-128 (sub-identifier) encoding.
#[cfg(test)]
pub(crate) fn encode_base128(value: u64) -> Vec<u8> {
    let (buf, len) = encode_base128_stack(value);
    buf[..len].to_vec()
}

/// Base-128 (sub-identifier) decoding. Returns `(value, next_offset)`.
#[inline]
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

/// Writes OBJECT IDENTIFIER *content* bytes directly into `writer`.
#[inline]
pub(crate) fn write_oid_content(writer: &mut BerWriter, arcs: &[u32]) -> Result<(), ProtocolError> {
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
    if combined < 128 {
        writer.write_byte(combined as u8);
    } else {
        let (buf, len) = encode_base128_stack(combined);
        writer.write_bytes(&buf[..len]);
    }
    for &arc in &arcs[2..] {
        if arc < 128 {
            writer.write_byte(arc as u8);
        } else {
            let (buf, len) = encode_base128_stack(u64::from(arc));
            writer.write_bytes(&buf[..len]);
        }
    }
    Ok(())
}

/// Writes a full OBJECT IDENTIFIER TLV directly into `writer`.
#[inline]
pub(crate) fn write_oid_tlv(writer: &mut BerWriter, oid: &Oid) -> Result<(), ProtocolError> {
    writer.write_tlv_with(TAG_OBJECT_IDENTIFIER, |w| write_oid_content(w, oid.arcs()))
}

/// Encodes an OID's arcs to OBJECT IDENTIFIER *content* bytes.
#[cfg(test)]
pub(crate) fn encode_oid_content(arcs: &[u32]) -> Result<Vec<u8>, ProtocolError> {
    let mut w = BerWriter::with_capacity(arcs.len() * 2);
    write_oid_content(&mut w, arcs)?;
    Ok(w.into_vec())
}

/// Decodes OBJECT IDENTIFIER *content* bytes into an `Oid` with zero heap
/// allocations for typical `<= 12`-arc OIDs.
#[inline]
pub(crate) fn decode_oid_content(content: &[u8]) -> Result<Oid, ProtocolError> {
    if content.is_empty() {
        return Err(ProtocolError::new(
            "OBJECT IDENTIFIER content cannot be empty",
        ));
    }
    let (first, mut offset) = decode_base128(content, 0)?;
    let (first_arc, second_arc) = if first < 40 {
        (0u32, first)
    } else if first < 80 {
        (1u32, first - 40)
    } else {
        (2u32, first - 80)
    };
    if second_arc > u64::from(OID_ARC_MAX) {
        return Err(ProtocolError::new(format!(
            "OID subidentifier {second_arc} exceeds maximum {OID_ARC_MAX}"
        )));
    }

    const INLINE_ARCS: usize = 12;
    let mut inline = [0u32; INLINE_ARCS];
    inline[0] = first_arc;
    inline[1] = second_arc as u32;
    let mut len = 2usize;
    let mut heap: Option<Vec<u32>> = None;

    while offset < content.len() {
        let current_len = heap.as_ref().map_or(len, Vec::len);
        if current_len >= MAX_OID_ARCS {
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
        let arc32 = arc as u32;
        if let Some(vec) = heap.as_mut() {
            vec.push(arc32);
        } else if len < INLINE_ARCS {
            inline[len] = arc32;
            len += 1;
        } else {
            let mut vec =
                Vec::with_capacity((INLINE_ARCS + content.len() - offset).min(MAX_OID_ARCS));
            vec.extend_from_slice(&inline);
            vec.push(arc32);
            heap = Some(vec);
        }
        offset = next;
    }

    // All OID invariants (len in 2..=MAX_OID_ARCS, first_arc in 0..=2,
    // second_arc < 40 when first_arc < 2, all arcs <= OID_ARC_MAX) were
    // already enforced above during decoding.
    Ok(match heap {
        Some(vec) => Oid::from_vec_unchecked(vec),
        None => Oid::from_arcs_unchecked(&inline[..len]),
    })
}

/// Writes an `SnmpValue` TLV directly into `writer`.
#[inline]
pub(crate) fn write_value_tlv(
    writer: &mut BerWriter,
    value: &SnmpValue,
) -> Result<(), ProtocolError> {
    match value {
        SnmpValue::Integer(v) => write_signed_tlv(writer, TAG_INTEGER, i64::from(*v)),
        SnmpValue::OctetString(bytes) => writer.write_tlv(TAG_OCTET_STRING, bytes),
        SnmpValue::Null => {
            writer.write_byte(TAG_NULL);
            writer.write_byte(0x00);
            Ok(())
        }
        SnmpValue::ObjectIdentifier(oid) => write_oid_tlv(writer, oid),
        SnmpValue::IpAddress(addr) => {
            writer.write_byte(TAG_IP_ADDRESS);
            writer.write_byte(0x04);
            writer.write_bytes(&addr.octets());
            Ok(())
        }
        SnmpValue::Counter32(v) => write_unsigned_tlv(writer, TAG_COUNTER32, u64::from(*v)),
        SnmpValue::Gauge32(v) => write_unsigned_tlv(writer, TAG_GAUGE32, u64::from(*v)),
        SnmpValue::TimeTicks(v) => write_unsigned_tlv(writer, TAG_TIMETICKS, u64::from(*v)),
        SnmpValue::Opaque(bytes) => writer.write_tlv(TAG_OPAQUE, bytes),
        SnmpValue::Counter64(v) => write_unsigned_tlv(writer, TAG_COUNTER64, *v),
        SnmpValue::NoSuchObject => {
            writer.write_byte(TAG_NO_SUCH_OBJECT);
            writer.write_byte(0x00);
            Ok(())
        }
        SnmpValue::NoSuchInstance => {
            writer.write_byte(TAG_NO_SUCH_INSTANCE);
            writer.write_byte(0x00);
            Ok(())
        }
        SnmpValue::EndOfMibView => {
            writer.write_byte(TAG_END_OF_MIB_VIEW);
            writer.write_byte(0x00);
            Ok(())
        }
    }
}

pub(crate) fn encode_value_tlv(value: &SnmpValue) -> Result<Vec<u8>, ProtocolError> {
    let mut w = BerWriter::with_capacity(32);
    write_value_tlv(&mut w, value)?;
    Ok(w.into_vec())
}

/// Decodes an `SnmpValue` TLV at `offset`, returning `(value, next_offset)`.
#[inline]
pub(crate) fn decode_value_at(
    data: &[u8],
    offset: usize,
) -> Result<(SnmpValue, usize), ProtocolError> {
    let (tag, content, end) = decode_tlv(data, offset)?;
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
    Ok((value, end))
}

/// Decodes a full value TLV (tag + length + content) into an `SnmpValue`.
pub(crate) fn decode_value_tlv(tlv: &[u8]) -> Result<SnmpValue, ProtocolError> {
    let (value, end) = decode_value_at(tlv, 0)?;
    expect_end(tlv, end)?;
    Ok(value)
}

/// Signed INTEGER *content* encoding onto an 8-byte stack buffer.
#[inline]
pub(crate) fn encode_signed_stack(value: i64) -> ([u8; 8], usize) {
    let be = value.to_be_bytes();
    let mut start = 0usize;
    while start < 7
        && ((be[start] == 0x00 && (be[start + 1] & 0x80) == 0)
            || (be[start] == 0xFF && (be[start + 1] & 0x80) == 0x80))
    {
        start += 1;
    }
    let len = 8 - start;
    let mut out = [0u8; 8];
    out[..len].copy_from_slice(&be[start..]);
    (out, len)
}

/// Signed INTEGER *content* encoding.
#[cfg(test)]
pub(crate) fn encode_signed(value: i64) -> Vec<u8> {
    let (buf, len) = encode_signed_stack(value);
    buf[..len].to_vec()
}

/// Writes a signed INTEGER TLV into `writer`.
#[inline]
pub(crate) fn write_signed_tlv(
    writer: &mut BerWriter,
    tag: u8,
    value: i64,
) -> Result<(), ProtocolError> {
    let (buf, len) = encode_signed_stack(value);
    writer.write_byte(tag);
    writer.write_byte(len as u8);
    writer.write_bytes(&buf[..len]);
    Ok(())
}

/// Signed INTEGER *content* decoding.
#[inline]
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

/// Unsigned INTEGER *content* encoding onto a 9-byte stack buffer.
#[inline]
pub(crate) fn encode_unsigned_stack(value: u64) -> ([u8; 9], usize) {
    let mut out = [0u8; 9];
    if value == 0 {
        return (out, 1);
    }
    let be = value.to_be_bytes();
    let len = (64 - value.leading_zeros() as usize).div_ceil(8);
    let slice = &be[8 - len..];
    if slice[0] & 0x80 != 0 {
        out[0] = 0;
        out[1..1 + len].copy_from_slice(slice);
        (out, 1 + len)
    } else {
        out[..len].copy_from_slice(slice);
        (out, len)
    }
}

/// Unsigned INTEGER *content* encoding.
#[cfg(test)]
pub(crate) fn encode_unsigned(value: u64) -> Result<Vec<u8>, ProtocolError> {
    let (buf, len) = encode_unsigned_stack(value);
    Ok(buf[..len].to_vec())
}

/// Writes an unsigned INTEGER TLV into `writer`.
#[inline]
pub(crate) fn write_unsigned_tlv(
    writer: &mut BerWriter,
    tag: u8,
    value: u64,
) -> Result<(), ProtocolError> {
    let (buf, len) = encode_unsigned_stack(value);
    writer.write_byte(tag);
    writer.write_byte(len as u8);
    writer.write_bytes(&buf[..len]);
    Ok(())
}

/// Unsigned INTEGER *content* decoding using bit-inspection minimality checks.
#[inline]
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
    let value: u64 = if content.len() <= 8 {
        // Minimality check:
        // - MSB of an unsigned BER integer must be 0 (prepended 0x00 if needed)
        // - A leading 0x00 is only valid if content.len() == 1 (value 0) or content[1] has bit 7 set
        if (content[0] & 0x80 != 0)
            || (content.len() > 1 && content[0] == 0x00 && (content[1] & 0x80) == 0)
        {
            return Err(ProtocolError::new(format!(
                "{field} content is not minimally encoded"
            )));
        }
        let mut acc = 0u64;
        for &byte in content {
            acc = (acc << 8) | u64::from(byte);
        }
        acc
    } else {
        let mut value = 0u128;
        for &byte in content {
            value = (value << 8) | u128::from(byte);
        }
        if value > u128::from(u64::MAX) {
            return Err(ProtocolError::new(format!(
                "{field} value {value} exceeds maximum {max}"
            )));
        }
        if (content[0] & 0x80 != 0) || (content[0] == 0x00 && (content[1] & 0x80) == 0) {
            return Err(ProtocolError::new(format!(
                "{field} content is not minimally encoded"
            )));
        }
        value as u64
    };
    if value > max {
        return Err(ProtocolError::new(format!(
            "{field} value {value} exceeds maximum {max}"
        )));
    }
    Ok(value)
}

#[inline]
pub(crate) fn decode_ip_address(content: &[u8]) -> Result<Ipv4Addr, ProtocolError> {
    if content.len() != 4 {
        return Err(ProtocolError::new(
            "IpAddress values must contain exactly four octets",
        ));
    }
    Ok(Ipv4Addr::new(
        content[0], content[1], content[2], content[3],
    ))
}

#[inline]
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
            &[0x80],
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

    #[test]
    fn decode_unsigned_fast_path_and_9_byte_edge_cases() {
        assert_eq!(decode_unsigned(&[0x00], u64::MAX, "u").unwrap(), 0);
        assert_eq!(decode_unsigned(&[0x7f], u64::MAX, "u").unwrap(), 127);
        assert_eq!(decode_unsigned(&[0x00, 0x80], u64::MAX, "u").unwrap(), 128);
        assert_eq!(
            decode_unsigned(&[0x01, 0x02, 0x03, 0x04], u64::MAX, "u").unwrap(),
            0x0102_0304
        );
        // 9-byte minimal encoding of u64::MAX.
        assert_eq!(
            decode_unsigned(
                &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                u64::MAX,
                "u",
            )
            .unwrap(),
            u64::MAX
        );
        // Value exceeds caller max.
        assert!(decode_unsigned(&[0x01, 0x00], 255, "u").is_err());
        // 9-byte non-minimal leading zeros.
        assert!(decode_unsigned(&[0x00, 0x00, 0, 0, 0, 0, 0, 0, 0x01], u64::MAX, "u").is_err());
        // Additional edge cases: empty, negative sign bit, non-minimal 2-byte, 10-byte overflow.
        assert!(decode_unsigned(&[], u64::MAX, "u").is_err());
        assert!(decode_unsigned(&[0x80], u64::MAX, "u").is_err());
        assert!(decode_unsigned(&[0x00, 0x01], u64::MAX, "u").is_err());
        assert!(decode_unsigned(&[0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0x01], u64::MAX, "u").is_err());
    }
}
