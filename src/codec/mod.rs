//! Zero-copy BER/DER slice decoder and single-buffer `BerWriter`.

use crate::error::ProtocolError;
use crate::types::value::SnmpValue;

pub mod message;
pub mod pdu;
pub(crate) mod types_codec;
#[cfg(any(feature = "v3", test))]
pub mod v3;

/// Single-buffer BER encoder supporting nested TLVs without intermediate `Vec` allocations.
pub(crate) struct BerWriter {
    buf: Vec<u8>,
    tracked_offset: Option<usize>,
}

impl BerWriter {
    #[inline]
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            tracked_offset: None,
        }
    }

    #[inline]
    pub(crate) fn write_byte(&mut self, byte: u8) {
        self.buf.push(byte);
    }

    #[inline]
    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    #[inline]
    pub(crate) fn write_length(&mut self, length: usize) -> Result<(), ProtocolError> {
        let (buf, len) = encode_length_stack(length)?;
        self.buf.extend_from_slice(&buf[..len]);
        Ok(())
    }

    #[inline]
    pub(crate) fn write_tlv(&mut self, tag: u8, content: &[u8]) -> Result<(), ProtocolError> {
        self.buf.push(tag);
        self.write_length(content.len())?;
        self.buf.extend_from_slice(content);
        Ok(())
    }

    /// Writes a nested TLV in place. Optimistically reserves 1 length byte for
    /// short-form (< 128); if content exceeds 127 bytes, shifts content right
    /// within the same buffer and updates `tracked_offset` if set.
    #[inline]
    pub(crate) fn write_tlv_with<F>(&mut self, tag: u8, f: F) -> Result<(), ProtocolError>
    where
        F: FnOnce(&mut Self) -> Result<(), ProtocolError>,
    {
        self.buf.push(tag);
        self.buf.push(0); // placeholder for short-form length
        let content_start = self.buf.len();
        f(self)?;
        let len = self.buf.len() - content_start;
        if len < 0x80 {
            self.buf[content_start - 1] = len as u8;
        } else {
            let (len_buf, len_bytes) = encode_length_stack(len)?;
            let extra = len_bytes - 1;
            self.buf.resize(self.buf.len() + extra, 0);
            self.buf
                .copy_within(content_start..content_start + len, content_start + extra);
            self.buf[content_start - 1..content_start - 1 + len_bytes]
                .copy_from_slice(&len_buf[..len_bytes]);
            if let Some(off) = self.tracked_offset.as_mut()
                && *off >= content_start
            {
                *off += extra;
            }
        }
        Ok(())
    }

    /// Writes a nested TLV in place, pre-reserving 1, 2, or 3 length bytes
    /// based on `expected_body_len` so multi-varbind / bulk / v3 packets avoid
    /// `copy_within` payload shifts.
    #[inline]
    pub(crate) fn write_tlv_with_hint<F>(
        &mut self,
        tag: u8,
        expected_body_len: usize,
        f: F,
    ) -> Result<(), ProtocolError>
    where
        F: FnOnce(&mut Self) -> Result<(), ProtocolError>,
    {
        if expected_body_len < 0x80 {
            return self.write_tlv_with(tag, f);
        }
        let reserved = if expected_body_len < 0x100 { 2 } else { 3 };
        self.buf.push(tag);
        let len_start = self.buf.len();
        self.buf.resize(len_start + reserved, 0);
        let content_start = self.buf.len();
        f(self)?;
        let len = self.buf.len() - content_start;
        let (len_buf, len_bytes) = encode_length_stack(len)?;
        match len_bytes.cmp(&reserved) {
            std::cmp::Ordering::Equal => {
                self.buf[len_start..len_start + len_bytes].copy_from_slice(&len_buf[..len_bytes]);
            }
            std::cmp::Ordering::Less => {
                let diff = reserved - len_bytes;
                self.buf
                    .copy_within(content_start..content_start + len, content_start - diff);
                self.buf.truncate(content_start + len - diff);
                self.buf[len_start..len_start + len_bytes].copy_from_slice(&len_buf[..len_bytes]);
                if let Some(off) = self.tracked_offset.as_mut()
                    && *off >= content_start
                {
                    *off -= diff;
                }
            }
            std::cmp::Ordering::Greater => {
                let extra = len_bytes - reserved;
                self.buf.resize(self.buf.len() + extra, 0);
                self.buf
                    .copy_within(content_start..content_start + len, content_start + extra);
                self.buf[len_start..len_start + len_bytes].copy_from_slice(&len_buf[..len_bytes]);
                if let Some(off) = self.tracked_offset.as_mut()
                    && *off >= content_start
                {
                    *off += extra;
                }
            }
        }
        Ok(())
    }

    #[cfg(any(feature = "v3", test))]
    #[inline]
    pub(crate) fn mark_tracked_offset(&mut self) {
        self.tracked_offset = Some(self.buf.len());
    }

    #[inline]
    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    #[cfg(any(feature = "v3", test))]
    #[inline]
    pub(crate) fn into_parts(self) -> (Vec<u8>, Option<usize>) {
        (self.buf, self.tracked_offset)
    }
}

/// Encodes a BER length field onto a 9-byte stack buffer, returning `(buf, len)`.
#[inline]
pub(crate) fn encode_length_stack(length: usize) -> Result<([u8; 9], usize), ProtocolError> {
    let mut buf = [0u8; 9];
    if length < 0x80 {
        buf[0] = length as u8;
        return Ok((buf, 1));
    }
    let be = length.to_be_bytes();
    let first_nonzero = be
        .iter()
        .position(|&b| b != 0)
        .expect("length >= 0x80 is nonzero");
    let count = be.len() - first_nonzero;
    buf[0] = 0x80 | (count as u8);
    buf[1..1 + count].copy_from_slice(&be[first_nonzero..]);
    Ok((buf, 1 + count))
}

/// Encodes a BER length field.
#[cfg(test)]
pub(crate) fn encode_length(length: usize) -> Result<Vec<u8>, ProtocolError> {
    let (buf, len) = encode_length_stack(length)?;
    Ok(buf[..len].to_vec())
}

/// Decodes a BER length field. Indefinite form (0x80), 0xFF, and
/// truncated long-form payloads are rejected.
#[inline]
pub(crate) fn decode_length(data: &[u8], offset: usize) -> Result<(usize, usize), ProtocolError> {
    if offset >= data.len() {
        return Err(ProtocolError::new("BER length is truncated"));
    }
    let first = data[offset];
    let offset = offset + 1;
    if first < 0x80 {
        return Ok((usize::from(first), offset));
    }
    if first == 0xFF {
        return Err(ProtocolError::new("Reserved BER length octet 0xFF"));
    }
    let count = usize::from(first & 0x7F);
    if count == 0 {
        return Err(ProtocolError::new(
            "Indefinite BER lengths are not supported",
        ));
    }
    let end = offset.saturating_add(count);
    if end > data.len() {
        return Err(ProtocolError::new("BER length payload is truncated"));
    }
    let mut value = 0usize;
    for &byte in &data[offset..end] {
        value = value
            .checked_mul(256)
            .and_then(|v| v.checked_add(usize::from(byte)))
            .ok_or_else(|| ProtocolError::new("BER length exceeds usize bounds"))?;
    }
    Ok((value, end))
}

#[allow(dead_code)]
pub(crate) fn encode_tlv(tag: u8, content: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let (len_buf, len_bytes) = encode_length_stack(content.len())?;
    let mut tlv = Vec::with_capacity(1 + len_bytes + content.len());
    tlv.push(tag);
    tlv.extend_from_slice(&len_buf[..len_bytes]);
    tlv.extend_from_slice(content);
    Ok(tlv)
}

/// Decodes a BER TLV (single-octet tag), returning `(tag, content, end)`.
#[inline]
pub(crate) fn decode_tlv(data: &[u8], offset: usize) -> Result<(u8, &[u8], usize), ProtocolError> {
    if offset >= data.len() {
        return Err(ProtocolError::new("BER tag is truncated"));
    }
    let tag = data[offset];
    let (length, content_offset) = decode_length(data, offset + 1)?;
    let end = content_offset.saturating_add(length);
    if end > data.len() {
        return Err(ProtocolError::new("BER content is truncated"));
    }
    Ok((tag, &data[content_offset..end], end))
}

/// Decodes a BER TLV at `offset` requiring `tag == expected_tag`.
#[inline]
pub(crate) fn expect_tlv<'a>(
    data: &'a [u8],
    offset: usize,
    expected_tag: u8,
    what: &str,
) -> Result<(&'a [u8], usize), ProtocolError> {
    let (tag, content, end) = decode_tlv(data, offset)?;
    if tag != expected_tag {
        return Err(ProtocolError::new(format!(
            "Expected {what}, found 0x{tag:02x}"
        )));
    }
    Ok((content, end))
}

/// Decodes a BER TLV at offset `0` requiring `tag == expected_tag` and no trailing bytes.
#[inline]
pub(crate) fn expect_tlv_exact<'a>(
    data: &'a [u8],
    expected_tag: u8,
    what: &str,
) -> Result<&'a [u8], ProtocolError> {
    let (content, end) = expect_tlv(data, 0, expected_tag, what)?;
    expect_end(data, end)?;
    Ok(content)
}

/// Skips a BER TLV at `offset` requiring `tag == expected_tag`, returning `next_offset`.
#[inline]
#[cfg_attr(not(feature = "v3"), allow(dead_code))]
pub(crate) fn skip_tlv(
    data: &[u8],
    offset: usize,
    expected_tag: u8,
    what: &str,
) -> Result<usize, ProtocolError> {
    let (tag, _, end) = decode_tlv(data, offset)?;
    if tag != expected_tag {
        return Err(ProtocolError::new(format!(
            "Expected {what}, found 0x{tag:02x}"
        )));
    }
    Ok(end)
}

/// Requires `offset` to point at the end of `data`.
#[inline]
pub(crate) fn expect_end(data: &[u8], offset: usize) -> Result<(), ProtocolError> {
    if offset != data.len() {
        return Err(ProtocolError::new("Unexpected trailing BER content"));
    }
    Ok(())
}

/// Encodes a bare `SnmpValue` to its BER TLV.
pub fn encode_value(value: &SnmpValue) -> Result<Vec<u8>, ProtocolError> {
    types_codec::encode_value_tlv(value)
}

/// Decodes a bare BER-encoded `SnmpValue`, rejecting trailing content.
pub fn decode_value(data: &[u8]) -> Result<SnmpValue, ProtocolError> {
    types_codec::decode_value_tlv(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_length_supports_short_and_long_forms() {
        assert_eq!(encode_length(0).unwrap(), vec![0x00]);
        assert_eq!(encode_length(127).unwrap(), vec![0x7F]);
        assert_eq!(encode_length(128).unwrap(), vec![0x81, 0x80]);
        assert_eq!(encode_length(256).unwrap(), vec![0x82, 0x01, 0x00]);
    }

    #[test]
    fn decode_length_supports_short_and_long_forms_and_rejects_truncation() {
        assert_eq!(decode_length(&[0x7F], 0).unwrap(), (127, 1));
        assert_eq!(decode_length(&[0x81, 0x80], 0).unwrap(), (128, 2));
        assert_eq!(decode_length(&[0x82, 0x01, 0x00], 0).unwrap(), (256, 3));
        let err = decode_length(&[], 0).unwrap_err();
        assert_eq!(err.message, "BER length is truncated");
        let err = decode_length(&[0x82, 0x01], 0).unwrap_err();
        assert_eq!(err.message, "BER length payload is truncated");
    }

    #[test]
    fn decode_length_rejects_indefinite_form() {
        let err = decode_length(&[0x80], 0).unwrap_err();
        assert_eq!(err.message, "Indefinite BER lengths are not supported");
    }

    #[test]
    fn decode_tlv_rejects_truncated_content() {
        let err = decode_tlv(&[0x02, 0x02, 0x01], 0).unwrap_err();
        assert_eq!(err.message, "BER content is truncated");
    }

    #[test]
    fn decode_tlv_and_expect_end_reject_invalid_framing() {
        assert_eq!(
            decode_tlv(&[0x04, 0x03, b'a', b'b', b'c'], 0).unwrap(),
            (0x04, &b"abc"[..], 5)
        );
        let err = decode_tlv(&[], 0).unwrap_err();
        assert_eq!(err.message, "BER tag is truncated");
        let err = expect_end(&[0x00], 0).unwrap_err();
        assert_eq!(err.message, "Unexpected trailing BER content");
    }

    #[test]
    fn decode_tlv_accepts_maximum_short_form_length() {
        let data = [vec![0x04, 0x7F], vec![0x00; 127]].concat();
        assert_eq!(decode_tlv(&data, 0).unwrap().1.len(), 127);
    }

    #[test]
    fn decode_tlv_accepts_minimal_long_form_length() {
        let data = [vec![0x04, 0x81, 0x80], vec![0x00; 128]].concat();
        let (tag, content, offset) = decode_tlv(&data, 0).unwrap();
        assert_eq!(tag, 0x04);
        assert_eq!(content.len(), 128);
        assert_eq!(offset, 131);
    }

    #[test]
    fn decode_tlv_rejects_length_claim_beyond_payload() {
        let err = decode_tlv(&[0x04, 0x83, 0x00, 0x00, 0x10, 0xAA], 0).unwrap_err();
        assert_eq!(err.message, "BER content is truncated");
    }

    #[test]
    fn ber_writer_handles_long_nested_tlv_and_tracked_offset() {
        let mut w = BerWriter::with_capacity(256);
        w.write_tlv_with(0x30, |w| {
            w.write_tlv_with(0x30, |w| {
                w.mark_tracked_offset();
                w.write_bytes(&[0xAA; 12]);
                Ok(())
            })?;
            w.write_bytes(&[0xBB; 130]);
            Ok(())
        })
        .unwrap();
        let (bytes, offset) = w.into_parts();
        let offset = offset.unwrap();
        assert_eq!(&bytes[offset..offset + 12], &[0xAA; 12]);
    }
}
