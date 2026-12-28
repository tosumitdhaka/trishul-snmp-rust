//! V3Message, UsmSecurityParameters, ScopedPdu, locate_auth_params()

use crate::codec::pdu::{Pdu, decode_pdu_at, write_pdu};
use crate::codec::types_codec::{decode_signed_content, write_signed_tlv};
use crate::codec::{BerWriter, expect_end, expect_tlv, expect_tlv_exact, skip_tlv};
use crate::error::ProtocolError;

// msgFlags bits (RFC 3412 §7.1.9)
/// SNMPv3 `msgFlags` authentication bit (RFC 3412).
pub const MSG_FLAG_AUTH: u8 = 0x01;
/// SNMPv3 `msgFlags` privacy/encryption bit (RFC 3412).
pub const MSG_FLAG_PRIV: u8 = 0x02;
/// SNMPv3 `msgFlags` reportable bit (RFC 3412).
pub const MSG_FLAG_REPORTABLE: u8 = 0x04;

const SEQUENCE_TAG: u8 = 0x30;
const INTEGER_TAG: u8 = 0x02;
const OCTET_STRING_TAG: u8 = 0x04;
const SNMP_V3_VERSION: i64 = 3;
const SECURITY_MODEL_USM: i64 = 3;

/// Decoded USM security parameters (msgSecurityParameters).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsmSecurityParameters {
    /// Authoritative engine identifier.
    pub engine_id: Vec<u8>,
    /// Authoritative engine boots counter.
    pub engine_boots: i64,
    /// Authoritative engine time.
    pub engine_time: i64,
    /// User name.
    pub username: Vec<u8>,
    /// Message authentication parameters (truncated HMAC tag).
    pub auth_params: Vec<u8>,
    /// Privacy parameters (salt).
    pub priv_params: Vec<u8>,
}

/// Decoded SNMPv3 outer message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V3Message {
    /// Message id.
    pub msg_id: i64,
    /// Maximum message size the sender can accept.
    pub msg_max_size: i64,
    /// msgFlags octet (auth/priv/reportable bits).
    pub msg_flags: u8,
    /// Security model (must be USM = 3).
    pub msg_security_model: i64,
    /// Decoded USM security parameters.
    pub usm_params: UsmSecurityParameters,
    /// Raw msgData bytes: ScopedPDU SEQUENCE when priv is off, encryptedPDU
    /// OCTET STRING when on.
    pub msg_data_bytes: Vec<u8>,
    /// Byte offset within the full message where the auth_params *content*
    /// starts — the verifier zero-fills exactly `tag_len` bytes there before
    /// recomputing the HMAC.
    pub auth_params_offset: usize,
}

/// Encodes a full SNMPv3 message.
///
/// `msg_data_bytes` must be a ScopedPDU SEQUENCE when privacy is off, or an
/// encryptedPDU OCTET STRING when the PRIV flag is set. The caller fills
/// `auth_params` with the HMAC (or a protocol-length zero placeholder).
pub fn encode_v3_message(
    msg_id: i64,
    msg_max_size: i64,
    flags: u8,
    usm_params: &UsmSecurityParameters,
    msg_data_bytes: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    let (buf, _) = encode_v3_message_with_auth_offset_inner(
        &V3EncodeInput {
            msg_id,
            msg_max_size,
            flags,
            engine_id: &usm_params.engine_id,
            engine_boots: usm_params.engine_boots,
            engine_time: usm_params.engine_time,
            username: &usm_params.username,
            priv_params: &usm_params.priv_params,
            data: V3EncodeData::Encoded(msg_data_bytes),
        },
        &usm_params.auth_params,
    )?;
    Ok(buf)
}

/// Borrowed inputs for [`encode_v3_message_with_auth_offset`].
pub(crate) struct V3EncodeInput<'a> {
    pub msg_id: i64,
    pub msg_max_size: i64,
    pub flags: u8,
    pub engine_id: &'a [u8],
    pub engine_boots: i64,
    pub engine_time: i64,
    pub username: &'a [u8],
    pub priv_params: &'a [u8],
    pub data: V3EncodeData<'a>,
}

/// How the existing message data should be written into the outer sequence.
#[derive(Clone, Copy)]
pub(crate) enum V3EncodeData<'a> {
    Encoded(&'a [u8]),
    Ciphertext(&'a [u8]),
    Plaintext {
        context_engine_id: &'a [u8],
        context_name: &'a [u8],
        pdu: &'a Pdu,
    },
}

/// Encodes a full SNMPv3 message into a single `BerWriter` buffer with an
/// `auth_len`-byte zero placeholder for `msgAuthenticationParameters`,
/// returning `(wire_bytes, auth_params_content_offset)`.
pub(crate) fn encode_v3_message_with_auth_offset(
    input: &V3EncodeInput<'_>,
    auth_len: usize,
) -> Result<(Vec<u8>, usize), ProtocolError> {
    const ZERO_AUTH: [u8; 64] = [0u8; 64];
    let auth_slice = if auth_len <= ZERO_AUTH.len() {
        &ZERO_AUTH[..auth_len]
    } else {
        return Err(ProtocolError::new(format!(
            "Unsupported USM auth parameter length {auth_len}"
        )));
    };
    encode_v3_message_with_auth_offset_inner(input, auth_slice)
}

fn encode_v3_message_with_auth_offset_inner(
    input: &V3EncodeInput<'_>,
    auth_params: &[u8],
) -> Result<(Vec<u8>, usize), ProtocolError> {
    let V3EncodeInput {
        msg_id,
        msg_max_size,
        flags,
        engine_id,
        engine_boots,
        engine_time,
        username,
        priv_params,
        data,
    } = *input;
    let data_hint = match data {
        V3EncodeData::Encoded(bytes) => bytes.len(),
        V3EncodeData::Ciphertext(bytes) => bytes.len() + 4,
        V3EncodeData::Plaintext {
            context_engine_id,
            context_name,
            pdu,
        } => scoped_body_hint(context_engine_id, context_name, pdu)?,
    };
    let expected_body = 64
        + engine_id.len()
        + username.len()
        + auth_params.len()
        + priv_params.len()
        + data_hint;
    let mut writer = BerWriter::with_capacity(expected_body + 16);
    writer.write_tlv_with_hint(SEQUENCE_TAG, expected_body, |w| {
        write_signed_tlv(w, INTEGER_TAG, SNMP_V3_VERSION)?;
        w.write_tlv_with(SEQUENCE_TAG, |hw| {
            write_signed_tlv(hw, INTEGER_TAG, msg_id)?;
            write_signed_tlv(hw, INTEGER_TAG, msg_max_size)?;
            hw.write_tlv(OCTET_STRING_TAG, &[flags])?;
            write_signed_tlv(hw, INTEGER_TAG, SECURITY_MODEL_USM)
        })?;
        w.write_tlv_with(OCTET_STRING_TAG, |spw| {
            spw.write_tlv_with(SEQUENCE_TAG, |uw| {
                uw.write_tlv(OCTET_STRING_TAG, engine_id)?;
                write_signed_tlv(uw, INTEGER_TAG, engine_boots)?;
                write_signed_tlv(uw, INTEGER_TAG, engine_time)?;
                uw.write_tlv(OCTET_STRING_TAG, username)?;
                uw.write_byte(OCTET_STRING_TAG);
                uw.write_length(auth_params.len())?;
                uw.mark_tracked_offset();
                uw.write_bytes(auth_params);
                uw.write_tlv(OCTET_STRING_TAG, priv_params)
            })
        })?;
        match data {
            V3EncodeData::Encoded(bytes) => {
                w.write_bytes(bytes);
                Ok(())
            }
            V3EncodeData::Ciphertext(bytes) => w.write_tlv(OCTET_STRING_TAG, bytes),
            V3EncodeData::Plaintext {
                context_engine_id,
                context_name,
                pdu,
            } => write_scoped_pdu(w, data_hint, context_engine_id, context_name, pdu),
        }
    })?;
    let (buf, tracked) = writer.into_parts();
    Ok((buf, tracked.unwrap_or(0)))
}

/// Borrowed zero-copy view of decoded USM security parameters.
#[allow(dead_code)]
pub(crate) struct UsmSecurityParametersRef<'a> {
    pub engine_id: &'a [u8],
    pub engine_boots: i64,
    pub engine_time: i64,
    pub username: &'a [u8],
    pub auth_params: &'a [u8],
    pub priv_params: &'a [u8],
}

/// Borrowed zero-copy view of a decoded SNMPv3 outer message.
#[allow(dead_code)]
pub(crate) struct V3MessageRef<'a> {
    pub msg_id: i64,
    pub msg_max_size: i64,
    pub msg_flags: u8,
    pub msg_security_model: i64,
    pub usm_params: UsmSecurityParametersRef<'a>,
    pub msg_data_bytes: &'a [u8],
    pub auth_params_offset: usize,
}

/// Zero-allocation BER header peek for SNMPv3 `msgID`.
/// Returns `None` without allocating if `data` is not an SNMPv3 message.
#[inline]
#[allow(dead_code)]
pub(crate) fn peek_v3_msg_id(data: &[u8]) -> Option<u32> {
    let (tag, content, end) = crate::codec::decode_tlv(data, 0).ok()?;
    if tag != SEQUENCE_TAG || end != data.len() {
        return None;
    }
    let (ver_tag, ver_bytes, offset) = crate::codec::decode_tlv(content, 0).ok()?;
    if ver_tag != INTEGER_TAG || ver_bytes.is_empty() {
        return None;
    }
    let version = decode_signed_content(ver_bytes).ok()?;
    if version != SNMP_V3_VERSION {
        return None;
    }
    let (hdr_tag, hdr_content, _) = crate::codec::decode_tlv(content, offset).ok()?;
    if hdr_tag != SEQUENCE_TAG {
        return None;
    }
    let (id_tag, id_bytes, _) = crate::codec::decode_tlv(hdr_content, 0).ok()?;
    if id_tag != INTEGER_TAG || id_bytes.is_empty() {
        return None;
    }
    let msg_id = decode_signed_content(id_bytes).ok()?;
    if !(0..=i64::from(i32::MAX)).contains(&msg_id) {
        return None;
    }
    u32::try_from(msg_id).ok()
}

/// Zero-copy decoder for a full SNMPv3 outer message, borrowing all byte
/// fields directly from `data`.
pub(crate) fn decode_v3_message_ref(data: &[u8]) -> Result<V3MessageRef<'_>, ProtocolError> {
    let content = expect_tlv_exact(data, SEQUENCE_TAG, "SNMPv3 message SEQUENCE")?;

    let mut offset = 0usize;

    let version = decode_integer(content, &mut offset)?;
    if version != SNMP_V3_VERSION {
        return Err(ProtocolError::new(format!(
            "Expected SNMPv3 version 3, found {version}"
        )));
    }

    let (msg_id, msg_max_size, msg_flags, msg_security_model) =
        decode_header_data(content, &mut offset)?;
    if !(0..=i64::from(i32::MAX)).contains(&msg_id) {
        return Err(ProtocolError::new(format!(
            "SNMPv3 msgID {msg_id} out of range 0..=2147483647"
        )));
    }
    if !(484..=i64::from(i32::MAX)).contains(&msg_max_size) {
        return Err(ProtocolError::new(format!(
            "SNMPv3 msgMaxSize {msg_max_size} out of range 484..=2147483647"
        )));
    }
    if (msg_flags & MSG_FLAG_PRIV != 0) && (msg_flags & MSG_FLAG_AUTH == 0) {
        return Err(ProtocolError::new("SNMPv3 msgFlags sets PRIV without AUTH"));
    }
    if msg_security_model != SECURITY_MODEL_USM {
        return Err(ProtocolError::new(format!(
            "Expected USM security model (3), found {msg_security_model}"
        )));
    }

    // security parameters: OCTET STRING wrapping BER-encoded UsmSecurityParameters
    let (sp_content, sp_offset) = expect_tlv(
        content,
        offset,
        OCTET_STRING_TAG,
        "msgSecurityParameters OCTET STRING",
    )?;
    offset = sp_offset;

    // Offsets come from parser state, not re-encoded lengths
    // (v3message.py:113–120). Since expect_tlv_exact verified the outer SEQUENCE
    // spans all of data, the outer content starts at len(data) - len(content).
    let (usm_params, auth_offset_in_sp) = decode_usm_params_ref_with_offset(sp_content)?;
    if !(0..=i64::from(i32::MAX)).contains(&usm_params.engine_boots) {
        return Err(ProtocolError::new(format!(
            "USM msgAuthoritativeEngineBoots {} out of range 0..=2147483647",
            usm_params.engine_boots
        )));
    }
    if !(0..=i64::from(i32::MAX)).contains(&usm_params.engine_time) {
        return Err(ProtocolError::new(format!(
            "USM msgAuthoritativeEngineTime {} out of range 0..=2147483647",
            usm_params.engine_time
        )));
    }
    let outer_content_start = data.len() - content.len();
    let sp_content_start = outer_content_start + sp_offset - sp_content.len();
    let auth_params_offset = sp_content_start + auth_offset_in_sp;

    // Validate and capture msgData: tag must match the PRIV flag.
    let priv_set = msg_flags & MSG_FLAG_PRIV != 0;
    let (expected_data_tag, label) = if priv_set {
        (
            OCTET_STRING_TAG,
            "msgData as encryptedPDU OCTET STRING (0x04)",
        )
    } else {
        (SEQUENCE_TAG, "msgData as ScopedPDU SEQUENCE (0x30)")
    };
    let msg_data_start = offset;
    let offset = skip_tlv(content, offset, expected_data_tag, label)?;
    expect_end(content, offset)?;
    let msg_data_bytes = &content[msg_data_start..offset];

    Ok(V3MessageRef {
        msg_id,
        msg_max_size,
        msg_flags,
        msg_security_model,
        usm_params,
        msg_data_bytes,
        auth_params_offset,
    })
}

/// Decodes a full SNMPv3 outer message, deriving `auth_params_offset` from
/// parser state so non-canonical BER length forms do not shift it.
pub fn decode_v3_message(data: &[u8]) -> Result<V3Message, ProtocolError> {
    let view = decode_v3_message_ref(data)?;
    Ok(V3Message {
        msg_id: view.msg_id,
        msg_max_size: view.msg_max_size,
        msg_flags: view.msg_flags,
        msg_security_model: view.msg_security_model,
        usm_params: UsmSecurityParameters {
            engine_id: view.usm_params.engine_id.to_vec(),
            engine_boots: view.usm_params.engine_boots,
            engine_time: view.usm_params.engine_time,
            username: view.usm_params.username.to_vec(),
            auth_params: view.usm_params.auth_params.to_vec(),
            priv_params: view.usm_params.priv_params.to_vec(),
        },
        msg_data_bytes: view.msg_data_bytes.to_vec(),
        auth_params_offset: view.auth_params_offset,
    })
}

/// Encodes a ScopedPDU in a single `BerWriter` buffer.
pub fn encode_scoped_pdu(
    engine_id: &[u8],
    context_name: &[u8],
    pdu: &Pdu,
) -> Result<Vec<u8>, ProtocolError> {
    let hint = scoped_body_hint(engine_id, context_name, pdu)?;
    let mut writer = BerWriter::with_capacity(hint + 16);
    write_scoped_pdu(&mut writer, hint, engine_id, context_name, pdu)?;
    Ok(writer.into_vec())
}

fn scoped_body_hint(
    engine_id: &[u8],
    context_name: &[u8],
    pdu: &Pdu,
) -> Result<usize, ProtocolError> {
    if pdu.kind() == crate::codec::pdu::PduKind::Trap {
        return Err(ProtocolError::new(
            "SNMPv1 Trap-PDU (0xA4) is not valid in SNMPv3",
        ));
    }
    Ok(24 + engine_id.len() + context_name.len() + pdu.varbinds().len() * 28)
}

fn write_scoped_pdu(
    writer: &mut BerWriter,
    hint: usize,
    engine_id: &[u8],
    context_name: &[u8],
    pdu: &Pdu,
) -> Result<(), ProtocolError> {
    writer.write_tlv_with_hint(SEQUENCE_TAG, hint, |w| {
        w.write_tlv(OCTET_STRING_TAG, engine_id)?;
        w.write_tlv(OCTET_STRING_TAG, context_name)?;
        write_pdu(w, pdu)
    })
}

/// Decodes a ScopedPDU, borrowing `contextEngineID` and `contextName` slices
/// without heap allocation.
#[inline]
pub(crate) fn decode_scoped_pdu_ref(data: &[u8]) -> Result<(&[u8], &[u8], Pdu), ProtocolError> {
    let content = expect_tlv_exact(data, SEQUENCE_TAG, "ScopedPDU SEQUENCE")?;

    let mut offset = 0usize;
    let engine_id = decode_octet_slice(content, &mut offset)?;
    let context_name = decode_octet_slice(content, &mut offset)?;
    let (pdu, pdu_end) = decode_pdu_at(content, offset)?;
    expect_end(content, pdu_end)?;
    if pdu.kind() == crate::codec::pdu::PduKind::Trap {
        return Err(ProtocolError::new(
            "SNMPv1 Trap-PDU (0xA4) is not valid in SNMPv3",
        ));
    }
    Ok((engine_id, context_name, pdu))
}

/// Decodes a ScopedPDU into `(engine_id, context_name, pdu)`.
/// REPORT PDUs (0xA8) decode through the standard PDU codec (`PduKind::Report`
/// is first-class here).
pub fn decode_scoped_pdu(data: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Pdu), ProtocolError> {
    let (engine_id, context_name, pdu) = decode_scoped_pdu_ref(data)?;
    Ok((engine_id.to_vec(), context_name.to_vec(), pdu))
}

/// Walks the fixed outer structure of a BER-encoded SNMPv3 message and returns
/// the byte offset (within `data`) of the `msgAuthenticationParameters` OCTET
/// STRING *content* — the position USM verification zero-fills before
/// recomputing the HMAC.
///
/// Offsets are derived from parser state (`len(data) - len(content)`), never
/// from re-encoded lengths, so non-canonical long-form BER length octets do
/// not shift the result.
pub fn locate_auth_params(data: &[u8]) -> Result<usize, ProtocolError> {
    locate_auth_params_span(data).map(|(offset, _)| offset)
}

/// Returns `(offset, len)` of `msgAuthenticationParameters` content within `data`.
pub(crate) fn locate_auth_params_span(data: &[u8]) -> Result<(usize, usize), ProtocolError> {
    let outer_content = expect_tlv_exact(data, SEQUENCE_TAG, "SNMPv3 message SEQUENCE")?;

    let mut offset = 0usize;
    offset = skip_tlv(outer_content, offset, INTEGER_TAG, "INTEGER")?;
    offset = skip_tlv(
        outer_content,
        offset,
        SEQUENCE_TAG,
        "msgGlobalData SEQUENCE",
    )?;
    let (sp_content, next) = expect_tlv(
        outer_content,
        offset,
        OCTET_STRING_TAG,
        "msgSecurityParameters OCTET STRING",
    )?;
    offset = next;

    let usm_content = expect_tlv_exact(sp_content, SEQUENCE_TAG, "UsmSecurityParameters SEQUENCE")?;

    let mut inner = 0usize;
    inner = skip_tlv(usm_content, inner, OCTET_STRING_TAG, "OCTET STRING")?;
    inner = skip_tlv(usm_content, inner, INTEGER_TAG, "INTEGER")?;
    inner = skip_tlv(usm_content, inner, INTEGER_TAG, "INTEGER")?;
    inner = skip_tlv(usm_content, inner, OCTET_STRING_TAG, "OCTET STRING")?;
    let (auth_content, auth_end) = expect_tlv(
        usm_content,
        inner,
        OCTET_STRING_TAG,
        "msgAuthenticationParameters OCTET STRING",
    )?;

    let outer_content_start = data.len() - outer_content.len();
    let sp_content_start = outer_content_start + offset - sp_content.len();
    let usm_content_start = sp_content_start + (sp_content.len() - usm_content.len());
    Ok((
        usm_content_start + auth_end - auth_content.len(),
        auth_content.len(),
    ))
}

// ── internal helpers ─────────────────────────────────────────────────────────

fn decode_header_data(
    data: &[u8],
    offset: &mut usize,
) -> Result<(i64, i64, u8, i64), ProtocolError> {
    let (content, end) = expect_tlv(data, *offset, SEQUENCE_TAG, "msgGlobalData SEQUENCE")?;
    *offset = end;

    let mut inner = 0usize;
    let msg_id = decode_integer(content, &mut inner)?;
    let msg_max_size = decode_integer(content, &mut inner)?;
    let (flags_content, flags_end) =
        expect_tlv(content, inner, OCTET_STRING_TAG, "msgFlags OCTET STRING")?;
    if flags_content.len() != 1 {
        return Err(ProtocolError::new("msgFlags must be exactly one octet"));
    }
    inner = flags_end;
    let security_model = decode_integer(content, &mut inner)?;
    expect_end(content, inner)?;
    Ok((msg_id, msg_max_size, flags_content[0], security_model))
}

/// Zero-copy decoder for UsmSecurityParameters plus the byte offset (within
/// `data`) of the auth_params *content*.
fn decode_usm_params_ref_with_offset(
    data: &[u8],
) -> Result<(UsmSecurityParametersRef<'_>, usize), ProtocolError> {
    let content = expect_tlv_exact(data, SEQUENCE_TAG, "UsmSecurityParameters SEQUENCE")?;

    // content starts at len(data) - len(content); derive offsets from parser
    // state so non-canonical length encodings do not shift the pointer.
    let content_start = data.len() - content.len();

    let mut offset = 0usize;
    let engine_id = decode_octet_slice(content, &mut offset)?;
    let engine_boots = decode_integer(content, &mut offset)?;
    let engine_time = decode_integer(content, &mut offset)?;
    let username = decode_octet_slice(content, &mut offset)?;

    let (auth_content, auth_end) = expect_tlv(
        content,
        offset,
        OCTET_STRING_TAG,
        "msgAuthenticationParameters OCTET STRING",
    )?;
    let auth_offset_in_data = content_start + auth_end - auth_content.len();
    offset = auth_end;

    let priv_params = decode_octet_slice(content, &mut offset)?;
    expect_end(content, offset)?;

    Ok((
        UsmSecurityParametersRef {
            engine_id,
            engine_boots,
            engine_time,
            username,
            auth_params: auth_content,
            priv_params,
        },
        auth_offset_in_data,
    ))
}

#[inline]
fn decode_integer(data: &[u8], offset: &mut usize) -> Result<i64, ProtocolError> {
    let (content, end) = expect_tlv(data, *offset, INTEGER_TAG, "INTEGER")?;
    if content.is_empty() {
        return Err(ProtocolError::new("INTEGER content cannot be empty"));
    }
    let value = decode_signed_content(content)?;
    *offset = end;
    Ok(value)
}

#[inline]
fn decode_octet_slice<'a>(data: &'a [u8], offset: &mut usize) -> Result<&'a [u8], ProtocolError> {
    let (content, end) = expect_tlv(data, *offset, OCTET_STRING_TAG, "OCTET STRING")?;
    *offset = end;
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::oid::Oid;
    use crate::types::value::SnmpValue;
    use crate::types::varbind::VarBind;

    fn oid(arcs: &[u32]) -> Oid {
        Oid::from_arcs(arcs).unwrap()
    }

    fn get_pdu(request_id: i64) -> Pdu {
        Pdu::standard(
            crate::codec::pdu::StandardPduKind::GetRequest,
            request_id as i32,
            vec![VarBind::new(
                oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
                SnmpValue::Null,
            )],
        )
    }

    fn sample_usm(auth: &[u8], priv_params: &[u8]) -> UsmSecurityParameters {
        UsmSecurityParameters {
            engine_id: vec![
                0x80, 0x00, 0x1f, 0x88, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            engine_boots: 5,
            engine_time: 12345,
            username: b"simulator".to_vec(),
            auth_params: auth.to_vec(),
            priv_params: priv_params.to_vec(),
        }
    }

    #[test]
    fn usm_params_and_v3_message_roundtrip() {
        let usm = sample_usm(&[0u8; 12], &[]);
        let scoped = encode_scoped_pdu(&usm.engine_id, b"", &get_pdu(7)).unwrap();
        let raw = encode_v3_message(101, 65507, MSG_FLAG_REPORTABLE, &usm, &scoped).unwrap();
        let view = decode_v3_message(&raw).unwrap();
        assert_eq!(view.msg_id, 101);
        assert_eq!(view.msg_max_size, 65507);
        assert_eq!(view.msg_flags, MSG_FLAG_REPORTABLE);
        assert_eq!(view.msg_security_model, 3);
        assert_eq!(view.usm_params, usm);
        let (eid, ctx, pdu) = decode_scoped_pdu(&view.msg_data_bytes).unwrap();
        assert_eq!(eid, usm.engine_id);
        assert!(ctx.is_empty());
        assert_eq!(pdu.request_id(), 7);
    }

    #[test]
    fn locate_auth_params_matches_decode_offset() {
        let usm = sample_usm(&[0u8; 24], &[]);
        let scoped = encode_scoped_pdu(&usm.engine_id, b"ctx", &get_pdu(1)).unwrap();
        let raw = encode_v3_message(1, 65507, MSG_FLAG_AUTH | MSG_FLAG_REPORTABLE, &usm, &scoped)
            .unwrap();
        assert_eq!(
            locate_auth_params(&raw).unwrap(),
            decode_v3_message(&raw).unwrap().auth_params_offset
        );
    }

    #[test]
    fn encode_with_auth_offset_matches_locate() {
        let usm = sample_usm(&[0u8; 12], &[]);
        let scoped = encode_scoped_pdu(&usm.engine_id, b"ctx", &get_pdu(1)).unwrap();
        let (raw, offset) = encode_v3_message_with_auth_offset(
            &V3EncodeInput {
                msg_id: 1,
                msg_max_size: 65507,
                flags: MSG_FLAG_AUTH | MSG_FLAG_REPORTABLE,
                engine_id: &usm.engine_id,
                engine_boots: usm.engine_boots,
                engine_time: usm.engine_time,
                username: &usm.username,
                priv_params: &usm.priv_params,
                data: V3EncodeData::Encoded(&scoped),
            },
            12,
        )
        .unwrap();
        assert_eq!(offset, locate_auth_params(&raw).unwrap());
    }

    #[test]
    fn decode_v3_message_rejects_wrong_version() {
        let usm = sample_usm(&[], &[]);
        let scoped = encode_scoped_pdu(&usm.engine_id, b"", &get_pdu(1)).unwrap();
        let raw = encode_v3_message(1, 65507, 0, &usm, &scoped).unwrap();
        // Rewrite the version INTEGER content to 2.
        let mut bytes = raw.clone();
        bytes[4] = 0x02; // version value 3 -> 2 (content starts at index 4)
        let err = decode_v3_message(&bytes).unwrap_err();
        assert!(
            err.to_string()
                .contains("Expected SNMPv3 version 3, found 2")
        );
    }

    #[test]
    fn decode_v3_message_rejects_wrong_outer_tag() {
        let err = decode_v3_message(&[0x02, 0x01, 0x03]).unwrap_err();
        assert!(
            err.to_string()
                .contains("Expected SNMPv3 message SEQUENCE, found 0x02")
        );
    }

    #[test]
    fn decode_scoped_pdu_rejects_trailing_bytes() {
        let usm = sample_usm(&[], &[]);
        let scoped = encode_scoped_pdu(&usm.engine_id, b"", &get_pdu(1)).unwrap();
        let mut bytes = scoped.clone();
        bytes.push(0x00);
        let err = decode_scoped_pdu(&bytes).unwrap_err();
        assert!(err.to_string().contains("Unexpected trailing"));
    }
}
