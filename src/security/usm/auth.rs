//! Truncated HMAC stamp/verify, zero-fill semantics (← usm.py:622–645)

use subtle::ConstantTimeEq;

use crate::codec::v3::locate_auth_params_span;
use crate::error::{Error, ProtocolError};
use crate::security::usm::kdf::{AuthProtocol, auth_enabled, auth_tag_length, hmac_digest};

/// Zero-fill semantics are byte-exact (usm.py:640–644): verification zeroes
/// **exactly `tag_len` bytes** at the located offset — not the received
/// field's length — and compares only the first `tag_len` bytes of the
/// received value. Consequences to replicate: an over-long received auth field
/// contributes its extra bytes raw to the MAC input but they are ignored for
/// comparison; an under-long field lets zeros spill into the following TLV
/// (framing altered, MAC fails).
///
/// Computes the truncated HMAC tag over `raw` (usm.py:_compute_auth_tag).
///
/// Callers must zero the auth_params placeholder at the located offset before
/// calling: the MAC input is the full message as given.
pub fn compute_auth_tag(raw: &[u8], key: &[u8], protocol: AuthProtocol) -> Vec<u8> {
    let digest = hmac_digest(key, raw, protocol);
    digest[..auth_tag_length(protocol)].to_vec()
}

/// Send side: the placeholder is exactly `tag_len` zero bytes before splicing
/// the computed HMAC (usm.py:622–629). Locates the offset itself.
pub fn stamp_auth(raw: &[u8], key: &[u8], protocol: AuthProtocol) -> Result<Vec<u8>, Error> {
    if !auth_enabled(protocol) {
        return Ok(raw.to_vec());
    }
    let (offset, auth_len) = locate_auth_params_span(raw)?;
    let tag_len = auth_tag_length(protocol);
    if auth_len != tag_len {
        return Err(Error::Protocol(ProtocolError::new(format!(
            "auth_params length {auth_len} does not match expected tag length {tag_len}"
        ))));
    }
    let end = offset
        .checked_add(tag_len)
        .filter(|&end| end <= raw.len())
        .ok_or_else(|| Error::Protocol(ProtocolError::new("auth_params offset out of bounds")))?;
    let zeroed = zero_fill(raw, offset, tag_len);
    let tag = compute_auth_tag(&zeroed, key, protocol);
    let mut out = raw[..offset].to_vec();
    out.extend_from_slice(&tag);
    out.extend_from_slice(&raw[end..]);
    Ok(out)
}

/// Verification (usm.py:_verify_auth). Returns `Error::Authentication` on
/// HMAC mismatch via a constant-time comparison of the first `tag_len` bytes.
pub fn verify_auth(
    raw: &[u8],
    offset: usize,
    received_tag: &[u8],
    key: &[u8],
    protocol: AuthProtocol,
) -> Result<(), Error> {
    if !auth_enabled(protocol) {
        return Ok(());
    }
    let tag_len = auth_tag_length(protocol);
    if received_tag.len() != tag_len {
        return Err(Error::Authentication);
    }
    let zeroed = zero_fill(raw, offset, tag_len);
    let expected = compute_auth_tag(&zeroed, key, protocol);
    let matches =
        expected.len() == received_tag.len() && expected.ct_eq(received_tag).unwrap_u8() == 1;
    if !matches {
        return Err(Error::Authentication);
    }
    Ok(())
}

/// Zeroes exactly `tag_len` bytes at `offset`.
fn zero_fill(raw: &[u8], offset: usize, tag_len: usize) -> Vec<u8> {
    let mut out = raw.to_vec();
    let end = offset.saturating_add(tag_len).min(out.len());
    if offset < out.len() {
        for slot in &mut out[offset..end] {
            *slot = 0;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::v3::locate_auth_params;
    use crate::security::usm::kdf::localize_key;
    use crate::types::oid::Oid;
    use crate::types::value::SnmpValue;
    use crate::types::varbind::VarBind;

    fn engine_id() -> Vec<u8> {
        vec![
            0x80, 0x00, 0x1f, 0x88, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]
    }

    fn get_pdu() -> crate::codec::pdu::Pdu {
        crate::codec::pdu::Pdu {
            kind: crate::codec::pdu::PduKind::GetRequest,
            request_id: 7,
            error_status: 0,
            error_index: 0,
            varbinds: vec![VarBind::new(
                Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap(),
                SnmpValue::Null,
            )],
            v1_trap: None,
        }
    }

    fn wrapped(protocol: AuthProtocol) -> Vec<u8> {
        let usm = crate::codec::v3::UsmSecurityParameters {
            engine_id: engine_id(),
            engine_boots: 2,
            engine_time: 500,
            username: b"parity".to_vec(),
            auth_params: vec![0u8; auth_tag_length(protocol)],
            priv_params: Vec::new(),
        };
        let scoped = crate::codec::v3::encode_scoped_pdu(&usm.engine_id, b"", &get_pdu()).unwrap();
        crate::codec::v3::encode_v3_message(
            1,
            65507,
            crate::codec::v3::MSG_FLAG_AUTH | crate::codec::v3::MSG_FLAG_REPORTABLE,
            &usm,
            &scoped,
        )
        .unwrap()
    }

    #[test]
    fn verify_accepts_stamped_message() {
        for protocol in [
            crate::security::usm::kdf::AuthProtocol::Md5,
            AuthProtocol::Sha1,
            AuthProtocol::Sha224,
            AuthProtocol::Sha256,
            AuthProtocol::Sha384,
            AuthProtocol::Sha512,
        ] {
            let key = localize_key(b"maplesyrup", &engine_id(), protocol).unwrap();
            let stamped = stamp_auth(&wrapped(protocol), &key, protocol).unwrap();
            let offset = locate_auth_params(&stamped).unwrap();
            let view = crate::codec::v3::decode_v3_message(&stamped).unwrap();
            verify_auth(
                &stamped,
                offset,
                &view.usm_params.auth_params,
                &key,
                protocol,
            )
            .unwrap();
        }
    }

    #[test]
    fn verify_rejects_tampered_message() {
        let protocol = AuthProtocol::Sha256;
        let key = localize_key(b"maplesyrup", &engine_id(), protocol).unwrap();
        let mut stamped = stamp_auth(&wrapped(protocol), &key, protocol).unwrap();
        let offset = locate_auth_params(&stamped).unwrap();
        // Flip a bit in the PDU area.
        let last = stamped.len() - 1;
        stamped[last] ^= 0x01;
        let view = crate::codec::v3::decode_v3_message(&stamped).unwrap();
        let err = verify_auth(
            &stamped,
            offset,
            &view.usm_params.auth_params,
            &key,
            protocol,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Authentication));
    }

    #[test]
    fn verify_rejects_overlong_and_underlong_auth_params() {
        let protocol = AuthProtocol::Sha256;
        let key = localize_key(b"maplesyrup", &engine_id(), protocol).unwrap();
        let tag_len = auth_tag_length(protocol);
        let overlong_usm = crate::codec::v3::UsmSecurityParameters {
            engine_id: engine_id(),
            engine_boots: 2,
            engine_time: 500,
            username: b"parity".to_vec(),
            auth_params: vec![0u8; tag_len + 1],
            priv_params: Vec::new(),
        };
        let scoped =
            crate::codec::v3::encode_scoped_pdu(&overlong_usm.engine_id, b"", &get_pdu()).unwrap();
        let raw_overlong = crate::codec::v3::encode_v3_message(
            1,
            65507,
            crate::codec::v3::MSG_FLAG_AUTH | crate::codec::v3::MSG_FLAG_REPORTABLE,
            &overlong_usm,
            &scoped,
        )
        .unwrap();
        let offset = locate_auth_params(&raw_overlong).unwrap();
        let tag = compute_auth_tag(&raw_overlong, &key, protocol);
        let mut signed = raw_overlong.clone();
        signed[offset..offset + tag_len].copy_from_slice(&tag);
        assert!(matches!(
            verify_auth(
                &signed,
                offset,
                &signed[offset..offset + tag_len + 1],
                &key,
                protocol
            ),
            Err(Error::Authentication)
        ));
        assert!(matches!(
            verify_auth(
                &signed,
                offset,
                &signed[offset..offset + tag_len - 1],
                &key,
                protocol
            ),
            Err(Error::Authentication)
        ));
        assert!(stamp_auth(&raw_overlong, &key, protocol).is_err());
    }
}
