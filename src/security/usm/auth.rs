//! Truncated HMAC stamp/verify, zero-fill semantics (← usm.py:622–645)

use hmac::{Mac, SimpleHmac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

use crate::codec::v3::locate_auth_params_span;
use crate::error::{Error, ProtocolError};
use crate::security::usm::kdf::{
    AuthProtocol, auth_enabled, auth_tag_length, hmac_digest_slices_into,
};

const ZERO_AUTH: [u8; 48] = [0u8; 48];

/// Pre-keyed HMAC template cached per active engine on [`UsmEngineState`].
/// Cloning a `SimpleHmac<D>` copies only stack block state (zero heap
/// allocations per packet).
#[derive(Clone)]
pub(crate) enum CompiledAuthKey {
    None,
    Md5(Box<SimpleHmac<Md5>>),
    Sha1(Box<SimpleHmac<Sha1>>),
    Sha224(Box<SimpleHmac<Sha224>>),
    Sha256(Box<SimpleHmac<Sha256>>),
    Sha384(Box<SimpleHmac<Sha384>>),
    Sha512(Box<SimpleHmac<Sha512>>),
}

impl CompiledAuthKey {
    pub(crate) fn new(protocol: AuthProtocol, key: &[u8]) -> Self {
        match protocol {
            AuthProtocol::None => Self::None,
            AuthProtocol::Md5 => Self::Md5(Box::new(
                <SimpleHmac<Md5> as Mac>::new_from_slice(key).expect("HMAC accepts any key length"),
            )),
            AuthProtocol::Sha1 => Self::Sha1(Box::new(
                <SimpleHmac<Sha1> as Mac>::new_from_slice(key)
                    .expect("HMAC accepts any key length"),
            )),
            AuthProtocol::Sha224 => Self::Sha224(Box::new(
                <SimpleHmac<Sha224> as Mac>::new_from_slice(key)
                    .expect("HMAC accepts any key length"),
            )),
            AuthProtocol::Sha256 => Self::Sha256(Box::new(
                <SimpleHmac<Sha256> as Mac>::new_from_slice(key)
                    .expect("HMAC accepts any key length"),
            )),
            AuthProtocol::Sha384 => Self::Sha384(Box::new(
                <SimpleHmac<Sha384> as Mac>::new_from_slice(key)
                    .expect("HMAC accepts any key length"),
            )),
            AuthProtocol::Sha512 => Self::Sha512(Box::new(
                <SimpleHmac<Sha512> as Mac>::new_from_slice(key)
                    .expect("HMAC accepts any key length"),
            )),
        }
    }

    #[inline]
    pub(crate) fn tag_len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Md5(_) | Self::Sha1(_) => 12,
            Self::Sha224(_) => 16,
            Self::Sha256(_) => 24,
            Self::Sha384(_) => 32,
            Self::Sha512(_) => 48,
        }
    }

    /// Streams `slices` into a cloned pre-keyed HMAC, writing the truncated tag
    /// into `out[..tag_len]` and returning `tag_len` (0 heap allocations).
    #[inline]
    pub(crate) fn compute_tag_slices(&self, slices: &[&[u8]], out: &mut [u8; 64]) -> usize {
        let tag_len = self.tag_len();
        match self {
            Self::None => 0,
            Self::Md5(mac) => finalize_mac((**mac).clone(), slices, tag_len, out),
            Self::Sha1(mac) => finalize_mac((**mac).clone(), slices, tag_len, out),
            Self::Sha224(mac) => finalize_mac((**mac).clone(), slices, tag_len, out),
            Self::Sha256(mac) => finalize_mac((**mac).clone(), slices, tag_len, out),
            Self::Sha384(mac) => finalize_mac((**mac).clone(), slices, tag_len, out),
            Self::Sha512(mac) => finalize_mac((**mac).clone(), slices, tag_len, out),
        }
    }

    /// Stamps the truncated HMAC directly into `raw[offset..offset + tag_len]`
    /// with zero heap allocations.
    pub(crate) fn stamp_in_place(&self, raw: &mut [u8], offset: usize) -> Result<(), Error> {
        let tag_len = self.tag_len();
        if tag_len == 0 {
            return Ok(());
        }
        let end = offset
            .checked_add(tag_len)
            .filter(|&end| end <= raw.len())
            .ok_or_else(|| {
                Error::Protocol(ProtocolError::new("auth_params offset out of bounds"))
            })?;
        let mut tag = [0u8; 64];
        self.compute_tag_slices(
            &[&raw[..offset], &ZERO_AUTH[..tag_len], &raw[end..]],
            &mut tag,
        );
        raw[offset..end].copy_from_slice(&tag[..tag_len]);
        Ok(())
    }

    /// Verifies `received_tag` against `raw` with zero-fill at `offset` using
    /// a 3-slice streaming HMAC (0 heap allocations).
    pub(crate) fn verify(
        &self,
        raw: &[u8],
        offset: usize,
        received_tag: &[u8],
    ) -> Result<(), Error> {
        let tag_len = self.tag_len();
        if tag_len == 0 {
            return Ok(());
        }
        if received_tag.len() != tag_len {
            return Err(Error::Authentication);
        }
        let mut expected = [0u8; 64];
        if offset < raw.len() {
            let zero_end = offset.saturating_add(tag_len).min(raw.len());
            let zero_count = zero_end - offset;
            self.compute_tag_slices(
                &[&raw[..offset], &ZERO_AUTH[..zero_count], &raw[zero_end..]],
                &mut expected,
            );
        } else {
            self.compute_tag_slices(&[raw], &mut expected);
        }
        if expected[..tag_len].ct_eq(received_tag).unwrap_u8() != 1 {
            return Err(Error::Authentication);
        }
        Ok(())
    }
}

#[inline]
fn finalize_mac<M: Mac>(mut mac: M, slices: &[&[u8]], tag_len: usize, out: &mut [u8; 64]) -> usize {
    for slice in slices {
        mac.update(slice);
    }
    let bytes = mac.finalize().into_bytes();
    out[..tag_len].copy_from_slice(&bytes[..tag_len]);
    tag_len
}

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
    let mut out = [0u8; 64];
    hmac_digest_slices_into(key, &[raw], protocol, &mut out);
    out[..auth_tag_length(protocol)].to_vec()
}

/// Stamps the truncated HMAC directly into `raw[offset..offset + tag_len]`
/// with zero heap allocations.
pub(crate) fn stamp_auth_in_place(
    raw: &mut [u8],
    offset: usize,
    key: &[u8],
    protocol: AuthProtocol,
) -> Result<(), Error> {
    let tag_len = auth_tag_length(protocol);
    if tag_len == 0 {
        return Ok(());
    }
    let end = offset
        .checked_add(tag_len)
        .filter(|&end| end <= raw.len())
        .ok_or_else(|| Error::Protocol(ProtocolError::new("auth_params offset out of bounds")))?;
    let mut tag = [0u8; 64];
    hmac_digest_slices_into(
        key,
        &[&raw[..offset], &ZERO_AUTH[..tag_len], &raw[end..]],
        protocol,
        &mut tag,
    );
    raw[offset..end].copy_from_slice(&tag[..tag_len]);
    Ok(())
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
    let mut out = raw.to_vec();
    stamp_auth_in_place(&mut out, offset, key, protocol)?;
    Ok(out)
}

/// Verification (usm.py:_verify_auth). Returns `Error::Authentication` on
/// HMAC mismatch via a constant-time comparison of the first `tag_len` bytes.
/// Uses 3-slice streaming HMAC with zero heap allocations.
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
    let mut expected = [0u8; 64];
    if offset < raw.len() {
        let zero_end = offset.saturating_add(tag_len).min(raw.len());
        let zero_count = zero_end - offset;
        hmac_digest_slices_into(
            key,
            &[&raw[..offset], &ZERO_AUTH[..zero_count], &raw[zero_end..]],
            protocol,
            &mut expected,
        );
    } else {
        hmac_digest_slices_into(key, &[raw], protocol, &mut expected);
    }
    if expected[..tag_len].ct_eq(received_tag).unwrap_u8() != 1 {
        return Err(Error::Authentication);
    }
    Ok(())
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
        crate::codec::pdu::Pdu::standard(
            crate::codec::pdu::StandardPduKind::GetRequest,
            7,
            vec![VarBind::new(
                Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap(),
                SnmpValue::Null,
            )],
        )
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
