//! Ku/localize, RFC 3414 §2.6 + RFC 7860 §2.2 (← usm.py:499–953 KDF region)

use hmac::{Mac, SimpleHmac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use crate::error::{Error, ProtocolError};

macro_rules! define_auth_protocols {
    ($($(#[$meta:meta])* $variant:ident => ($name:literal, $key_len:expr, $tag_len:expr)),* $(,)?) => {
        /// USM authentication protocols (RFC 3414 MD5/SHA-1 + RFC 7860 SHA-2).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum AuthProtocol {
            $($(#[$meta])* $variant,)*
        }

        impl AuthProtocol {
            /// Protocol label used in diagnostics and error messages.
            #[inline]
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }

            #[inline]
            const fn localized_key_length(self) -> usize {
                match self {
                    $(Self::$variant => $key_len,)*
                }
            }

            #[inline]
            const fn tag_length(self) -> usize {
                match self {
                    $(Self::$variant => $tag_len,)*
                }
            }
        }
    };
}

define_auth_protocols! {
    /// No authentication.
    None => ("NONE", 0, 0),
    /// HMAC-MD5-96.
    Md5 => ("MD5", 16, 12),
    /// HMAC-SHA-1-96.
    Sha1 => ("SHA1", 20, 12),
    /// HMAC-SHA-224-128 (RFC 7860).
    Sha224 => ("SHA224", 28, 16),
    /// HMAC-SHA-256-192 (RFC 7860).
    Sha256 => ("SHA256", 32, 24),
    /// HMAC-SHA-384-256 (RFC 7860).
    Sha384 => ("SHA384", 48, 32),
    /// HMAC-SHA-512-384 (RFC 7860).
    Sha512 => ("SHA512", 64, 48),
}

/// USM privacy protocols. DES-CBC is locked out (architecture §1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrivProtocol {
    /// No privacy.
    None,
    /// AES-128-CFB (RFC 3826).
    Aes128,
    /// AES-192-CFB (Blumenthal derivation).
    Aes192,
    /// AES-256-CFB (Blumenthal derivation).
    Aes256,
    /// 3DES-EDE (draft-reeder).
    Des3Ede,
}

/// Required length of an already-localized auth key per protocol: the hash
/// digest length (RFC 3414 / RFC 7860).
#[inline]
#[must_use]
pub fn auth_localized_key_length(protocol: AuthProtocol) -> usize {
    protocol.localized_key_length()
}

/// Truncated HMAC tag length per protocol (RFC 3414 §3.3.2 / RFC 7860 §3.1).
#[inline]
#[must_use]
pub fn auth_tag_length(protocol: AuthProtocol) -> usize {
    protocol.tag_length()
}

macro_rules! dispatch_digest {
    ($proto:expr, $none:expr, $op:ident ($($arg:expr),+ $(,)?)) => {
        match $proto {
            AuthProtocol::None => $none,
            AuthProtocol::Md5 => $op::<Md5>($($arg),+),
            AuthProtocol::Sha1 => $op::<Sha1>($($arg),+),
            AuthProtocol::Sha224 => $op::<Sha224>($($arg),+),
            AuthProtocol::Sha256 => $op::<Sha256>($($arg),+),
            AuthProtocol::Sha384 => $op::<Sha384>($($arg),+),
            AuthProtocol::Sha512 => $op::<Sha512>($($arg),+),
        }
    };
}

/// Whether the protocol authenticates.
#[inline]
#[must_use]
pub fn auth_enabled(protocol: AuthProtocol) -> bool {
    protocol != AuthProtocol::None
}

/// RFC 3414 §2.6 step 1: engine-independent user key Ku — hash *password*
/// repeated into a 1 MiB buffer (usm.py:_password_to_ku).
pub fn password_to_ku(password: &[u8], protocol: AuthProtocol) -> Zeroizing<Vec<u8>> {
    if protocol == AuthProtocol::None {
        return Zeroizing::new(Vec::new());
    }
    let digest = dispatch_digest!(protocol, Vec::new(), stream_ku(password));
    Zeroizing::new(digest)
}

fn stream_ku<D>(password: &[u8]) -> Vec<u8>
where
    D: hmac::digest::Digest,
{
    const TOTAL: usize = 1_048_576;
    let mut hasher = D::new();
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let plen = password.len();
    let mut written = 0usize;
    while written < TOTAL {
        let take = (TOTAL - written).min(chunk.len());
        if plen > 0 {
            for (j, slot) in chunk[..take].iter_mut().enumerate() {
                *slot = password[(written + j) % plen];
            }
        }
        hasher.update(&chunk[..take]);
        written += take;
    }
    hasher.finalize().to_vec()
}

/// RFC 3414 §2.6 step 2 / RFC 7860 §2.2: localized key
/// `Kul = H(Ku || engine_id || Ku)` (usm.py:_localize_key).
///
/// No caching here — the model's state cache owns caching.
pub fn localize_key(
    password: &[u8],
    engine_id: &[u8],
    protocol: AuthProtocol,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !auth_enabled(protocol) {
        return Err(Error::Protocol(ProtocolError::new(
            "Cannot localize key without an auth protocol",
        )));
    }
    let ku = password_to_ku(password, protocol);
    Ok(localize_ku(&ku, engine_id, protocol))
}

/// RFC 3414 §2.6 step 2: `Kul = H(Ku || engine_id || Ku)` (plain digest, not
/// HMAC), streamed directly into the hasher without intermediate concatenation.
pub fn localize_ku(ku: &[u8], engine_id: &[u8], protocol: AuthProtocol) -> Zeroizing<Vec<u8>> {
    let digest = dispatch_digest!(protocol, Vec::new(), digest_slices(&[ku, engine_id, ku]));
    Zeroizing::new(digest)
}

/// Plain hash digest (the RFC 3414 KDF steps use `H`, not HMAC).
pub fn plain_digest(data: &[u8], protocol: AuthProtocol) -> Vec<u8> {
    dispatch_digest!(protocol, Vec::new(), digest_slices(&[data]))
}

/// The full HMAC digest over `msg` with the localized `key` (usm.py:_compute_auth_tag).
pub fn hmac_digest(key: &[u8], msg: &[u8], protocol: AuthProtocol) -> Vec<u8> {
    let mut out = [0u8; 64];
    let len = hmac_digest_slices_into(key, &[msg], protocol, &mut out);
    out[..len].to_vec()
}

/// Computes the full HMAC digest over `slices` into a 64-byte stack buffer,
/// returning the digest length (0 heap allocations).
#[inline]
pub(crate) fn hmac_digest_slices_into(
    key: &[u8],
    slices: &[&[u8]],
    protocol: AuthProtocol,
    out: &mut [u8; 64],
) -> usize {
    dispatch_digest!(protocol, 0, hmac_slices_of(key, slices, out))
}

#[inline]
fn hmac_slices_of<D>(key: &[u8], slices: &[&[u8]], out: &mut [u8; 64]) -> usize
where
    D: hmac::digest::Digest + hmac::digest::core_api::BlockSizeUser,
{
    let mut mac = <SimpleHmac<D> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for slice in slices {
        mac.update(slice);
    }
    let bytes = mac.finalize().into_bytes();
    let len = bytes.len();
    out[..len].copy_from_slice(&bytes);
    len
}

#[inline]
fn digest_slices<D>(slices: &[&[u8]]) -> Vec<u8>
where
    D: hmac::digest::Digest,
{
    let mut hasher = D::new();
    for slice in slices {
        hasher.update(slice);
    }
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3414_a2_md5_vectors() {
        let ku = password_to_ku(b"maplesyrup", AuthProtocol::Md5);
        assert_eq!(ku.as_slice(), &hex("9faf3283884e92834ebc9847d8edd963"));
        let kul = localize_key(
            b"maplesyrup",
            &hex("000000000000000000000002"),
            AuthProtocol::Md5,
        )
        .unwrap();
        assert_eq!(kul.as_slice(), &hex("526f5eed9fcce26f8964c2930787d82b"));
    }

    #[test]
    fn rfc3414_a3_sha1_vectors() {
        let ku = password_to_ku(b"maplesyrup", AuthProtocol::Sha1);
        assert_eq!(
            ku.as_slice(),
            &hex("9fb5cc0381497b3793528939ff788d5d79145211")
        );
        let kul = localize_key(
            b"maplesyrup",
            &hex("000000000000000000000002"),
            AuthProtocol::Sha1,
        )
        .unwrap();
        assert_eq!(
            kul.as_slice(),
            &hex("6695febc9288e36282235fc7151f128497b38f3f")
        );
    }

    #[test]
    fn localized_key_length_equals_digest_size() {
        for protocol in [
            AuthProtocol::Md5,
            AuthProtocol::Sha1,
            AuthProtocol::Sha224,
            AuthProtocol::Sha256,
            AuthProtocol::Sha384,
            AuthProtocol::Sha512,
        ] {
            let kul = localize_key(b"maplesyrup", &[0x80, 0x00], protocol).unwrap();
            assert_eq!(kul.len(), auth_localized_key_length(protocol));
        }
    }

    #[test]
    fn tag_lengths_follow_rfc() {
        assert_eq!(auth_tag_length(AuthProtocol::Md5), 12);
        assert_eq!(auth_tag_length(AuthProtocol::Sha1), 12);
        assert_eq!(auth_tag_length(AuthProtocol::Sha224), 16);
        assert_eq!(auth_tag_length(AuthProtocol::Sha256), 24);
        assert_eq!(auth_tag_length(AuthProtocol::Sha384), 32);
        assert_eq!(auth_tag_length(AuthProtocol::Sha512), 48);
    }

    #[test]
    fn localize_requires_auth_protocol() {
        let err = localize_key(b"pw", &[1], AuthProtocol::None).unwrap_err();
        assert!(err.to_string().contains("Cannot localize key"));
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
