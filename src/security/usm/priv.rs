//! AES-CFB 128/192/256, 3DES-EDE, salt rules
//!
//! `priv` is a Rust reserved word, so the file `priv.rs` is declared as the
//! module `privacy` (see `usm/mod.rs`); the on-disk name matches the
//! architecture's module tree.

use std::convert::TryInto;

use aes::cipher::{AsyncStreamCipher, InnerIvInit, KeyIvInit};
use aes::{Aes128, Aes192, Aes256};
use cfb_mode::{Decryptor as CfbDecryptor, Encryptor as CfbEncryptor};
use des::TdesEde3;
use des::cipher::generic_array::GenericArray;
use des::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{BerWriter, expect_tlv_exact};
use crate::error::{Error, ProtocolError};
use crate::security::usm::PrivProtocol;
use crate::security::usm::kdf::{
    AuthProtocol, auth_enabled, localize_ku, password_to_ku, plain_digest,
};
use crate::time::Rng;

/// Pre-expanded block cipher cached per active engine on [`UsmEngineState`],
/// avoiding per-packet key schedule expansion.
#[derive(Clone)]
pub(crate) enum CompiledPrivCipher {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
    Des3Ede {
        cipher: TdesEde3,
        pre_iv: Zeroizing<[u8; 8]>,
    },
}

impl CompiledPrivCipher {
    pub(crate) fn new(protocol: PrivProtocol, key: &[u8]) -> Result<Self, Error> {
        match protocol {
            PrivProtocol::None => Err(Error::Protocol(ProtocolError::new(
                "no privacy protocol configured",
            ))),
            PrivProtocol::Aes128 => {
                let cipher = Aes128::new_from_slice(key)
                    .map_err(|_| Error::Protocol(ProtocolError::new("invalid AES-128 key")))?;
                Ok(Self::Aes128(cipher))
            }
            PrivProtocol::Aes192 => {
                let cipher = Aes192::new_from_slice(key)
                    .map_err(|_| Error::Protocol(ProtocolError::new("invalid AES-192 key")))?;
                Ok(Self::Aes192(cipher))
            }
            PrivProtocol::Aes256 => {
                let cipher = Aes256::new_from_slice(key)
                    .map_err(|_| Error::Protocol(ProtocolError::new("invalid AES-256 key")))?;
                Ok(Self::Aes256(cipher))
            }
            PrivProtocol::Des3Ede => {
                if key.len() != 32 {
                    return Err(Error::Protocol(ProtocolError::new(
                        "3DES-EDE privacy key must be 32 octets",
                    )));
                }
                let cipher = TdesEde3::new_from_slice(&key[..24])
                    .map_err(|_| Error::Protocol(ProtocolError::new("invalid 3DES-EDE key")))?;
                let pre_iv: [u8; 8] = key[24..32].try_into().expect("32-byte key checked above");
                Ok(Self::Des3Ede {
                    cipher,
                    pre_iv: Zeroizing::new(pre_iv),
                })
            }
        }
    }

    /// Encrypts `plaintext` in place for AES-CFB (zero allocations), or
    /// returns a newly padded ciphertext `Vec<u8>` for 3DES-EDE. Returns raw
    /// ciphertext bytes (without the outer `0x04` OCTET STRING TLV header).
    pub(crate) fn encrypt_scoped_pdu_raw(
        &self,
        plaintext: &mut [u8],
        boots: u32,
        time: u32,
        salt: &[u8; 8],
    ) -> Option<Vec<u8>> {
        match self {
            Self::Aes128(cipher) => {
                let iv = aes_iv(boots, time, salt);
                CfbEncryptor::inner_iv_init(cipher.clone(), (&iv).into()).encrypt(plaintext);
                None
            }
            Self::Aes192(cipher) => {
                let iv = aes_iv(boots, time, salt);
                CfbEncryptor::inner_iv_init(cipher.clone(), (&iv).into()).encrypt(plaintext);
                None
            }
            Self::Aes256(cipher) => {
                let iv = aes_iv(boots, time, salt);
                CfbEncryptor::inner_iv_init(cipher.clone(), (&iv).into()).encrypt(plaintext);
                None
            }
            Self::Des3Ede { cipher, pre_iv } => {
                let iv = xor8(&**pre_iv, salt);
                let padded: Zeroizing<Vec<u8>> = Zeroizing::new(pkcs7_pad(plaintext));
                Some(cbc_ede_encrypt_with_cipher(cipher, &iv, &padded))
            }
        }
    }

    /// Encrypts `plaintext` in place (or into a padded buffer for 3DES) and
    /// wraps the result as an `encryptedPDU` OCTET STRING TLV (`0x04`).
    #[allow(dead_code)]
    pub(crate) fn encrypt_scoped_pdu_tlv(
        &self,
        plaintext: &mut [u8],
        boots: u32,
        time: u32,
        salt: &[u8; 8],
    ) -> Result<Vec<u8>, Error> {
        match self {
            Self::Aes128(cipher) => {
                let iv = aes_iv(boots, time, salt);
                CfbEncryptor::inner_iv_init(cipher.clone(), (&iv).into()).encrypt(plaintext);
                wrap_octet_string_tlv(plaintext)
            }
            Self::Aes192(cipher) => {
                let iv = aes_iv(boots, time, salt);
                CfbEncryptor::inner_iv_init(cipher.clone(), (&iv).into()).encrypt(plaintext);
                wrap_octet_string_tlv(plaintext)
            }
            Self::Aes256(cipher) => {
                let iv = aes_iv(boots, time, salt);
                CfbEncryptor::inner_iv_init(cipher.clone(), (&iv).into()).encrypt(plaintext);
                wrap_octet_string_tlv(plaintext)
            }
            Self::Des3Ede { cipher, pre_iv } => {
                let iv = xor8(&**pre_iv, salt);
                let padded: Zeroizing<Vec<u8>> = Zeroizing::new(pkcs7_pad(plaintext));
                let ct = cbc_ede_encrypt_with_cipher(cipher, &iv, &padded);
                wrap_octet_string_tlv(&ct)
            }
        }
    }

    /// Decrypts an inbound `msgData` OCTET STRING (`0x04`) TLV using the cached
    /// expanded cipher.
    pub(crate) fn decrypt_msg_data(
        &self,
        msg_data: &[u8],
        boots: u32,
        time: u32,
        priv_params: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if priv_params.len() != 8 {
            return Err(Error::Protocol(ProtocolError::new(format!(
                "privacyParameters must be exactly 8 octets, got {}",
                priv_params.len()
            ))));
        }
        let ciphertext = expect_tlv_exact(msg_data, 0x04, "encryptedPDU OCTET STRING")?;
        let salt: [u8; 8] = priv_params.try_into().expect("length checked above");
        match self {
            Self::Aes128(cipher) => {
                let iv = aes_iv(boots, time, &salt);
                let mut buf = ciphertext.to_vec();
                CfbDecryptor::inner_iv_init(cipher.clone(), (&iv).into()).decrypt(&mut buf);
                Ok(buf)
            }
            Self::Aes192(cipher) => {
                let iv = aes_iv(boots, time, &salt);
                let mut buf = ciphertext.to_vec();
                CfbDecryptor::inner_iv_init(cipher.clone(), (&iv).into()).decrypt(&mut buf);
                Ok(buf)
            }
            Self::Aes256(cipher) => {
                let iv = aes_iv(boots, time, &salt);
                let mut buf = ciphertext.to_vec();
                CfbDecryptor::inner_iv_init(cipher.clone(), (&iv).into()).decrypt(&mut buf);
                Ok(buf)
            }
            Self::Des3Ede { cipher, pre_iv } => {
                if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(8) {
                    return Err(Error::Protocol(ProtocolError::new(format!(
                        "3DES-EDE ciphertext must be a non-empty multiple of 8 octets, got {}",
                        ciphertext.len()
                    ))));
                }
                let iv = xor8(&**pre_iv, &salt);
                let mut padded = cbc_ede_decrypt_with_cipher(cipher, &iv, ciphertext);
                match ber_extent(&padded) {
                    Some(extent) if extent <= padded.len() => {
                        let mut out = std::mem::take(&mut *padded);
                        out.truncate(extent);
                        Ok(out)
                    }
                    _ => Ok(std::mem::take(&mut *padded)),
                }
            }
        }
    }
}

#[inline]
fn wrap_octet_string_tlv(content: &[u8]) -> Result<Vec<u8>, Error> {
    let mut writer = BerWriter::with_capacity(4 + content.len());
    writer.write_tlv(0x04, content)?;
    Ok(writer.into_vec())
}

/// The localized privacy key length each protocol consumes.
pub fn priv_key_length(protocol: PrivProtocol) -> Result<usize, Error> {
    Ok(match protocol {
        PrivProtocol::None => {
            return Err(Error::Protocol(ProtocolError::new(
                "no privacy protocol configured",
            )));
        }
        PrivProtocol::Aes128 => 16,
        PrivProtocol::Aes192 => 24,
        PrivProtocol::Aes256 => 32,
        PrivProtocol::Des3Ede => 32,
    })
}

// Extends a LOCALIZED key to `length` octets (usm.py:_extend_localized_key,
/// draft-blumenthal-aes-usm-04 §3.1.2.2). A key already at/above the target is
/// truncated; a shorter key is extended by appending `H(buffer)` where the
/// hash input is the whole buffer built so far (`Kul || H(Kul) || H(Kul||…)`).
/// The engine-independent Ku is never extended.
pub fn extend_localized_key(
    key: &[u8],
    length: usize,
    protocol: AuthProtocol,
) -> Zeroizing<Vec<u8>> {
    if key.is_empty() || !auth_enabled(protocol) {
        return Zeroizing::new(Vec::new());
    }
    if key.len() >= length {
        return Zeroizing::new(key[..length].to_vec());
    }
    let mut extended = Zeroizing::new(Vec::with_capacity(length + 64));
    extended.extend_from_slice(key);
    while extended.len() < length {
        let digest = Zeroizing::new(plain_digest(&extended, protocol));
        if digest.is_empty() {
            return Zeroizing::new(Vec::new());
        }
        extended.extend_from_slice(&digest);
    }
    extended.truncate(length);
    extended
}

/// Checked variant of [`extend_localized_key`] that rejects empty keys or
/// `AuthProtocol::None`.
pub(crate) fn extend_localized_key_checked(
    key: &[u8],
    length: usize,
    protocol: AuthProtocol,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !auth_enabled(protocol) {
        return Err(Error::Protocol(ProtocolError::new(
            "Cannot extend localized key without an auth protocol",
        )));
    }
    if key.is_empty() {
        return Err(Error::Protocol(ProtocolError::new(
            "Cannot extend an empty localized key",
        )));
    }
    Ok(extend_localized_key(key, length, protocol))
}

/// Adapts an already-localized priv key to the cipher key length (truncate;
/// Blumenthal-extend for AES-192/256). Used for `PrivKey::Localized`.
pub fn adapt_localized_key(
    key: &[u8],
    protocol: PrivProtocol,
    auth: AuthProtocol,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !auth_enabled(auth) {
        return Err(Error::Protocol(ProtocolError::new(
            "Cannot derive priv key without an auth protocol",
        )));
    }
    if protocol != PrivProtocol::None && key.is_empty() {
        return Err(Error::Protocol(ProtocolError::new(
            "Localized privacy key cannot be empty",
        )));
    }
    Ok(match protocol {
        PrivProtocol::Aes128 => {
            if key.len() < 16 {
                return Err(Error::Protocol(ProtocolError::new(format!(
                    "Localized AES-128 privacy key must be at least 16 octets, got {}",
                    key.len()
                ))));
            }
            Zeroizing::new(key[..16].to_vec())
        }
        PrivProtocol::Aes192 | PrivProtocol::Aes256 => {
            extend_localized_key_checked(key, priv_key_length(protocol)?, auth)?
        }
        PrivProtocol::Des3Ede => {
            if key.len() < 32 {
                return Err(Error::Protocol(ProtocolError::new(format!(
                    "Localized 3DES-EDE privacy key must be at least 32 octets without engine_id, got {}",
                    key.len()
                ))));
            }
            Zeroizing::new(key[..32].to_vec())
        }
        PrivProtocol::None => Zeroizing::new(Vec::new()),
    })
}

/// Adapts an already-localized privacy key for a specific `engine_id`, applying
/// draft-reeder key extension (`Kul || localize(password_to_ku(Kul), engine_id)`)
/// for 3DES-EDE keys shorter than 32 octets.
pub(crate) fn adapt_localized_key_for_engine(
    key: &[u8],
    engine_id: &[u8],
    protocol: PrivProtocol,
    auth: AuthProtocol,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if protocol == PrivProtocol::Des3Ede && key.len() < 32 {
        if !auth_enabled(auth) {
            return Err(Error::Protocol(ProtocolError::new(
                "Cannot derive priv key without an auth protocol",
            )));
        }
        if key.is_empty() {
            return Err(Error::Protocol(ProtocolError::new(
                "Localized privacy key cannot be empty",
            )));
        }
        let ku_prime = password_to_ku(key, auth);
        let kul_prime = localize_ku(&ku_prime, engine_id, auth);
        let mut extended = Zeroizing::new(Vec::with_capacity(32));
        extended.extend_from_slice(key);
        extended.extend_from_slice(&kul_prime);
        extended.truncate(32);
        return Ok(extended);
    }
    adapt_localized_key(key, protocol, auth)
}

/// Derives the localized privacy key from a precomputed `Ku` and `engine_id`.
pub(crate) fn localized_priv_key_from_ku(
    ku: &[u8],
    engine_id: &[u8],
    auth: AuthProtocol,
    protocol: PrivProtocol,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !auth_enabled(auth) {
        return Err(Error::Protocol(ProtocolError::new(
            "Cannot derive priv key without an auth protocol",
        )));
    }
    let length = priv_key_length(protocol)?;
    match protocol {
        PrivProtocol::Aes128 => {
            let kul = localize_ku(ku, engine_id, auth);
            Ok(Zeroizing::new(kul[..length].to_vec()))
        }
        PrivProtocol::Aes192 | PrivProtocol::Aes256 => {
            let kul = localize_ku(ku, engine_id, auth);
            extend_localized_key_checked(&kul, length, auth)
        }
        PrivProtocol::Des3Ede => {
            let kul = localize_ku(ku, engine_id, auth);
            if kul.len() >= 32 {
                return Ok(Zeroizing::new(kul[..32].to_vec()));
            }
            let ku_prime = password_to_ku(&kul, auth);
            let kul_prime = localize_ku(&ku_prime, engine_id, auth);
            let mut key = Zeroizing::new(Vec::with_capacity(32));
            key.extend_from_slice(&kul);
            key.extend_from_slice(&kul_prime);
            key.truncate(32);
            Ok(key)
        }
        PrivProtocol::None => Err(Error::Protocol(ProtocolError::new(
            "no privacy protocol configured",
        ))),
    }
}

/// Derives the localized privacy key for a passphrase and protocol
///.
pub fn localized_priv_key(
    passphrase: &[u8],
    engine_id: &[u8],
    auth: AuthProtocol,
    protocol: PrivProtocol,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !auth_enabled(auth) {
        return Err(Error::Protocol(ProtocolError::new(
            "Cannot derive priv key without an auth protocol",
        )));
    }
    let _ = priv_key_length(protocol)?;
    let ku = password_to_ku(passphrase, auth);
    localized_priv_key_from_ku(&ku, engine_id, auth, protocol)
}

/// RFC 3826 §3 IV: `engineBoots(4) || engineTime(4) || salt(8)`.
#[inline]
fn aes_iv(boots: u32, time: u32, salt: &[u8; 8]) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&boots.to_be_bytes());
    iv[4..8].copy_from_slice(&time.to_be_bytes());
    iv[8..].copy_from_slice(salt);
    iv
}

fn apply_aes_cfb<C>(
    key: &[u8],
    iv: &[u8; 16],
    buf: &mut [u8],
    decrypt: bool,
    label: &str,
) -> Result<(), Error>
where
    C: aes::cipher::BlockCipher + aes::cipher::BlockEncrypt + aes::cipher::KeyInit,
{
    if decrypt {
        CfbDecryptor::<C>::new_from_slices(key, iv)
            .map_err(|_| Error::Protocol(ProtocolError::new(label)))?
            .decrypt(buf);
    } else {
        CfbEncryptor::<C>::new_from_slices(key, iv)
            .map_err(|_| Error::Protocol(ProtocolError::new(label)))?
            .encrypt(buf);
    }
    Ok(())
}

/// Full-block AES-CFB (RFC 3826).
fn aes_cfb_dispatch(
    key: &[u8],
    data: &[u8],
    boots: u32,
    time: u32,
    salt: &[u8; 8],
    key_length: usize,
    decrypt: bool,
) -> Result<Vec<u8>, Error> {
    if key.len() != key_length {
        return Err(Error::Protocol(ProtocolError::new(format!(
            "AES-{} privacy key must be {key_length} octets, got {}",
            key_length * 8,
            key.len()
        ))));
    }
    let iv = aes_iv(boots, time, salt);
    let mut buf = Zeroizing::new(data.to_vec());
    match key_length {
        16 => apply_aes_cfb::<Aes128>(key, &iv, &mut buf, decrypt, "invalid AES-128 key/iv")?,
        24 => apply_aes_cfb::<Aes192>(key, &iv, &mut buf, decrypt, "invalid AES-192 key/iv")?,
        32 => apply_aes_cfb::<Aes256>(key, &iv, &mut buf, decrypt, "invalid AES-256 key/iv")?,
        _ => {
            return Err(Error::Protocol(ProtocolError::new(format!(
                "unsupported AES key length {key_length}"
            ))));
        }
    }
    Ok(std::mem::take(&mut *buf))
}

/// AES-CFB encryption (RFC 3826).
pub fn aes_cfb_encrypt(
    key: &[u8],
    plaintext: &[u8],
    boots: u32,
    time: u32,
    salt: &[u8; 8],
    key_length: usize,
) -> Result<Vec<u8>, Error> {
    aes_cfb_dispatch(key, plaintext, boots, time, salt, key_length, false)
}

/// AES-CFB decryption (RFC 3826).
pub fn aes_cfb_decrypt(
    key: &[u8],
    ciphertext: &[u8],
    boots: u32,
    time: u32,
    salt: &[u8; 8],
    key_length: usize,
) -> Result<Vec<u8>, Error> {
    aes_cfb_dispatch(key, ciphertext, boots, time, salt, key_length, true)
}

/// 8-octet random salt).
pub fn fresh_aes_salt(rng: &dyn Rng) -> [u8; 8] {
    let mut salt = [0u8; 8];
    rng.fill_bytes(&mut salt);
    salt
}

// CBC (3DES) salt with the first-octet change rule (usm.py:_fresh_cbc_salt,
/// lines 955–969): if the random first octet equals the previous message's,
/// XOR it with 0x01 so the IV (pre-IV XOR salt) cannot be reused.
pub fn fresh_cbc_salt(rng: &dyn Rng, last_first_octet: &mut Option<u8>) -> [u8; 8] {
    let mut salt = [0u8; 8];
    rng.fill_bytes(&mut salt);
    if let Some(last) = *last_first_octet
        && salt[0] == last
    {
        salt[0] ^= 0x01;
    }
    *last_first_octet = Some(salt[0]);
    salt
}

// PKCS#7 padding to an 8-octet block (the draft's CBC scheme; usm.py pads
/// via `cryptography`'s PKCS7(64)).
fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad_len = 8 - (data.len() % 8);
    let mut out = Vec::with_capacity(data.len() + pad_len);
    out.extend_from_slice(data);
    out.extend(std::iter::repeat_n(pad_len as u8, pad_len));
    out
}

/// 3DES-EDE-CBC encrypt (RFC 3414 §1.5 / draft-reeder): `C[i] = E(P[i] ^ C[i-1])`.
fn cbc_ede_encrypt_with_cipher(cipher: &TdesEde3, iv: &[u8; 8], data: &[u8]) -> Vec<u8> {
    let mut prev = GenericArray::clone_from_slice(iv);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(8) {
        let mut block = GenericArray::clone_from_slice(chunk);
        for (b, p) in block.iter_mut().zip(prev.iter()) {
            *b ^= p;
        }
        cipher.encrypt_block(&mut block);
        prev = block;
        out.extend_from_slice(&block);
    }
    out
}

/// 3DES-EDE-CBC decrypt: `P[i] = D(C[i]) ^ C[i-1]`.
fn cbc_ede_decrypt_with_cipher(cipher: &TdesEde3, iv: &[u8; 8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut prev = GenericArray::clone_from_slice(iv);
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    for chunk in data.chunks(8) {
        let mut block = GenericArray::clone_from_slice(chunk);
        let ciphertext_block = block;
        cipher.decrypt_block(&mut block);
        for (b, p) in block.iter_mut().zip(prev.iter()) {
            *b ^= p;
        }
        prev = ciphertext_block;
        out.extend_from_slice(&block);
        block.as_mut_slice().zeroize();
    }
    out
}

/// 3DES-EDE encrypt: the 32-octet key material splits into a 24-octet 3DES
/// key and an 8-octet pre-IV; `iv = pre-IV XOR salt`; PKCS#7 padded
///.
pub fn tripledes_encrypt(
    key_material: &[u8; 32],
    plaintext: &[u8],
    salt: &[u8; 8],
) -> Result<Vec<u8>, Error> {
    let cipher = TdesEde3::new_from_slice(&key_material[..24])
        .map_err(|_| Error::Protocol(ProtocolError::new("3DES key material invalid")))?;
    let iv = xor8(&key_material[24..32], salt);
    let padded: Zeroizing<Vec<u8>> = Zeroizing::new(pkcs7_pad(plaintext));
    Ok(cbc_ede_encrypt_with_cipher(&cipher, &iv, &padded))
}

/// 3DES-EDE decrypt, padding-lenient (draft-reeder §5.1.3: "the padding is
/// ignored").
pub fn tripledes_decrypt(
    key_material: &[u8; 32],
    ciphertext: &[u8],
    salt: &[u8; 8],
) -> Result<Vec<u8>, Error> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(8) {
        return Err(Error::Protocol(ProtocolError::new(format!(
            "3DES-EDE ciphertext must be a non-empty multiple of 8 octets, got {}",
            ciphertext.len()
        ))));
    }
    let cipher = TdesEde3::new_from_slice(&key_material[..24])
        .map_err(|_| Error::Protocol(ProtocolError::new("3DES key material invalid")))?;
    let iv = xor8(&key_material[24..32], salt);
    let padded: Zeroizing<Vec<u8>> = cbc_ede_decrypt_with_cipher(&cipher, &iv, ciphertext);
    match ber_extent(&padded) {
        Some(extent) if extent <= padded.len() => Ok(padded[..extent].to_vec()),
        _ => Ok(padded.to_vec()),
    }
}

#[inline]
fn xor8(a: &[u8], b: &[u8; 8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    for i in 0..8 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// The BER extent of `data`: tag(1) + length header + declared content
///. `None` when `data` does not begin with a well-formed
/// definite-length header.
pub fn ber_extent(data: &[u8]) -> Option<usize> {
    if data.is_empty() {
        return None;
    }
    let (length, content_offset) = crate::codec::decode_length(data, 1).ok()?;
    Some(content_offset.saturating_add(length))
}

/// Dispatch: encrypt `plaintext` (a ScopedPDU) under `protocol`; returns the
/// ciphertext for use as the msgData OCTET STRING.
pub fn encrypt_for_protocol(
    key: &[u8],
    plaintext: &[u8],
    boots: u32,
    time: u32,
    salt: &[u8; 8],
    protocol: PrivProtocol,
) -> Result<Vec<u8>, Error> {
    match protocol {
        PrivProtocol::Aes128 | PrivProtocol::Aes192 | PrivProtocol::Aes256 => aes_cfb_encrypt(
            key,
            plaintext,
            boots,
            time,
            salt,
            priv_key_length(protocol)?,
        ),
        PrivProtocol::Des3Ede => {
            let material: &[u8; 32] = key.try_into().map_err(|_| {
                Error::Protocol(ProtocolError::new("3DES-EDE privacy key must be 32 octets"))
            })?;
            tripledes_encrypt(material, plaintext, salt)
        }
        PrivProtocol::None => Err(Error::Protocol(ProtocolError::new(
            "no privacy protocol configured",
        ))),
    }
}

/// Dispatch: decrypt the inbound msgData OCTET STRING under `protocol`.
pub fn decrypt_for_protocol(
    key: &[u8],
    msg_data: &[u8],
    boots: u32,
    time: u32,
    priv_params: &[u8],
    protocol: PrivProtocol,
) -> Result<Vec<u8>, Error> {
    if priv_params.len() != 8 {
        return Err(Error::Protocol(ProtocolError::new(format!(
            "{protocol:?} privacyParameters must be exactly 8 octets, got {}",
            priv_params.len()
        ))));
    }
    let ciphertext = expect_tlv_exact(msg_data, 0x04, "encryptedPDU OCTET STRING")?;
    let salt: [u8; 8] = priv_params.try_into().expect("length checked above");
    match protocol {
        PrivProtocol::Aes128 | PrivProtocol::Aes192 | PrivProtocol::Aes256 => aes_cfb_decrypt(
            key,
            ciphertext,
            boots,
            time,
            &salt,
            priv_key_length(protocol)?,
        ),
        PrivProtocol::Des3Ede => {
            let material: &[u8; 32] = key.try_into().map_err(|_| {
                Error::Protocol(ProtocolError::new("3DES-EDE privacy key must be 32 octets"))
            })?;
            tripledes_decrypt(material, ciphertext, &salt)
        }
        PrivProtocol::None => Err(Error::Protocol(ProtocolError::new(
            "no privacy protocol configured",
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_cfb_roundtrips_all_key_lengths() {
        let plaintext = b"scoped pdu bytes here";
        for (length, salt) in [(16u8, 1u8), (24, 2), (32, 3)] {
            let key = vec![0x42u8; length as usize];
            let salt_bytes = [salt; 8];
            let ct =
                aes_cfb_encrypt(&key, plaintext, 2, 500, &salt_bytes, length as usize).unwrap();
            let pt = aes_cfb_decrypt(&key, &ct, 2, 500, &salt_bytes, length as usize).unwrap();
            assert_eq!(pt, plaintext, "AES-{} roundtrip", length * 8);
        }
    }

    #[test]
    fn tripledes_roundtrip_primitive() {
        let material = [0x11u8; 32];
        let salt = [0x22u8; 8];
        let plaintext = crate::codec::encode_tlv(0x30, b"scoped pdu payload").unwrap();
        let ct = tripledes_encrypt(&material, &plaintext, &salt).unwrap();
        let pt = tripledes_decrypt(&material, &ct, &salt).unwrap();
        assert_eq!(pt, plaintext);
        assert_eq!(ct.len() % 8, 0, "PKCS#7 padded to a block boundary");
    }

    #[test]
    fn ber_extent_parses_scoped_pdu() {
        let data = crate::codec::encode_tlv(0x30, b"payload").unwrap();
        assert_eq!(ber_extent(&data), Some(data.len()));
        assert_eq!(ber_extent(b""), None);
        assert_eq!(ber_extent(&[0x30]), None);
    }

    #[test]
    fn tripledes_decrypt_rejects_unaligned_and_empty_ciphertext() {
        let material = [0x11u8; 32];
        let salt = [0x22u8; 8];
        for bad in [&[][..], &[0x01u8], &[0x30, 0x05, 0x00], &[0xaa; 17]] {
            let err = tripledes_decrypt(&material, bad, &salt).unwrap_err();
            assert!(
                err.to_string().contains("multiple of 8 octets"),
                "bad len {}: {err}",
                bad.len()
            );
        }
    }

    #[test]
    fn ber_extent_saturates_on_maximal_length_octets() {
        let garbage = [0x30u8, 0x88, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        assert_eq!(ber_extent(&garbage), Some(usize::MAX));
        let material = [0x11u8; 32];
        let salt = [0x22u8; 8];
        let ct = tripledes_encrypt(&material, &garbage, &salt).unwrap();
        let pt = tripledes_decrypt(&material, &ct, &salt).unwrap();
        assert!(!pt.is_empty());
    }

    #[test]
    fn nist_sp800_38a_cfb128_kat() {
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let salt: [u8; 8] = hex("08090a0b0c0d0e0f").try_into().unwrap();
        let plaintext = hex("6bc1bee22e409f96e93d7e117393172a");
        let expected = hex("3b3fd92eb72dad20333449f8e83cfb4a");
        let ct = aes_cfb_encrypt(&key, &plaintext, 0x0001_0203, 0x0405_0607, &salt, 16).unwrap();
        assert_eq!(ct, expected, "SP 800-38A F.2.1 CFB128 ciphertext");
        let pt = aes_cfb_decrypt(&key, &ct, 0x0001_0203, 0x0405_0607, &salt, 16).unwrap();
        assert_eq!(pt, plaintext, "SP 800-38A F.2.1 round-trip");
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
