//! USM crypto ground-truth vectors.
//!
//! LOCKED ORDER: these tests were written FIRST against the reference's
//! vectors — they fail until the KDF exists. Sources:
//! - RFC 3414 Appendix A.2/A.3 (MD5/SHA-1 Ku + localized key);
//! - fixtures/crypto-vectors/vectors.toml — the 5 net-snmp 5.9.4 localized
//!   privacy keys (Blumenthal AES-192/256 derivation) and the 2 reeder
//!   Appendix B chains.
//!
//! The net-snmp vectors assert the full Blumenthal key. The RFC 3414
//! localization is Phase-3 KDF work; the truncate/extend step is mirrored
//! here with a test-side helper (usm.py:_extend_localized_key) and lands in
//! priv.rs in Phase 4. The reeder 3DES chains gate in Phase 4 with priv.rs
//! and are asserted there.

use std::fs;

use trishul_snmp::security::usm::kdf::PrivProtocol;
use trishul_snmp::security::usm::kdf::{AuthProtocol, localize_key, password_to_ku};
use trishul_snmp::security::usm::privacy::localized_priv_key;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A record: `section_name -> Vec<(field, value)>`.
type TomlRecord = (String, Vec<(String, String)>);

/// Minimal parser for the fixture's known TOML subset: `[[section]]` records
/// with `key = "value"` lines and `#` comments. (No toml crate is declared;
/// the fixture format is fixed and documented in vectors.toml.)
fn parse_toml(raw: &str) -> Vec<TomlRecord> {
    let mut records = Vec::new();
    let mut current: Option<TomlRecord> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(name) = trimmed
            .strip_prefix("[[")
            .and_then(|r| r.strip_suffix("]]"))
        {
            if let Some(record) = current.take() {
                records.push(record);
            }
            current = Some((name.to_string(), Vec::new()));
            continue;
        }
        if let Some((key, value)) = trimmed.split_once('=')
            && let Some(record) = current.as_mut()
        {
            let value = value.trim();
            let value = value.split('"').nth(1).unwrap_or(value);
            let value = value.split('#').next().unwrap_or(value).trim();
            record.1.push((key.trim().to_string(), value.to_string()));
        }
    }
    if let Some(record) = current.take() {
        records.push(record);
    }
    records
}

/// The fixture's records for one section.
fn records_for(section: &str) -> Vec<Vec<(String, String)>> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/crypto-vectors/vectors.toml"
    );
    let raw = fs::read_to_string(path).expect("vectors.toml must exist");
    parse_toml(&raw)
        .into_iter()
        .filter(|(name, _)| name == section)
        .map(|(_, fields)| fields)
        .collect()
}

fn field<'a>(fields: &'a [(String, String)], name: &str) -> &'a str {
    fields
        .iter()
        .find(|(key, _)| key == name)
        .unwrap_or_else(|| panic!("missing field {name}"))
        .1
        .as_str()
}

fn protocol_of(name: &str) -> AuthProtocol {
    match name {
        "MD5" => AuthProtocol::Md5,
        "SHA1" => AuthProtocol::Sha1,
        "SHA224" => AuthProtocol::Sha224,
        "SHA256" => AuthProtocol::Sha256,
        "SHA384" => AuthProtocol::Sha384,
        "SHA512" => AuthProtocol::Sha512,
        other => panic!("unknown protocol {other}"),
    }
}

// ── RFC 3414 A.2/A.3 classic vectors ───────────────────────────────────────

const RFC_ENGINE: &str = "000000000000000000000002";
const PASSWORD: &[u8] = b"maplesyrup";

#[test]
fn rfc3414_a2_md5_ku_and_localized() {
    let ku = password_to_ku(PASSWORD, AuthProtocol::Md5);
    assert_eq!(
        ku.as_slice(),
        &hex("9faf3283884e92834ebc9847d8edd963"),
        "RFC 3414 A.2.1 Ku"
    );
    let kul = localize_key(PASSWORD, &hex(RFC_ENGINE), AuthProtocol::Md5).unwrap();
    assert_eq!(
        kul.as_slice(),
        &hex("526f5eed9fcce26f8964c2930787d82b"),
        "RFC 3414 A.2.1 Kul"
    );
}

#[test]
fn rfc3414_a3_sha1_ku_and_localized() {
    let ku = password_to_ku(PASSWORD, AuthProtocol::Sha1);
    assert_eq!(
        ku.as_slice(),
        &hex("9fb5cc0381497b3793528939ff788d5d79145211"),
        "RFC 3414 A.2.2 Ku"
    );
    let kul = localize_key(PASSWORD, &hex(RFC_ENGINE), AuthProtocol::Sha1).unwrap();
    assert_eq!(
        kul.as_slice(),
        &hex("6695febc9288e36282235fc7151f128497b38f3f"),
        "RFC 3414 A.2.2 Kul"
    );
}

// ── net-snmp 5.9.4 localized privacy keys (fixtures/crypto-vectors/vectors.toml) ──

#[test]
fn netsnmp_localized_priv_key_vectors() {
    let cases = records_for("netsnmp_aes");
    assert_eq!(cases.len(), 5, "five net-snmp vectors");
    for case in &cases {
        let auth = protocol_of(field(case, "auth_protocol"));
        let engine_id = hex(field(case, "engine_id"));
        let priv_password = field(case, "priv_passphrase").as_bytes();
        let expected = hex(field(case, "expected_localized_priv_key"));
        let key_length = expected.len();

        // Production derivation (Phase 4 priv.rs): localize the digest-length
        // Ku, then truncate/extend the LOCALIZED key (net-snmp semantics).
        let protocol = if key_length == 24 {
            PrivProtocol::Aes192
        } else {
            PrivProtocol::Aes256
        };
        let key = localized_priv_key(priv_password, &engine_id, auth, protocol).unwrap();

        let name = field(case, "name");
        assert_eq!(
            key.as_slice(),
            expected.as_slice(),
            "net-snmp localized key vector {name}"
        );
    }
}

#[test]
fn netsnmp_control_case_localized_key_is_full_cipher_key() {
    // sha256-aes256-control: digest length == key length, so the localized
    // key IS the cipher key — a pure Phase-3 KDF assertion.
    let engine_id = hex("80001f8804726565646572696e76657374");
    let localized = localize_key(b"privpassword12345", &engine_id, AuthProtocol::Sha256).unwrap();
    assert_eq!(
        localized.as_slice(),
        &hex("93cbabe7564aaffcf6561be284c26e9338036d8ff742783b48366937ea608a93"),
        "sha256-aes256-control localized key"
    );
}

// ── reeder Appendix B chains (production 3DES derivation) ───────────────────

#[test]
fn reeder_appendix_b_3des_chains_byte_exact() {
    // draft-reeder-snmpv3-usm-3desede-00 Appendix B, via the production
    // chain (priv.rs localized_priv_key): K1 = RFC 3414 localized key,
    // K2 = P2K(K1) localized, key = (K1 || K2)[:32].
    let cases = records_for("reeder_3des_appendix_b");
    assert_eq!(cases.len(), 2, "two reeder vectors");
    let engine = hex("000000000000000000000002");
    for case in &cases {
        let auth = protocol_of(field(case, "auth_protocol"));
        // The fixture records the draft's full Appendix B literal; the 3DES
        // key material is its first `key_material_octets` (32).
        let chain = hex(field(case, "chain_hex"));
        let octets: usize = field(case, "key_material_octets").parse().unwrap();
        let expected = chain[..octets].to_vec();
        let key = localized_priv_key(b"maplesyrup", &engine, auth, PrivProtocol::Des3Ede).unwrap();
        let name = field(case, "name");
        assert_eq!(
            key.as_slice(),
            expected.as_slice(),
            "reeder 3DES chain vector {name}"
        );
        assert_eq!(key.len(), 32, "{name}: 3DES key material is 32 octets");
    }
}

// ── RFC 7860 Appendix A.1–A.4 (SHA-224/256/384/512 Ku + Kul) ────────────────

#[test]
fn rfc7860_appendix_a_ku_and_kul() {
    let engine = hex(RFC_ENGINE);
    let cases = [
        (
            AuthProtocol::Sha224,
            "282a5867ee9aac639ad59df9572c7d3ac0fbc13a905b6df07dbbf00b",
            "0bd8827c6e29f8065e08e09237f177e410f69b90e1782be682075674",
        ),
        (
            AuthProtocol::Sha256,
            "ab51014d1e077f6017df2b12bee5f5aa72993177e9bb569c4dff5a4ca0b4afac",
            "8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b",
        ),
        (
            AuthProtocol::Sha384,
            "e06eccdf2c68a06ed034723c9c26e0db3b669e1e2efed49150b55377a2e98f383c86fb836857444654b287c93f51ff64",
            "3b298f16164a11184279d5432bf169e2d2a48307de02b3d3f7e2b4f36eb6f0455a53689a3937eea07319a633d2ccba78",
        ),
        (
            AuthProtocol::Sha512,
            "7e4396de5aadc77be853819b98c9406265b3a9c37cc3176569847a4e4f6fba63dd3a73d04924d31a63f95a601f9385af6be4ed1b37f87d040f7c6ed6f8d38a91",
            "22a5a36cedfcc085807a128d7bc6c2382167ad6c0dbc5fdff856740f3d84c099ad1ea87a8db096714d9788bd544047c9021e4229ce27e4c0a69250adfcffbb0b",
        ),
    ];
    for (proto, expected_ku, expected_kul) in cases {
        let ku = password_to_ku(PASSWORD, proto);
        assert_eq!(ku.as_slice(), &hex(expected_ku), "{proto:?} Ku");
        let kul = localize_key(PASSWORD, &engine, proto).unwrap();
        assert_eq!(kul.as_slice(), &hex(expected_kul), "{proto:?} Kul");
    }
}

// ── RFC 3414 / 4231 / 7860 HMAC tag KATs ────────────────────────────────────

#[test]
fn hmac_tag_kats_all_auth_protocols() {
    let key_prefix: Vec<u8> = (1u8..=64).collect();
    let msg = b"RFC 3414 / 4231 / 7860 HMAC tag vector";
    let cases = [
        (AuthProtocol::Md5, 16usize, "2d79dc8bec9e8a0ff863c349"),
        (AuthProtocol::Sha1, 20, "117fc50e4ece31ebc2075978"),
        (AuthProtocol::Sha224, 28, "471ce302db6f7581d7160efb4cb44ee9"),
        (
            AuthProtocol::Sha256,
            32,
            "7d8e86121619d631eea11868bedd9c6d6da1fba6354b27c9",
        ),
        (
            AuthProtocol::Sha384,
            48,
            "7504dd9569c43a4eeecc1cb6422a57df278a4a6bbe1a3a25f0653a2ec8c375f7",
        ),
        (
            AuthProtocol::Sha512,
            64,
            "22f13f51694a4e7856e60d6947ce6335ee2fc390a6ace0fa43d3f19dd774b230782c46f0ab4227c310f59f1abe0c1d0a",
        ),
    ];
    for (proto, klen, expected_tag) in cases {
        let tag =
            trishul_snmp::security::usm::auth::compute_auth_tag(msg, &key_prefix[..klen], proto);
        assert_eq!(tag, hex(expected_tag), "{proto:?} HMAC tag KAT");
    }
}

// ── NIST SP 800-38A multi-block & unaligned CFB128 KATs (AES-128/192/256) ───

#[test]
fn nist_sp800_38a_multiblock_and_unaligned_cfb128_kats() {
    use trishul_snmp::security::usm::privacy::{aes_cfb_decrypt, aes_cfb_encrypt};

    let pt = hex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    );
    let salt: [u8; 8] = hex("08090a0b0c0d0e0f").try_into().unwrap();
    let boots = 0x0001_0203u32;
    let time = 0x0405_0607u32;

    let cases = [
        (
            16usize,
            "2b7e151628aed2a6abf7158809cf4f3c",
            "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6",
        ),
        (
            24,
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            "cdc80d6fddf18cab34c25909c99a417467ce7f7f81173621961a2b70171d3d7a2e1e8a1dd59b88b1c8e60fed1efac4c9c05f9f9ca9834fa042ae8fba584b09ff",
        ),
        (
            32,
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "dc7e84bfda79164b7ecd8486985d386039ffed143b28b1c832113c6331e5407bdf10132415e54b92a13ed0a8267ae2f975a385741ab9cef82031623d55b1e471",
        ),
    ];

    for (key_len, key_hex, expected_ct_hex) in cases {
        let key = hex(key_hex);
        let expected_ct = hex(expected_ct_hex);
        let ct = aes_cfb_encrypt(&key, &pt, boots, time, &salt, key_len).unwrap();
        assert_eq!(ct, expected_ct, "SP 800-38A {key_len}-byte 4-block CT");
        let rt = aes_cfb_decrypt(&key, &ct, boots, time, &salt, key_len).unwrap();
        assert_eq!(rt, pt, "SP 800-38A {key_len}-byte 4-block PT");

        // Unaligned 37-byte prefix (non-multiple of 16).
        let ct_unaligned = aes_cfb_encrypt(&key, &pt[..37], boots, time, &salt, key_len).unwrap();
        assert_eq!(
            ct_unaligned,
            expected_ct[..37],
            "SP 800-38A {key_len}-byte unaligned CT"
        );
        let rt_unaligned =
            aes_cfb_decrypt(&key, &ct_unaligned, boots, time, &salt, key_len).unwrap();
        assert_eq!(
            rt_unaligned,
            pt[..37],
            "SP 800-38A {key_len}-byte unaligned PT"
        );
    }
}

// ── RFC 3826 key-truncation vectors ─────────────────────────────────────────

#[test]
fn rfc3826_aes128_key_truncation_vectors() {
    let engine = hex(RFC_ENGINE);
    for auth in [
        AuthProtocol::Sha1,
        AuthProtocol::Sha224,
        AuthProtocol::Sha256,
        AuthProtocol::Sha384,
        AuthProtocol::Sha512,
    ] {
        let full = localize_key(PASSWORD, &engine, auth).unwrap();
        let priv_key = localized_priv_key(PASSWORD, &engine, auth, PrivProtocol::Aes128).unwrap();
        assert_eq!(priv_key.len(), 16);
        assert_eq!(
            priv_key.as_slice(),
            &full.as_slice()[..16],
            "{auth:?} RFC 3826 truncation"
        );
    }
}

// ── Vendored AES-128 / AES-256 authPriv datagram fixtures (JSON) ───────────

#[derive(serde::Deserialize)]
struct AesDatagramFixture {
    name: String,
    auth_protocol: String,
    priv_protocol: String,
    username: String,
    auth_passphrase: String,
    priv_passphrase: String,
    engine_id_hex: String,
    engine_boots: u32,
    engine_time: u32,
    datagram_hex: String,
}

#[test]
fn vendored_aes_authpriv_datagrams_unwrap_cleanly() {
    use std::sync::Arc;
    use trishul_snmp::security::UnwrapOutcome;
    use trishul_snmp::security::usm::{AuthKey, PrivKey, UsmModel, UsmUser};
    use trishul_snmp::types::value::SnmpValue;

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/crypto-vectors/aes_datagrams.json"
    );
    let raw = fs::read_to_string(path).expect("aes_datagrams.json must exist");
    let fixtures: Vec<AesDatagramFixture> =
        serde_json::from_str(&raw).expect("valid aes_datagrams.json");
    assert_eq!(fixtures.len(), 2);

    for fix in fixtures {
        let auth = protocol_of(&fix.auth_protocol);
        let priv_proto = match fix.priv_protocol.as_str() {
            "AES128" => PrivProtocol::Aes128,
            "AES256" => PrivProtocol::Aes256,
            other => panic!("unexpected priv protocol {other}"),
        };
        let user = UsmUser::new(
            fix.username,
            auth,
            AuthKey::passphrase(fix.auth_passphrase.into_bytes()),
            priv_proto,
            PrivKey::passphrase(fix.priv_passphrase.into_bytes()),
        )
        .unwrap();
        let model = UsmModel::new(
            user,
            Vec::new(),
            None,
            Arc::new(trishul_snmp::time::SystemClock),
            Arc::new(trishul_snmp::time::SystemRng),
        );
        model.adopt_engine_state(hex(&fix.engine_id_hex), fix.engine_boots, fix.engine_time);
        match model.unwrap_message(&hex(&fix.datagram_hex)) {
            UnwrapOutcome::Ok(pdu) => {
                assert_eq!(pdu.request_id(), 0x0102_0304, "{}", fix.name);
                assert_eq!(pdu.varbinds().len(), 1, "{}", fix.name);
                assert_eq!(
                    pdu.varbinds()[0].value,
                    SnmpValue::TimeTicks(12345),
                    "{}",
                    fix.name
                );
            }
            other => panic!("{}: expected Ok, got {other:?}", fix.name),
        }
    }
}
