use super::*;
use crate::codec::pdu::PduKind;
use crate::codec::v3::{
    MSG_FLAG_REPORTABLE, UsmSecurityParameters, decode_v3_message, encode_scoped_pdu,
    encode_v3_message,
};
use crate::security::usm::kdf::{auth_localized_key_length, localize_key};
use crate::types::value::SnmpValue;
use crate::types::varbind::VarBind;

fn clock() -> Arc<dyn Clock> {
    Arc::new(crate::time::SystemClock)
}

fn rng() -> Arc<dyn Rng> {
    Arc::new(crate::time::SystemRng)
}

fn priv_user(
    username: &str,
    auth: AuthProtocol,
    priv_protocol: PrivProtocol,
    priv_passphrase: &[u8],
) -> UsmUser {
    UsmUser::new(
        username.to_string(),
        auth,
        user(username, auth).auth_key().clone(),
        priv_protocol,
        PrivKey::passphrase(priv_passphrase.to_vec()),
    )
    .unwrap()
}

fn priv_discovered(auth: AuthProtocol, priv_protocol: PrivProtocol) -> UsmModel {
    let model = UsmModel::new(
        priv_user("simulator", auth, priv_protocol, b"privpassword"),
        Vec::new(),
        None,
        clock(),
        rng(),
    );
    model.adopt_engine_state(engine_id(), 2, 500);
    model
}

fn user_with_key(username: &str, auth: AuthProtocol, auth_key: AuthKey) -> UsmUser {
    UsmUser::new(
        username.to_string(),
        auth,
        auth_key,
        PrivProtocol::None,
        PrivKey::passphrase(Vec::new()),
    )
    .unwrap()
}

fn user(username: &str, auth: AuthProtocol) -> UsmUser {
    let key = AuthKey::Localized(Zeroizing::new(vec![0xab; auth_localized_key_length(auth)]));
    UsmUser::new(
        username.to_string(),
        auth,
        key,
        PrivProtocol::None,
        PrivKey::passphrase(Vec::new()),
    )
    .unwrap()
}

fn engine_id() -> Vec<u8> {
    vec![
        0x80, 0x00, 0x1f, 0x88, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]
}

fn get_pdu() -> Pdu {
    crate::codec::pdu::Pdu::from_kind(
        PduKind::GetRequest,
        7_i32,
        0,
        0,
        vec![VarBind::new(
            Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap(),
            SnmpValue::Null,
        )],
    )
    .unwrap()
}

fn discovered() -> UsmModel {
    discovered_with(AuthProtocol::Sha256)
}

fn fresh_with(auth: AuthProtocol) -> UsmModel {
    UsmModel::new(user("simulator", auth), Vec::new(), None, clock(), rng())
}

fn discovered_with(auth: AuthProtocol) -> UsmModel {
    let model = UsmModel::new(user("simulator", auth), Vec::new(), None, clock(), rng());
    model.adopt_engine_state(engine_id(), 2, 500);
    model
}

#[test]
fn outbound_peer_snapshot_preserves_owned_ids_and_clone_isolation() {
    // Discovery limits the length, but the public direct-adopt path does not.
    for len in [1, 5, 32, 33, 255] {
        let model = fresh_with(AuthProtocol::Sha256).with_context_engine_id(b"proxy".to_vec());
        let id = vec![0x81; len];
        model.adopt_engine_state(id.clone(), 3, 100);
        let clone = model.clone();
        let mut diagnostic_id = model.peer_engine_id();
        diagnostic_id.fill(0);
        assert_eq!(model.peer_engine_id(), id);

        let pdu = get_pdu();
        let first = model.wrap_pdu(&pdu).unwrap();
        model.adopt_engine_state(id.clone(), 4, 1);
        let rebooted = model.wrap_pdu(&pdu).unwrap();
        model.adopt_engine_state(vec![0x82; 8], 1, 0);
        model.state.lock_unpoisoned().clear_peer_state();
        assert!(model.wrap_pdu(&pdu).is_err());
        assert_eq!(clone.peer_engine_id(), id);

        let view = decode_v3_message(&first).unwrap();
        let later = decode_v3_message(&rebooted).unwrap();
        assert_eq!(view.usm_params.engine_id, id);
        assert_eq!(later.usm_params.engine_id, id);
        assert_eq!(
            (view.usm_params.engine_boots, later.usm_params.engine_boots),
            (3, 4)
        );
        assert_ne!(view.msg_id, later.msg_id);
        let (proxy, _, decoded) = decode_scoped_pdu_ref(&view.msg_data_bytes).unwrap();
        assert_eq!(proxy, b"proxy");
        assert_eq!(decoded, pdu);
        assert_eq!(clone.unwrap_message(&first), UnwrapOutcome::Ok(pdu));
    }
}

#[test]
fn wrap_unwrap_roundtrip_auth() {
    let model = discovered();
    let raw = model.wrap_pdu(&get_pdu()).unwrap();
    let outcome = model.unwrap_message(&raw);
    match outcome {
        UnwrapOutcome::Ok(pdu) => assert_eq!(pdu.request_id(), 7),
        other => panic!("expected Ok, got {other:?}"),
    }
}

#[test]
fn wrap_emits_protocol_correct_auth_params_length() {
    for auth in [
        AuthProtocol::Md5,
        AuthProtocol::Sha1,
        AuthProtocol::Sha224,
        AuthProtocol::Sha256,
        AuthProtocol::Sha384,
        AuthProtocol::Sha512,
    ] {
        let model = UsmModel::new(user("simulator", auth), Vec::new(), None, clock(), rng());
        model.adopt_engine_state(engine_id(), 2, 500);
        let raw = model.wrap_pdu(&get_pdu()).unwrap();
        let view = decode_v3_message(&raw).unwrap();
        assert_eq!(view.usm_params.auth_params.len(), auth_tag_length(auth));
        assert_eq!(view.msg_flags & MSG_FLAG_AUTH, MSG_FLAG_AUTH);
    }
}

#[test]
fn auth_fails_when_tag_tampered() {
    let model = discovered();
    let mut raw = model.wrap_pdu(&get_pdu()).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    assert_eq!(model.unwrap_message(&raw), UnwrapOutcome::AuthFailed);
}

#[test]
fn wrong_username_is_not_for_us() {
    let model = discovered();
    let other = UsmModel::new(
        user("someone-else", AuthProtocol::Sha256),
        Vec::new(),
        None,
        clock(),
        rng(),
    );
    other.adopt_engine_state(engine_id(), 2, 500);
    let raw = other.wrap_pdu(&get_pdu()).unwrap();
    assert_eq!(model.unwrap_message(&raw), UnwrapOutcome::NotForUs);
}

#[test]
fn wrong_engine_is_not_for_us() {
    let model = discovered();
    let other = UsmModel::new(
        user("simulator", AuthProtocol::Sha256),
        Vec::new(),
        None,
        clock(),
        rng(),
    );
    other.adopt_engine_state(vec![0x99; 11], 2, 500);
    let raw = other.wrap_pdu(&get_pdu()).unwrap();
    assert_eq!(model.unwrap_message(&raw), UnwrapOutcome::NotForUs);
}

#[test]
fn garbage_bytes_are_not_for_us() {
    let model = discovered();
    assert_eq!(
        model.unwrap_message(b"\xde\xad\xbe\xef"),
        UnwrapOutcome::NotForUs
    );
}

#[test]
fn noauthnopriv_roundtrip() {
    let model = UsmModel::new(
        UsmUser::new(
            "simulator".to_string(),
            AuthProtocol::None,
            AuthKey::passphrase(Vec::new()),
            PrivProtocol::None,
            PrivKey::passphrase(Vec::new()),
        )
        .unwrap(),
        Vec::new(),
        None,
        clock(),
        rng(),
    );
    model.adopt_engine_state(engine_id(), 2, 500);
    let raw = model.wrap_pdu(&get_pdu()).unwrap();
    let view = decode_v3_message(&raw).unwrap();
    assert_eq!(view.msg_flags & MSG_FLAG_AUTH, 0);
    match model.unwrap_message(&raw) {
        UnwrapOutcome::Ok(pdu) => assert_eq!(pdu.request_id(), 7),
        other => panic!("expected Ok, got {other:?}"),
    }
}

#[test]
fn reportable_flag_cleared_for_response_and_set_for_get() {
    let model = discovered();
    let response =
        crate::codec::pdu::Pdu::from_kind(PduKind::Response, 1_i32, 0, 0, Vec::new()).unwrap();
    let raw = model.wrap_pdu(&response).unwrap();
    let view = decode_v3_message(&raw).unwrap();
    assert_eq!(view.msg_flags & MSG_FLAG_REPORTABLE, 0);

    let raw_get = model.wrap_pdu(&get_pdu()).unwrap();
    let view = decode_v3_message(&raw_get).unwrap();
    assert_eq!(view.msg_flags & MSG_FLAG_REPORTABLE, MSG_FLAG_REPORTABLE);
}

#[test]
fn trap_wrap_requires_local_engine() {
    let model = discovered();
    let trap =
        crate::codec::pdu::Pdu::from_kind(PduKind::SnmpV2Trap, 0_i32, 0, 0, Vec::new()).unwrap();
    let err = model.wrap_pdu(&trap).unwrap_err();
    assert!(err.to_string().contains("local_engine"));
}

#[test]
fn trap_wrap_uses_local_engine_not_peer() {
    let local = UsmLocalEngine {
        engine_id: vec![0xaa; 11],
        engine_boots: 17,
        engine_time: 900,
    };
    let model = UsmModel::new(
        user("simulator", AuthProtocol::Sha256),
        Vec::new(),
        Some(local),
        clock(),
        rng(),
    );
    model.adopt_engine_state(engine_id(), 2, 500);
    let trap =
        crate::codec::pdu::Pdu::from_kind(PduKind::SnmpV2Trap, 0_i32, 0, 0, Vec::new()).unwrap();
    let raw = model.wrap_pdu(&trap).unwrap();
    let view = decode_v3_message(&raw).unwrap();
    assert_eq!(view.usm_params.engine_id, vec![0xaa; 11]);
    assert_eq!(view.usm_params.engine_boots, 17);
    assert_eq!(view.usm_params.engine_time, 900);
}

#[test]
fn passphrase_derivation_runs_once_per_key_material_across_wraps() {
    // Port of test_v3_notification_listener_reuses_codec_key_caches at
    // the model level: two wraps for one engine run the RFC 3414 KDF once
    // per unique derivation (the auth Ku and the priv Ku), not once per
    // packet. A regression to per-datagram KDF (cache removal, per-call
    // cache keys) fails this test.
    let user = UsmUser::new(
        "listener".to_string(),
        AuthProtocol::Md5,
        AuthKey::passphrase(b"authpassword1".to_vec()),
        PrivProtocol::Aes128,
        PrivKey::passphrase(b"privpassword1".to_vec()),
    )
    .unwrap();
    let local = UsmLocalEngine {
        engine_id: [vec![0x80, 0x00, 0x01, 0x02, 0x03], vec![0x31; 12]].concat(),
        engine_boots: 7,
        engine_time: 111,
    };
    let model = UsmModel::new(user, Vec::new(), Some(local), clock(), rng());
    let trap = crate::codec::pdu::Pdu::from_kind(
        PduKind::SnmpV2Trap,
        1_i32,
        0,
        0,
        vec![VarBind::new(
            Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap(),
            SnmpValue::Null,
        )],
    )
    .unwrap();
    for _ in 0..2 {
        model.wrap_pdu(&trap).unwrap();
    }
    assert_eq!(
        model.kdf_calls(),
        2,
        "auth Ku + priv Ku derived exactly once each across two wraps"
    );
}

#[test]
fn passphrase_key_is_localized_against_engine() {
    let auth = AuthProtocol::Md5;
    let pw_user = UsmUser::new(
        "simulator".to_string(),
        auth,
        AuthKey::passphrase(b"maplesyrup".to_vec()),
        PrivProtocol::None,
        PrivKey::passphrase(Vec::new()),
    )
    .unwrap();
    let model = UsmModel::new(pw_user, Vec::new(), None, clock(), rng());
    let engine = engine_id();
    model.adopt_engine_state(engine.clone(), 2, 500);
    let raw = model.wrap_pdu(&get_pdu()).unwrap();
    let view = decode_v3_message(&raw).unwrap();
    assert_eq!(view.usm_params.auth_params.len(), 12);
    // The HMAC verifies with the RFC 3414 localized key for this engine.
    let kul = localize_key(b"maplesyrup", &engine, auth).unwrap();
    auth::verify_auth(
        &raw,
        view.auth_params_offset,
        &view.usm_params.auth_params,
        &kul,
        auth,
    )
    .unwrap();
}

#[test]
fn construction_rejects_missing_and_undersized_localized_keys() {
    let err = UsmUser::new(
        "x".to_string(),
        AuthProtocol::Sha256,
        AuthKey::passphrase(Vec::new()),
        PrivProtocol::None,
        PrivKey::passphrase(Vec::new()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("empty/missing key"));

    let err = UsmUser::new(
        "x".to_string(),
        AuthProtocol::Sha256,
        AuthKey::Localized(Zeroizing::new(vec![1, 2, 3])),
        PrivProtocol::None,
        PrivKey::passphrase(Vec::new()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("localized key must be 32 octets"));
}

#[test]
fn auth_tags_differ_across_protocols() {
    let sha256 = discovered();
    let sha224 = UsmModel::new(
        user("simulator", AuthProtocol::Sha224),
        Vec::new(),
        None,
        clock(),
        rng(),
    );
    sha224.adopt_engine_state(engine_id(), 2, 500);
    let a = sha256.wrap_pdu(&get_pdu()).unwrap();
    let b = sha224.wrap_pdu(&get_pdu()).unwrap();
    let view_a = decode_v3_message(&a).unwrap();
    let view_b = decode_v3_message(&b).unwrap();
    assert_ne!(view_a.usm_params.auth_params, view_b.usm_params.auth_params);
}

#[test]
fn sha256_message_rejected_under_sha224() {
    let model256 = discovered();
    let model224 = UsmModel::new(
        user("simulator", AuthProtocol::Sha224),
        Vec::new(),
        None,
        clock(),
        rng(),
    );
    model224.adopt_engine_state(engine_id(), 2, 500);
    let raw = model256.wrap_pdu(&get_pdu()).unwrap();
    assert_eq!(model224.unwrap_message(&raw), UnwrapOutcome::AuthFailed);
}

// ── review batch: same-protocol wrong key + discovery failure paths ─────

#[test]
fn sha256_authed_message_rejected_with_wrong_same_protocol_key() {
    // Port of test_v3_crypto_parity.py:223 — protocol mismatch is not the
    // only failure mode: a different key under the SAME protocol must also
    // fail authentication.
    let model = discovered_with(AuthProtocol::Sha256);
    let other_key = UsmModel::new(
        user_with_key(
            "simulator",
            AuthProtocol::Sha256,
            AuthKey::passphrase(b"a-different-passphrase".to_vec()),
        ),
        Vec::new(),
        None,
        clock(),
        rng(),
    );
    other_key.adopt_engine_state(engine_id(), 2, 500);
    let raw = model.wrap_pdu(&get_pdu()).unwrap();
    assert_eq!(other_key.unwrap_message(&raw), UnwrapOutcome::AuthFailed);
}

/// Builds a noAuth REPORT datagram for discovery/recovery parsing.
fn discovery_report(engine_id: &[u8], boots: i64, time: i64) -> Vec<u8> {
    discovery_report_with_context(engine_id, engine_id, boots, time)
}

fn discovery_report_with_context(
    authoritative_id: &[u8],
    context_id: &[u8],
    boots: i64,
    time: i64,
) -> Vec<u8> {
    let report = crate::codec::pdu::Pdu::from_kind(
        PduKind::Report,
        1_i32,
        0,
        0,
        vec![VarBind::new(
            crate::types::oid::Oid::from_arcs(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0]).unwrap(),
            SnmpValue::Counter32(1),
        )],
    )
    .unwrap();
    let scoped = encode_scoped_pdu(context_id, b"", &report).unwrap();
    let usm = UsmSecurityParameters {
        engine_id: authoritative_id.to_vec(),
        engine_boots: boots,
        engine_time: time,
        username: Vec::new(),
        auth_params: Vec::new(),
        priv_params: Vec::new(),
    };
    encode_v3_message(1, 65507, MSG_FLAG_REPORTABLE, &usm, &scoped).unwrap()
}

#[test]
fn parse_discovery_response_accepts_valid_report() {
    let model = fresh_with(AuthProtocol::None);
    let bytes = discovery_report(&[0x80, 0x00, 0x01, 0x02, 0x03], 7, 9876);
    model.parse_discovery_response(&bytes, 1).unwrap();
    assert_eq!(model.peer_engine_id(), vec![0x80, 0x00, 0x01, 0x02, 0x03]);
}

#[test]
fn discovery_retains_authoritative_id_not_scoped_context_at_both_bounds() {
    let context_id = [0x82; 11];
    let max = i32::MAX;
    for n in [5, 32] {
        let authoritative_id = vec![0x81; n];
        for cached in [false, true] {
            let cache = Arc::new(EngineCache::new());
            let mut model = fresh_with(AuthProtocol::None);
            if cached {
                model = model.with_engine_cache(Arc::clone(&cache), "localhost".into(), 161);
            }
            let mut report = discovery_report_with_context(
                &authoritative_id,
                &context_id,
                i64::from(max),
                i64::from(max),
            );
            model.parse_discovery_response(&report, 1).unwrap();
            report.fill(0);

            let state = model.state.lock_unpoisoned();
            assert_eq!(state.peer_engine_id, authoritative_id);
            assert_eq!(state.peer_engine_boots, max as u32);
            assert_eq!(state.peer_engine_time, max as u32);
            drop(state);
            if cached {
                let entry = cache.get("localhost", 161).unwrap();
                assert_eq!(entry.engine_id, authoritative_id);
                assert_eq!(
                    (entry.engine_boots, entry.engine_time),
                    (max as u32, max as u32)
                );
            } else {
                assert!(cache.is_empty());
            }
        }
    }
}

#[tokio::test]
async fn explicit_rediscovery_clears_old_state_when_exchange_fails() {
    use std::future::Future;
    use std::pin::Pin;

    type Reply<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, Error>> + Send + 'a>>;
    struct Offline;
    impl RawExchange for Offline {
        fn send_raw_and_receive<'a>(&'a self, _datagram: &'a [u8]) -> Reply<'a> {
            Box::pin(async { Err(Error::Protocol(ProtocolError::new("fixture offline"))) })
        }
    }

    let cache = Arc::new(EngineCache::new());
    let host = "localhost";
    let model =
        fresh_with(AuthProtocol::None).with_engine_cache(Arc::clone(&cache), host.into(), 161);
    model
        .parse_discovery_response(&discovery_report(&[0x81; 5], 1, 7), 1)
        .unwrap();
    assert!(cache.get(host, 161).is_some());

    let error = model.rediscover_engine(&Offline).await.unwrap_err();
    assert!(error.to_string().contains("fixture offline"));
    assert!(cache.get(host, 161).is_none());
    let state = model.state.lock_unpoisoned();
    assert!(state.peer_engine_id.is_empty());
    assert_eq!((state.peer_engine_boots, state.peer_engine_time), (0, 0));
    assert!(state.monotonic_ref.is_none());
}

#[test]
fn discovery_owns_accepted_state_and_preserves_it_on_rejection() {
    let cache = Arc::new(EngineCache::new());
    let host = "127.0.0.1";
    let port = 161;
    let model =
        fresh_with(AuthProtocol::None).with_engine_cache(Arc::clone(&cache), host.into(), port);
    let engine = [0x80; 32];
    let mut report = discovery_report(&engine, 3, 77);
    model.parse_discovery_response(&report, 1).unwrap();
    report.fill(0);
    let saved = cache.get(host, port).unwrap();
    assert_eq!(saved.engine_id, engine);
    assert_eq!((saved.engine_boots, saved.engine_time), (3, 77));

    // Neither a bad envelope nor a rejected REPORT may replace known-good state.
    for (bytes, expected_id, reason) in [
        (discovery_report(&[0x81; 5], 4, 1), 7, "probe msgID"),
        (discovery_report(&[0x81; 4], 4, 1), 1, "RFC 3411 bounds"),
        (discovery_report(&[0x81; 5], -1, 1), 1, "invalid response"),
        (discovery_report(&[0x81; 5], 4, -1), 1, "invalid response"),
    ] {
        let result = model.parse_discovery_response(&bytes, expected_id);
        let err = result.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
        assert!(err.to_string().contains(reason), "{err}");
        let state = model.state.lock_unpoisoned();
        assert_eq!(state.peer_engine_id, engine);
        assert_eq!((state.peer_engine_boots, state.peer_engine_time), (3, 77));
        assert_eq!(state.monotonic_ref, Some(saved.monotonic_ref));
        drop(state);
        assert_eq!(cache.get(host, port).unwrap(), saved);
    }
}

#[test]
fn parse_discovery_response_rejects_non_report_pdu() {
    // Port of test_v3_usm.py:295 — a non-REPORT reply is rejected.
    let model = fresh_with(AuthProtocol::None);
    let engine = vec![0x80, 0x00, 0x01, 0x02, 0x03];
    let pdu = crate::codec::pdu::Pdu::from_kind(PduKind::Response, 1_i32, 0, 0, vec![]).unwrap();
    let scoped = encode_scoped_pdu(&engine, b"", &pdu).unwrap();
    let usm = UsmSecurityParameters {
        engine_id: engine.clone(),
        engine_boots: 1,
        engine_time: 0,
        username: Vec::new(),
        auth_params: Vec::new(),
        priv_params: Vec::new(),
    };
    let bytes = encode_v3_message(1, 65507, 0, &usm, &scoped).unwrap();
    let err = model.parse_discovery_response(&bytes, 1).unwrap_err();
    assert!(err.to_string().contains("expected REPORT PDU"), "{err}");
    // No engine state was adopted.
    assert!(model.peer_engine_id().is_empty());
}

#[test]
fn parse_discovery_response_rejects_empty_engine_id() {
    // Port of test_v3_usm.py:332 — a REPORT with an empty engineID is
    // rejected (no state adopted).
    let model = fresh_with(AuthProtocol::None);
    let bytes = discovery_report(&[], 1, 0);
    let err = model.parse_discovery_response(&bytes, 1).unwrap_err();
    assert!(err.to_string().contains("RFC 3411 bounds"), "{err}");
    assert!(model.peer_engine_id().is_empty());
}

#[test]
fn parse_discovery_response_rejects_malformed_scoped_pdu() {
    // Port of test_v3_usm.py:368 (trailing bytes after the REPORT inside
    // the ScopedPDU) plus an invalid REPORT body.
    let model = fresh_with(AuthProtocol::None);
    let engine = vec![0x80, 0x00, 0x01, 0x02, 0x03];
    // Corrupt the scoped pdu by appending a trailing NULL inside the
    // outer SEQUENCE (the reference's exact injection).
    let clean = encode_scoped_pdu(
        &engine,
        b"",
        &crate::codec::pdu::Pdu::from_kind(PduKind::Report, 1_i32, 0, 0, vec![]).unwrap(),
    )
    .unwrap();
    let (_, clean_content, _) = crate::codec::decode_tlv(&clean, 0).unwrap();
    let mut corrupted = vec![0x30];
    corrupted.extend(crate::codec::encode_length(clean_content.len() + 2).unwrap());
    corrupted.extend_from_slice(clean_content);
    corrupted.extend_from_slice(&[0x05, 0x00]); // trailing NULL
    let usm = UsmSecurityParameters {
        engine_id: engine.clone(),
        engine_boots: 1,
        engine_time: 0,
        username: Vec::new(),
        auth_params: Vec::new(),
        priv_params: Vec::new(),
    };
    let bytes = encode_v3_message(1, 65507, 0, &usm, &corrupted).unwrap();
    let err = model.parse_discovery_response(&bytes, 1).unwrap_err();
    assert!(err.to_string().contains("cannot decode ScopedPDU"), "{err}");

    // A REPORT whose request-id INTEGER has zero-length content.
    let bad_body = b"\x02\x00\x02\x01\x00\x02\x01\x00\x30\x00";
    let usm = UsmSecurityParameters {
        engine_id: engine.clone(),
        engine_boots: 1,
        engine_time: 0,
        username: Vec::new(),
        auth_params: Vec::new(),
        priv_params: Vec::new(),
    };
    let scoped = crate::codec::encode_tlv(0x30, bad_body).unwrap();
    let bytes = encode_v3_message(1, 65507, 0, &usm, &scoped).unwrap();
    let err = model.parse_discovery_response(&bytes, 1).unwrap_err();
    assert!(err.to_string().contains("cannot decode ScopedPDU"), "{err}");
}

#[test]
fn parse_discovery_response_rejects_invalid_response_bytes() {
    let model = fresh_with(AuthProtocol::None);
    let err = model
        .parse_discovery_response(&[0x00, 0x01, 0x02], 1)
        .unwrap_err();
    assert!(err.to_string().contains("invalid response"), "{err}");
}

// ── Phase 4: privacy (← test_v3_crypto_parity.py priv matrix) ──────────

#[test]
fn aes_priv_roundtrips_for_each_key_length() {
    for (priv_protocol, key_length) in [
        (PrivProtocol::Aes128, 16),
        (PrivProtocol::Aes192, 24),
        (PrivProtocol::Aes256, 32),
    ] {
        let model = priv_discovered(AuthProtocol::Sha256, priv_protocol);
        let raw = model.wrap_pdu(&get_pdu()).unwrap();
        let outcome = model.unwrap_message(&raw);
        match outcome {
            UnwrapOutcome::Ok(pdu) => assert_eq!(pdu.request_id(), 7),
            other => panic!("{priv_protocol:?}: expected Ok, got {other:?}"),
        }
        let view = decode_v3_message(&raw).unwrap();
        assert_eq!(
            view.msg_flags & MSG_FLAG_PRIV,
            MSG_FLAG_PRIV,
            "priv flag set"
        );
        assert_eq!(view.usm_params.priv_params.len(), 8, "8-octet salt");
        assert_eq!(
            crate::security::usm::privacy::priv_key_length(priv_protocol).unwrap(),
            key_length
        );
    }
}

#[test]
fn aes_priv_key_differs_across_engine_password_and_protocol() {
    let aes128 = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Aes128);
    let aes256 = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Aes256);
    let mut state = UsmEngineState::default();
    let k128 = aes128.priv_key(&engine_id(), &mut state).unwrap();
    let k256 = aes256.priv_key(&engine_id(), &mut state).unwrap();
    assert_ne!(
        k128.as_slice(),
        k256.as_slice(),
        "AES-256 differs from AES-128"
    );

    let other_engine = aes256.priv_key(&[0x99; 11], &mut state).unwrap();
    assert_ne!(
        other_engine.as_slice(),
        k256.as_slice(),
        "differs across engines"
    );

    // rebuild with a different passphrase
    let different = UsmModel::new(
        priv_user(
            "simulator",
            AuthProtocol::Sha256,
            PrivProtocol::Aes256,
            b"other",
        ),
        Vec::new(),
        None,
        clock(),
        rng(),
    );
    different.adopt_engine_state(engine_id(), 2, 500);
    let k_other = different.priv_key(&engine_id(), &mut state).unwrap();
    assert_ne!(
        k_other.as_slice(),
        k256.as_slice(),
        "differs across passwords"
    );
}

#[test]
fn aes256_message_fails_to_unwrap_under_aes128() {
    let aes256 = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Aes256);
    let aes128 = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Aes128);
    let raw = aes256.wrap_pdu(&get_pdu()).unwrap();
    assert_eq!(aes128.unwrap_message(&raw), UnwrapOutcome::NotForUs);
}

#[test]
fn priv_key_mismatch_fails_to_decode() {
    let sender = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Aes256);
    let receiver = UsmModel::new(
        priv_user(
            "simulator",
            AuthProtocol::Sha256,
            PrivProtocol::Aes256,
            b"wrong",
        ),
        Vec::new(),
        None,
        clock(),
        rng(),
    );
    receiver.adopt_engine_state(engine_id(), 2, 500);
    let raw = sender.wrap_pdu(&get_pdu()).unwrap();
    assert_eq!(receiver.unwrap_message(&raw), UnwrapOutcome::NotForUs);
}

#[test]
fn tripledes_roundtrip_and_key_layout() {
    let model = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Des3Ede);
    let raw = model.wrap_pdu(&get_pdu()).unwrap();
    match model.unwrap_message(&raw) {
        UnwrapOutcome::Ok(pdu) => assert_eq!(pdu.request_id(), 7),
        other => panic!("expected Ok, got {other:?}"),
    }
    let view = decode_v3_message(&raw).unwrap();
    assert_eq!(view.usm_params.priv_params.len(), 8);
    // Key layout: first 24 octets 3DES key, last 8 pre-IV (usm.py:846–856).
    let mut state = UsmEngineState::default();
    let material = model.priv_key(&engine_id(), &mut state).unwrap();
    assert_eq!(material.len(), 32);
}

#[test]
fn tripledes_short_digest_chain_structure() {
    // SHA-224: 28-octet digest, so truncation to 32 keeps all of K1 and
    // the first 4 octets of K2 (test_v3_crypto_parity.py:430).
    let model = priv_discovered(AuthProtocol::Sha224, PrivProtocol::Des3Ede);
    let mut state = UsmEngineState::default();
    let key = model.priv_key(&engine_id(), &mut state).unwrap();
    let kul = localize_key(b"privpassword", &engine_id(), AuthProtocol::Sha224).unwrap();
    assert_eq!(key.len(), 32);
    assert_eq!(&key[..28], kul.as_slice(), "K1 survives truncation");
}

#[test]
fn tripledes_digest_at_least_32_uses_plain_localization() {
    let model = priv_discovered(AuthProtocol::Sha384, PrivProtocol::Des3Ede);
    let mut state = UsmEngineState::default();
    let key = model.priv_key(&engine_id(), &mut state).unwrap();
    let kul = localize_key(b"privpassword", &engine_id(), AuthProtocol::Sha384).unwrap();
    assert_eq!(
        key.as_slice(),
        &kul[..32],
        "digest >= 32 uses plain localization"
    );
}

#[test]
fn tripledes_salt_first_octet_changes_between_messages() {
    let model = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Des3Ede);
    let mut salts = Vec::new();
    for _ in 0..4 {
        let raw = model.wrap_pdu(&get_pdu()).unwrap();
        let view = decode_v3_message(&raw).unwrap();
        salts.push(view.usm_params.priv_params.clone());
    }
    for pair in salts.windows(2) {
        assert_ne!(pair[0][0], pair[1][0], "CBC salt first octet changes");
    }
}

#[test]
fn tripledes_each_wrap_uses_fresh_salt() {
    let model = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Des3Ede);
    let raw1 = model.wrap_pdu(&get_pdu()).unwrap();
    let raw2 = model.wrap_pdu(&get_pdu()).unwrap();
    assert_ne!(raw1, raw2);
    let v1 = decode_v3_message(&raw1).unwrap();
    let v2 = decode_v3_message(&raw2).unwrap();
    assert_ne!(v1.usm_params.priv_params, v2.usm_params.priv_params);
}

#[test]
fn tripledes_rejects_priv_params_longer_than_8() {
    let model = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Des3Ede);
    let raw = model.wrap_pdu(&get_pdu()).unwrap();
    let view = decode_v3_message(&raw).unwrap();
    let p = &view.usm_params;
    let padded_usm = crate::codec::v3::UsmSecurityParameters {
        engine_id: p.engine_id.clone(),
        engine_boots: p.engine_boots,
        engine_time: p.engine_time,
        username: p.username.clone(),
        auth_params: vec![0u8; crate::security::usm::kdf::auth_tag_length(AuthProtocol::Sha256)],
        priv_params: [p.priv_params.as_slice(), &[0u8]].concat(),
    };
    let scoped = view.msg_data_bytes.clone();
    let reencoded = crate::codec::v3::encode_v3_message(
        view.msg_id,
        65507,
        view.msg_flags,
        &padded_usm,
        &scoped,
    )
    .unwrap();
    let restamped = crate::security::usm::auth::stamp_auth(
        &reencoded,
        &model
            .auth_key(&engine_id(), &mut UsmEngineState::default())
            .unwrap(),
        AuthProtocol::Sha256,
    )
    .unwrap();
    assert_eq!(model.unwrap_message(&restamped), UnwrapOutcome::NotForUs);
}

#[test]
fn priv_key_cache_invalidated_on_boots_change() {
    // Review I5: the reference clears `_localized_priv_cache` when the
    // engine id or boots change (usm.py); the priv cache must be
    // invalidated too — the NAME says invalidated, and that is what we
    // assert (re-derivation being deterministic is a separate fact).
    let model = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Aes256);
    let mut state = UsmEngineState::default();
    let k1 = model.priv_key(&engine_id(), &mut state).unwrap();
    assert_eq!(
        state.priv_key_cache.len(),
        1,
        "cached after first derivation"
    );
    // A reboot (boots change) clears the localized caches.
    state.adopt_engine_state(engine_id(), 3, 100, Duration::from_secs(0));
    assert_eq!(
        state.priv_key_cache.len(),
        0,
        "priv cache invalidated on reboot"
    );
    let k2 = model.priv_key(&engine_id(), &mut state).unwrap();
    assert_eq!(k1.as_slice(), k2.as_slice(), "derivation is deterministic");
    assert_eq!(state.priv_key_cache.len(), 1, "re-cached after reboot");
}

// ── review batch: extended-priv guards and cache reuse ─────────────────

#[test]
fn extended_priv_key_requires_auth_protocol() {
    // Port of test_v3_crypto_parity.py:357 — derivation without an auth
    // protocol must raise (RFC 3414 requires auth for priv). Construction
    // stays permissive, matching the reference (usm.py:874, 914, 939).
    for protocol in [
        PrivProtocol::Aes192,
        PrivProtocol::Aes256,
        PrivProtocol::Des3Ede,
    ] {
        let err = UsmUser::new(
            "simulator".to_string(),
            AuthProtocol::None,
            AuthKey::passphrase(Vec::new()),
            protocol,
            PrivKey::passphrase(b"privpassword".to_vec()),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("noAuthPriv is invalid"),
            "{protocol:?}: {err}"
        );
        // Same guard for a Localized priv key (no extension-loop risk).
        let err = UsmUser::new(
            "simulator".to_string(),
            AuthProtocol::None,
            AuthKey::passphrase(Vec::new()),
            protocol,
            PrivKey::Localized(Zeroizing::new(vec![0x11; 32])),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("noAuthPriv is invalid"),
            "{protocol:?} Localized: {err}"
        );
    }
}

#[test]
fn extended_priv_kdf_caches_reuse_across_wraps() {
    // Port of test_v3_crypto_parity.py:566 — repeated wraps reuse the
    // cached localized priv key (the KDF runs once per engine).
    let model = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Aes256);
    for _ in 0..3 {
        model.wrap_pdu(&get_pdu()).unwrap();
    }
    let state = model.state.lock().unwrap();
    assert_eq!(
        state.priv_key_cache.len(),
        1,
        "priv KDF cached across wraps"
    );
}

#[test]
fn unwrap_accepts_plaintext_time_window_report_under_priv_and_rejects_other_plaintext() {
    let model = priv_discovered(AuthProtocol::Sha256, PrivProtocol::Aes128);
    let auth_key = model
        .auth_key(&engine_id(), &mut UsmEngineState::default())
        .unwrap();
    let usm = crate::codec::v3::UsmSecurityParameters {
        engine_id: engine_id(),
        engine_boots: 2,
        engine_time: 505,
        username: b"simulator".to_vec(),
        auth_params: vec![0u8; 24],
        priv_params: Vec::new(),
    };

    // Plaintext authenticated usmStatsNotInTimeWindows REPORT under Priv -> EngineRecoveryPending
    let report_pdu = crate::codec::pdu::Pdu::from_kind(
        PduKind::Report,
        42_i32,
        0,
        0,
        vec![crate::types::varbind::VarBind::new(
            crate::types::oid::Oid::parse("1.3.6.1.6.3.15.1.1.2.0").unwrap(),
            crate::types::value::SnmpValue::Counter32(1),
        )],
    )
    .unwrap();
    let scoped_report = encode_scoped_pdu(&engine_id(), b"", &report_pdu).unwrap();
    let raw_report = encode_v3_message(
        42,
        65507,
        crate::codec::v3::MSG_FLAG_AUTH,
        &usm,
        &scoped_report,
    )
    .unwrap();
    let stamped_report =
        crate::security::usm::auth::stamp_auth(&raw_report, &auth_key, AuthProtocol::Sha256)
            .unwrap();
    assert_eq!(
        model.unwrap_message(&stamped_report),
        UnwrapOutcome::EngineRecoveryPending
    );

    // Plaintext authenticated Response PDU under Priv -> rejected (NotForUs)
    let resp_pdu =
        crate::codec::pdu::Pdu::from_kind(PduKind::Response, 43_i32, 0, 0, Vec::new()).unwrap();
    let scoped_resp = encode_scoped_pdu(&engine_id(), b"", &resp_pdu).unwrap();
    let raw_resp = encode_v3_message(
        43,
        65507,
        crate::codec::v3::MSG_FLAG_AUTH,
        &usm,
        &scoped_resp,
    )
    .unwrap();
    let stamped_resp =
        crate::security::usm::auth::stamp_auth(&raw_resp, &auth_key, AuthProtocol::Sha256).unwrap();
    assert_eq!(model.unwrap_message(&stamped_resp), UnwrapOutcome::NotForUs);
}

#[test]
fn parse_discovery_response_rejects_mismatched_msg_id_and_invalid_engine_len() {
    let model = fresh_with(AuthProtocol::None);
    let valid_eid = vec![0x80, 0x00, 0x01, 0x02, 0x03];
    let bytes = discovery_report(&valid_eid, 1, 0);
    // Expected msg_id = 99, wire has msg_id = 1
    assert!(model.parse_discovery_response(&bytes, 99).is_err());
    // Engine ID length 4 (< 5) and 33 (> 32)
    assert!(
        model
            .parse_discovery_response(&discovery_report(&[0x80; 4], 1, 0), 1)
            .is_err()
    );
    assert!(
        model
            .parse_discovery_response(&discovery_report(&[0x80; 33], 1, 0), 1)
            .is_err()
    );
}

#[test]
fn usm_user_rejects_underlength_localized_priv_key() {
    let err = UsmUser::new(
        "simulator".to_string(),
        AuthProtocol::Sha256,
        AuthKey::passphrase(b"authpassword".to_vec()),
        PrivProtocol::Aes128,
        PrivKey::Localized(Zeroizing::new(vec![0x11; 8])),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("localized key must be at least"),
        "{err}"
    );
}

mod plaintext_oracle;
