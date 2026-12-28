//! Compare the model's plaintext wire to the public, two-step encoder.
//! Authenticate the reference at a parser-located offset, not an encoder hint.

use super::*;
use crate::codec::decode_length;
use crate::codec::v3::{decode_scoped_pdu, locate_auth_params_span};
use crate::security::usm::auth::{stamp_auth, verify_auth};

struct FixedClock;

impl Clock for FixedClock {
    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }

    fn unix(&self) -> u64 {
        1_700_000_000
    }
}

const PROXY: &[u8] = b"proxy";
const CONTEXT: &[u8] = b"lab";
const LOCAL: &[u8] = &[0x80, 0, 0, 9, 1];

fn check_wire(protocol: AuthProtocol, pdu: &Pdu) -> (usize, usize) {
    let peer = engine_id();
    let model = UsmModel::new(
        user("simulator", protocol),
        CONTEXT.to_vec(),
        Some(UsmLocalEngine {
            engine_id: LOCAL.to_vec(),
            engine_boots: 3,
            engine_time: 200,
        }),
        Arc::new(FixedClock),
        rng(),
    )
    .with_context_engine_id(PROXY.to_vec());
    model.adopt_engine_state(peer.clone(), 2, 100);
    let (wire, msg_id) = model.wrap_pdu_with_msg_id(pdu).unwrap();

    let kind = pdu.kind();
    let (engine, boots, time) = if kind == PduKind::SnmpV2Trap {
        (LOCAL, 3, 200)
    } else {
        (peer.as_slice(), 2, 100)
    };
    let reportable = !matches!(kind, PduKind::Response | PduKind::SnmpV2Trap);
    let mut flags = if reportable { MSG_FLAG_REPORTABLE } else { 0 };
    if protocol != AuthProtocol::None {
        flags |= MSG_FLAG_AUTH;
    }
    let scoped = encode_scoped_pdu(PROXY, CONTEXT, pdu).unwrap();
    let params = UsmSecurityParameters {
        engine_id: engine.to_vec(),
        engine_boots: boots,
        engine_time: time,
        username: b"simulator".to_vec(),
        auth_params: vec![0; auth_tag_length(protocol)],
        priv_params: Vec::new(),
    };
    let unsigned =
        encode_v3_message(i64::from(msg_id), MAX_MSG_SIZE, flags, &params, &scoped).unwrap();
    let key = vec![0xab; auth_localized_key_length(protocol)];
    let expected = stamp_auth(&unsigned, &key, protocol).unwrap();
    assert_eq!(wire, expected);

    let view = decode_v3_message(&wire).unwrap();
    let (offset, len) = locate_auth_params_span(&wire).unwrap();
    assert_eq!(
        (offset, len),
        (view.auth_params_offset, auth_tag_length(protocol))
    );
    verify_auth(&wire, offset, &view.usm_params.auth_params, &key, protocol).unwrap();
    assert_eq!(view.msg_data_bytes, scoped);
    let (ctx_engine, ctx_name, restored) = decode_scoped_pdu(&view.msg_data_bytes).unwrap();
    assert_eq!(ctx_engine, PROXY);
    assert_eq!(ctx_name, CONTEXT);
    assert_eq!(&restored, pdu);
    (checked_sequence_len(&wire), checked_sequence_len(&scoped))
}

fn checked_sequence_len(wire: &[u8]) -> usize {
    let len = decode_length(wire, 1).unwrap().0;
    let header: &[u8] = match len {
        127 => &[0x7f],
        128 => &[0x81, 0x80],
        255 => &[0x81, 0xff],
        256 => &[0x82, 0x01, 0x00],
        _ => return len,
    };
    assert_eq!(wire[0], 0x30);
    assert_eq!(&wire[1..=header.len()], header);
    len
}

#[test]
fn plaintext_modes_match_owning_wire_at_actual_ber_boundaries() {
    let oid = Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap();
    for protocol in [AuthProtocol::None, AuthProtocol::Sha256] {
        let mut outer = [false; 4];
        let mut scoped = [false; 4];
        for n in 0..=300 {
            let pdu = Pdu::standard(
                StandardPduKind::Response,
                7,
                vec![VarBind::new(
                    oid.clone(),
                    SnmpValue::OctetString(vec![0x42; n]),
                )],
            );
            let (outer_len, scoped_len) = check_wire(protocol, &pdu);
            for (i, boundary) in [127, 128, 255, 256].into_iter().enumerate() {
                outer[i] |= outer_len == boundary;
                scoped[i] |= scoped_len == boundary;
            }
        }
        assert_eq!(outer, [true; 4], "outer contents in {protocol:?}");
        assert_eq!(scoped, [true; 4], "ScopedPDU contents in {protocol:?}");
        for kind in [
            StandardPduKind::GetRequest,
            StandardPduKind::Response,
            StandardPduKind::Report,
            StandardPduKind::SnmpV2Trap,
            StandardPduKind::InformRequest,
        ] {
            let binds = (0..16)
                .map(|_| VarBind::new(oid.clone(), SnmpValue::Null))
                .collect();
            check_wire(protocol, &Pdu::standard(kind, 7, binds));
        }
    }
}
