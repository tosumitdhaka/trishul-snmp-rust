use super::*;

/// End-to-end panic counting: a callback source whose exact lookup panics
/// for one OID drives the `run_isolated` Err branch, which increments
/// [`SnmpResponder::panic_count`]; a second, well-behaved request is
/// answered so `serve(1)` terminates deterministically.
#[tokio::test]
async fn serve_counts_handler_panics() {
    let panicking_oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 4242, 1]).expect("valid OID");
    let safe_oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 4242, 2]).expect("valid OID");
    let panicking_oid_for_source = panicking_oid.clone();
    let exact = Arc::new(move |oid: &Oid| {
        if *oid == panicking_oid_for_source {
            panic!("injected responder panic");
        }
        Some(SnmpValue::Integer(7))
    });
    let responder = Arc::new(
        SnmpResponder::bind(ResponderConfig::custom(
            "127.0.0.1",
            0,
            Arc::new(CallbackObjectSource::new(
                move |oid: &Oid| exact(oid),
                |_oid: &Oid| None,
            )),
        ))
        .await
        .expect("bind test responder"),
    );
    let serve = {
        let responder = Arc::clone(&responder);
        tokio::spawn(async move { responder.serve(1).await })
    };
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client socket");
    let request = |oid: &Oid| {
        encode_message(&SnmpMessage {
            version: SnmpVersion::V2c,
            community: b"public".to_vec(),
            pdu: Pdu::standard(
                crate::codec::pdu::StandardPduKind::GetRequest,
                1,
                vec![VarBind::new(oid.clone(), SnmpValue::Null)],
            ),
        })
        .expect("request encodes")
    };
    // The panicking request first (no reply), then a healthy one that
    // completes the count-bounded serve. `serve(1)` returns only after
    // both datagrams were processed, so the counter is final.
    client
        .send_to(&request(&panicking_oid), responder.local_addr())
        .await
        .expect("send panicking request");
    client
        .send_to(&request(&safe_oid), responder.local_addr())
        .await
        .expect("send healthy request");
    let handled = serve.await.expect("serve task").expect("serve ok");
    assert_eq!(handled, 1, "the healthy request was answered");
    assert_eq!(
        responder.panic_count(),
        1,
        "the panicking datagram was counted, not silently dropped"
    );
}

/// Direct test of the v2c `Err → Dropped` branch (the `Err(_) =>
/// DatagramOutcome::Dropped` arm of `handle_community`): an unencodable
/// response is never sent. The reference's unencodable-value case
/// (`Counter32Value(2**32)`) is unrepresentable with the `SnmpValue`
/// enum, so the encode failure is injected with a crafted PDU whose
/// `to_raw` rejects it: `v1_trap` fields on a non-Trap PDU
/// (pdu.rs:129–133).
#[tokio::test]
async fn encode_response_propagates_unencodable_response() {
    let responder = SnmpResponder::bind(ResponderConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        ..Default::default()
    })
    .await
    .expect("bind test responder");
    let unencodable = Pdu::response(1, 0, 0, Vec::new());
    let err = responder
        .encode_response(PduKind::GetRequest, unencodable, 65535, |pdu| {
            encode_message(&SnmpMessage {
                version: SnmpVersion::V3,
                community: b"public".to_vec(),
                pdu: pdu.clone(),
            })
            .map_err(Error::Protocol)
        })
        .expect_err("an unencodable response must surface as an error");
    assert!(
        err.to_string().contains("SnmpMessage"),
        "encode failure surfaced: {err}"
    );
}

/// The panic-count test seam in one place: a responder whose exact-lookup
/// source panics for every OID in `100..100+count` with the message
/// `injected panic {index}` and answers everything else.
struct PanicSeam {
    responder: Arc<SnmpResponder>,
}

/// A v2c GET request for `oid` (the panic-seam test datagram).
fn v2c_get_request(oid: &Oid) -> Vec<u8> {
    encode_message(&SnmpMessage {
        version: SnmpVersion::V2c,
        community: b"public".to_vec(),
        pdu: Pdu::standard(
            crate::codec::pdu::StandardPduKind::GetRequest,
            1,
            vec![VarBind::new(oid.clone(), SnmpValue::Null)],
        ),
    })
    .expect("request encodes")
}

async fn panic_seam(panic_count: u32) -> PanicSeam {
    let responder = Arc::new(
        SnmpResponder::bind(ResponderConfig::custom(
            "127.0.0.1",
            0,
            Arc::new(CallbackObjectSource::new(
                move |oid: &Oid| {
                    let last = oid.arcs().last().copied().unwrap_or(0);
                    if (100..100 + panic_count).contains(&last) {
                        panic!("injected panic {}", last - 100);
                    }
                    Some(SnmpValue::Integer(7))
                },
                |_oid: &Oid| None,
            )),
        ))
        .await
        .expect("bind test responder"),
    );
    PanicSeam { responder }
}

/// Drives `serve(1)` with `panics` panicking datagrams followed by one
/// healthy request (the only way to terminate the count-bounded serve);
/// returns the joined responder.
async fn serve_after_panics(seam: &PanicSeam, panics: u32) {
    let serve = {
        let responder = Arc::clone(&seam.responder);
        tokio::spawn(async move { responder.serve(1).await })
    };
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind client socket");
    for i in 0..panics {
        let oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 4242, 100 + i]).expect("valid OID");
        client
            .send_to(&v2c_get_request(&oid), seam.responder.local_addr())
            .await
            .expect("send panicking request");
    }
    let safe_oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 4242, 200]).expect("valid OID");
    client
        .send_to(&v2c_get_request(&safe_oid), seam.responder.local_addr())
        .await
        .expect("send healthy request");
    let handled = serve.await.expect("serve task").expect("serve ok");
    assert_eq!(handled, 1, "the healthy request was answered");
}

#[tokio::test]
async fn recent_panics_drains_the_panicking_handlers_payload() {
    // The panic count is paired with *what* panicked: the drained message
    // is the raw payload the handler panicked with (not the prefixed
    // stderr line).
    let seam = panic_seam(1).await;
    serve_after_panics(&seam, 1).await;
    assert_eq!(seam.responder.panic_count(), 1);
    assert_eq!(seam.responder.recent_panics(), vec!["injected panic 0"]);
}

#[tokio::test]
async fn recent_panics_caps_at_thirty_two_and_drops_the_oldest() {
    // 33 distinct panics: the drain keeps the newest 32, the oldest (the
    // very first) is dropped, and each remaining entry pairs one-for-one
    // with a panic_count increment.
    const PANICS: u32 = RECENT_PANICS_CAP as u32 + 1;
    let seam = panic_seam(PANICS).await;
    serve_after_panics(&seam, PANICS).await;
    assert_eq!(seam.responder.panic_count(), u64::from(PANICS));
    let drained = seam.responder.recent_panics();
    assert_eq!(drained.len(), RECENT_PANICS_CAP, "bounded drain");
    assert_eq!(drained[0], "injected panic 1", "the first panic is dropped");
    assert_eq!(
        drained[RECENT_PANICS_CAP - 1],
        format!("injected panic {}", PANICS - 1),
        "the newest panic is retained"
    );
    // Oldest-first ordering: no gaps, no reordering.
    for (index, message) in drained.iter().enumerate() {
        assert_eq!(*message, format!("injected panic {}", index + 1));
    }
}
