//! Runtime tests: dispatcher semantics (in-memory transport) and v1/v2c
//! manager operations (loopback UDP agent).
//!
//! Ported from the reference's `test_dispatcher.py` and `test_manager_operations.py`
//! plus the v1 GETBULK behavior in `test_v1_manager.py` (rewritten against
//! scripted loopback agents instead of injected fake clients).

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::agent::{FakeAgent, object_logic, scripted_logic};
use common::transport::{FakeTransport, reply_for, reply_for_with_id, upcast};
use common::{oid, vb};

use trishul_snmp::codec::message::{SnmpMessage, SnmpVersion, decode_message, encode_message};
use trishul_snmp::codec::pdu::{Pdu, PduKind};
use trishul_snmp::error::{Error, TransportError};

use trishul_snmp::security::SecurityModel;
use trishul_snmp::security::community::CommunityModel;
use trishul_snmp::transport::dispatcher::RequestDispatcher;
use trishul_snmp::transport::udp::UdpTransport;
use trishul_snmp::types::value::SnmpValue;
use trishul_snmp::types::varbind::{ErrorStatus, VarBind};

fn test_security() -> Arc<SecurityModel> {
    Arc::new(SecurityModel::Community(
        CommunityModel::new(b"public".to_vec(), SnmpVersion::V2c).unwrap(),
    ))
}

fn dispatcher(
    transport: Arc<dyn UdpTransport>,
    timeout: Duration,
    retries: u32,
) -> RequestDispatcher {
    RequestDispatcher::new(
        transport,
        test_security(),
        timeout,
        retries,
        common::counter_rng(7),
    )
    .unwrap()
}

fn sys_uptime_varbind() -> Vec<VarBind> {
    vec![vb(&[1, 3, 6, 1, 2, 1, 1, 3, 0], SnmpValue::Null)]
}

fn sys_uptime_reply() -> Vec<VarBind> {
    vec![vb(&[1, 3, 6, 1, 2, 1, 1, 3, 0], SnmpValue::TimeTicks(42))]
}

#[tokio::test(start_paused = true)]
async fn dispatcher_retries_then_succeeds() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new({
        let attempts = Arc::clone(&attempts);
        move |request: &[u8]| {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt == 1 {
                vec![] // first attempt times out
            } else {
                vec![reply_for(request, sys_uptime_reply()).unwrap()]
            }
        }
    });
    let d = dispatcher(upcast(Arc::clone(&transport)), Duration::from_millis(20), 1);
    let pdu = d
        .send_pdu(PduKind::GetRequest, sys_uptime_varbind(), 0, 0)
        .await
        .unwrap();
    assert_eq!(pdu.request_id(), 7);
    assert_eq!(pdu.varbinds().len(), 1);
    assert_eq!(transport.sent_count(), 2);
    assert!(d.issued_request_ids().is_empty(), "id released after send");
}

#[tokio::test]
async fn dispatcher_ignores_unmatched_responses() {
    let transport = FakeTransport::new(move |request: &[u8]| {
        // First a response for an unrelated request id, then the real one.
        let wrong = reply_for_with_id(request, 1, sys_uptime_reply()).unwrap();
        let right = reply_for(request, sys_uptime_reply()).unwrap();
        vec![wrong, right]
    });
    let d = dispatcher(upcast(Arc::clone(&transport)), Duration::from_millis(50), 0);
    let pdu = d
        .send_pdu(PduKind::GetRequest, sys_uptime_varbind(), 0, 0)
        .await
        .unwrap();
    assert_eq!(pdu.request_id(), 7);
    assert!(d.issued_request_ids().is_empty());
}

#[tokio::test]
async fn dispatcher_skips_malformed_datagrams() {
    let transport = FakeTransport::new(move |request: &[u8]| {
        let good = reply_for(request, sys_uptime_reply()).unwrap();
        vec![vec![0xde, 0xad, 0xbe, 0xef], good]
    });
    let d = dispatcher(upcast(Arc::clone(&transport)), Duration::from_millis(50), 0);
    let pdu = d
        .send_pdu(PduKind::GetRequest, sys_uptime_varbind(), 0, 0)
        .await
        .unwrap();
    assert_eq!(pdu.varbinds()[0].value, SnmpValue::TimeTicks(42));
}

#[tokio::test]
async fn dispatcher_raises_protocol_error_for_non_response_pdu() {
    let transport = FakeTransport::new(move |request: &[u8]| {
        let message = decode_message(request).unwrap();
        let pdu = Pdu::standard(
            trishul_snmp::codec::pdu::StandardPduKind::GetRequest,
            message.pdu.request_id(),
            sys_uptime_reply(),
        );
        encode_message(&SnmpMessage {
            version: message.version,
            community: message.community,
            pdu,
        })
        .ok()
        .into_iter()
        .collect()
    });
    let d = dispatcher(upcast(Arc::clone(&transport)), Duration::from_millis(50), 0);
    let err = d
        .send_pdu(PduKind::GetRequest, sys_uptime_varbind(), 0, 0)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Protocol(_)), "got {err:?}");
    assert!(d.issued_request_ids().is_empty());
}

#[tokio::test(start_paused = true)]
async fn dispatcher_raises_after_retry_budget_exhausted() {
    let transport = FakeTransport::new(|_request| vec![]);
    let d = dispatcher(upcast(Arc::clone(&transport)), Duration::from_millis(15), 2);
    let err = d
        .send_pdu(PduKind::GetRequest, sys_uptime_varbind(), 0, 0)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Timeout { attempts: 3 }), "got {err:?}");
    assert!(
        d.issued_request_ids().is_empty(),
        "id released after exhaustion"
    );
}

#[tokio::test(start_paused = true)]
async fn dispatcher_reuses_same_request_id_across_retries() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let transport = FakeTransport::new({
        let attempts = Arc::clone(&attempts);
        move |request: &[u8]| {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt == 1 {
                vec![]
            } else {
                vec![reply_for(request, sys_uptime_reply()).unwrap()]
            }
        }
    });
    let d = dispatcher(upcast(Arc::clone(&transport)), Duration::from_millis(20), 2);
    let _ = d
        .send_pdu(PduKind::GetRequest, sys_uptime_varbind(), 0, 0)
        .await
        .unwrap();
    let datagrams = transport.sent_datagrams();
    assert_eq!(datagrams.len(), 2);
    let first_id = decode_message(&datagrams[0]).unwrap().pdu.request_id();
    let second_id = decode_message(&datagrams[1]).unwrap().pdu.request_id();
    assert_eq!(first_id, second_id, "same id across retries");
}

#[tokio::test(start_paused = true)]
async fn dispatcher_send_failure_releases_request_id() {
    // A transport whose send always fails.
    let transport: Arc<dyn UdpTransport> = Arc::new(TransportSendFail);
    let d = dispatcher(Arc::clone(&transport), Duration::from_millis(20), 1);
    let err = d
        .send_pdu(PduKind::GetRequest, sys_uptime_varbind(), 0, 0)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "got {err:?}");
    assert!(
        d.issued_request_ids().is_empty(),
        "id released after send failure"
    );
}

struct TransportSendFail;

impl UdpTransport for TransportSendFail {
    fn open(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TransportError>> + Send + '_>>
    {
        Box::pin(async { Ok(()) })
    }
    fn close(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TransportError>> + Send + '_>>
    {
        Box::pin(async { Ok(()) })
    }
    fn send(
        &self,
        _data: &[u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TransportError>> + Send + '_>>
    {
        Box::pin(async {
            Err(TransportError::Io(Arc::new(std::io::Error::other(
                "send failed",
            ))))
        })
    }
    fn receive(
        &self,
        timeout: Duration,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<u8>, TransportError>> + Send + '_>,
    > {
        Box::pin(async move {
            tokio::time::sleep(timeout).await;
            Err(TransportError::Timeout)
        })
    }
}

#[tokio::test]
async fn dispatcher_wrong_community_response_is_skipped() {
    let transport = FakeTransport::new(move |request: &[u8]| {
        // Reply with a different community: not for us, then the real reply.
        let message = decode_message(request).unwrap();
        let wrong = encode_message(&SnmpMessage {
            version: message.version,
            community: b"private".to_vec(),
            pdu: Pdu::response(message.pdu.request_id(), 0, 0, sys_uptime_reply()),
        })
        .unwrap();
        let right = reply_for(request, sys_uptime_reply()).unwrap();
        vec![wrong, right]
    });
    let d = dispatcher(upcast(Arc::clone(&transport)), Duration::from_millis(50), 0);
    let pdu = d
        .send_pdu(PduKind::GetRequest, sys_uptime_varbind(), 0, 0)
        .await
        .unwrap();
    assert_eq!(pdu.varbinds()[0].value, SnmpValue::TimeTicks(42));
}

#[tokio::test]
async fn dispatcher_send_prepared_request_releases_id_on_cancellation() {
    // Port of test_dispatcher.py:test_dispatcher_send_prepared_request_releases_id_on_cancellation:
    // dropping the future mid-exchange must not leak the reserved id.
    let transport = FakeTransport::new(|_request| vec![]);
    let d = Arc::new(dispatcher(
        upcast(Arc::clone(&transport)),
        Duration::from_secs(60),
        1,
    ));
    let request = d
        .prepare_request(PduKind::GetRequest, sys_uptime_varbind(), 0, 0)
        .unwrap();
    let request_id = request.request_id;
    assert_eq!(d.issued_request_ids(), vec![request_id]);

    let handle = tokio::spawn({
        let d = Arc::clone(&d);
        async move {
            let _ = d.send_prepared_request(request).await;
        }
    });
    // Wait until the request was sent, then cancel while it waits forever.
    transport.wait_for_sent(1).await;
    assert!(transport.sent_count() >= 1, "request must have been sent");
    handle.abort();
    let _ = handle.await;

    // The IdGuard released the id despite the cancellation.
    assert!(
        d.issued_request_ids().is_empty(),
        "no leaked request ids after cancellation"
    );
}

#[tokio::test]
async fn prepare_request_reserves_and_release_frees() {
    let d = dispatcher(FakeTransport::new(|_| vec![]), Duration::from_millis(20), 1);
    let request = d
        .prepare_request(PduKind::GetRequest, sys_uptime_varbind(), 0, 0)
        .unwrap();
    assert_eq!(request.request_id, 7);
    assert_eq!(d.issued_request_ids(), vec![7]);
    d.release_request(request.request_id);
    assert!(d.issued_request_ids().is_empty());
}

// ───────────────────────────── manager operations ─────────────────────────────

const SYS_UPTIME: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];

#[tokio::test]
async fn v2c_get_roundtrip() {
    let objects = vec![(oid(&SYS_UPTIME), SnmpValue::TimeTicks(12345))];
    let (agent, port) = FakeAgent::spawn(object_logic(objects, false)).await;
    let manager = common::test_v2c_manager(port).await;
    let response = manager.get(vec!["1.3.6.1.2.1.1.3.0"]).await.unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    assert_ne!(response.request_id, 0);
    assert_eq!(response.varbinds.len(), 1);
    assert_eq!(response.varbinds[0].value, SnmpValue::TimeTicks(12345));
    agent.stop();
}

#[tokio::test]
async fn v1_get_roundtrip() {
    let objects = vec![(
        oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
        SnmpValue::OctetString(b"v1 agent".to_vec()),
    )];
    let (agent, port) = FakeAgent::spawn(object_logic(objects, true)).await;
    let manager = common::test_v1_manager(port).await;
    let response = manager.get(vec!["1.3.6.1.2.1.1.1.0"]).await.unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    assert_eq!(
        response.varbinds[0].value,
        SnmpValue::OctetString(b"v1 agent".to_vec())
    );
    agent.stop();
}

#[tokio::test]
async fn v2c_get_next_roundtrip() {
    let objects = vec![
        (
            oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
            SnmpValue::OctetString(b"descr".to_vec()),
        ),
        (oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]), SnmpValue::TimeTicks(1)),
    ];
    let (agent, port) = FakeAgent::spawn(object_logic(objects, false)).await;
    let manager = common::test_v2c_manager(port).await;
    let response = manager.get_next(vec!["1.3.6.1.2.1.1.1.0"]).await.unwrap();
    assert_eq!(response.varbinds[0].oid, oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]));
    assert_eq!(response.varbinds[0].value, SnmpValue::TimeTicks(1));
    agent.stop();
}

#[tokio::test]
async fn v2c_get_bulk_sends_max_repetitions_and_returns_rows() {
    // GETBULK from sysUpTime.0 lands on the only table object after it.
    let objects = vec![(oid(&[1, 3, 6, 1, 2, 1, 2, 1, 0]), SnmpValue::Integer(2))];
    let (agent, port) = FakeAgent::spawn(object_logic(objects, false)).await;
    let manager = common::test_v2c_manager(port).await;
    let response = manager
        .get_bulk(vec!["1.3.6.1.2.1.1.3.0"], 0, 5)
        .await
        .unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    assert_eq!(response.varbinds[0].value, SnmpValue::Integer(2));
    assert_eq!(agent.requested_max_repetitions(), vec![5]);
    assert_eq!(agent.requested_kinds(), vec![PduKind::GetBulkRequest]);
    agent.stop();
}

#[tokio::test]
async fn v1_get_bulk_treats_no_such_name_as_end_of_mib_walk() {
    // Port of test_v1_manager.py:388: the noSuchName agent walks four rows
    // then an EndOfMibView slot marks the exhausted column.
    let objects = vec![
        (
            oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]),
            SnmpValue::TimeTicks(12345),
        ),
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 1]),
            SnmpValue::OctetString(b"1".to_vec()),
        ),
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 2]),
            SnmpValue::OctetString(b"2".to_vec()),
        ),
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1]),
            SnmpValue::OctetString(b"eth0".to_vec()),
        ),
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2]),
            SnmpValue::OctetString(b"eth1".to_vec()),
        ),
    ];
    let (agent, port) = FakeAgent::spawn(object_logic(objects, true)).await;
    let manager = common::test_v1_manager(port).await;
    let response = manager
        .get_bulk(vec!["1.3.6.1.2.1.2.2"], 0, 10)
        .await
        .unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    assert_eq!(response.error_index, 0);
    let slots: Vec<(String, bool)> = response
        .varbinds
        .iter()
        .map(|v| (v.oid.display(), v.value == SnmpValue::EndOfMibView))
        .collect();
    assert_eq!(
        slots,
        vec![
            ("1.3.6.1.2.1.2.2.1.1.1".to_string(), false),
            ("1.3.6.1.2.1.2.2.1.1.2".to_string(), false),
            ("1.3.6.1.2.1.2.2.1.2.1".to_string(), false),
            ("1.3.6.1.2.1.2.2.1.2.2".to_string(), false),
            ("1.3.6.1.2.1.2.2.1.2.2".to_string(), true),
        ]
    );
    assert_eq!(agent.request_count(), 5);
    // Every request went out as GETNEXT.
    assert!(
        agent
            .requested_kinds()
            .iter()
            .all(|kind| *kind == PduKind::GetNextRequest)
    );
    agent.stop();
}

#[tokio::test]
async fn v1_get_bulk_ends_columns_on_no_such_name() {
    let objects = vec![
        (
            oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
            SnmpValue::OctetString(b"a".to_vec()),
        ),
        (oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]), SnmpValue::TimeTicks(1)),
        (
            oid(&[1, 3, 6, 1, 2, 1, 1, 5, 0]),
            SnmpValue::OctetString(b"n".to_vec()),
        ),
    ];
    let (agent, port) = FakeAgent::spawn(object_logic(objects, true)).await;
    let manager = common::test_v1_manager(port).await;
    let response = manager
        .get_bulk(vec!["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.6.0"], 0, 10)
        .await
        .unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    // The exhausted column contributes an EndOfMibView slot.
    assert!(
        response
            .varbinds
            .iter()
            .any(|v| v.value == SnmpValue::EndOfMibView)
    );
    agent.stop();
}

#[tokio::test]
async fn v1_get_bulk_non_repeaters() {
    // Port of test_v1_manager.py:437: a non_repeaters=1 split sends one
    // GETNEXT for the non-repeater column, then the repeater column.
    let objects = vec![
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1]),
            SnmpValue::OctetString(b"eth0".to_vec()),
        ),
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2]),
            SnmpValue::OctetString(b"eth1".to_vec()),
        ),
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 1]),
            SnmpValue::OctetString(b"1".to_vec()),
        ),
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 2]),
            SnmpValue::OctetString(b"2".to_vec()),
        ),
    ];
    let (agent, port) = FakeAgent::spawn(object_logic(objects, true)).await;
    let manager = common::test_v1_manager(port).await;
    let response = manager
        .get_bulk(vec!["1.3.6.1.2.1.2.2.1.2.1", "1.3.6.1.2.1.2.2.1.1.1"], 1, 2)
        .await
        .unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    let oids: Vec<String> = response.varbinds.iter().map(|v| v.oid.display()).collect();
    assert_eq!(
        oids,
        vec![
            "1.3.6.1.2.1.2.2.1.2.2".to_string(), // single successor of ifDescr.1
            "1.3.6.1.2.1.2.2.1.1.2".to_string(), // successor of ifIndex.1
            "1.3.6.1.2.1.2.2.1.2.1".to_string(), // successor of ifIndex.2
        ]
    );
    assert_eq!(agent.request_count(), 3);
    agent.stop();
}

#[tokio::test]
async fn v1_get_bulk_interleaves_repeaters_repetition_major() {
    // Port of test_v1_manager.py:577: two repeater columns interleave in
    // repetition-major order [x1, y1, x2, y2] — the headline V1 GETBULK quirk.
    let objects = vec![
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 1]),
            SnmpValue::OctetString(b"1".to_vec()),
        ),
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 2]),
            SnmpValue::OctetString(b"2".to_vec()),
        ),
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1]),
            SnmpValue::OctetString(b"eth0".to_vec()),
        ),
        (
            oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2]),
            SnmpValue::OctetString(b"eth1".to_vec()),
        ),
    ];
    let (agent, port) = FakeAgent::spawn(object_logic(objects, true)).await;
    let manager = common::test_v1_manager(port).await;
    let response = manager
        .get_bulk(vec!["1.3.6.1.2.1.2.2.1.1.2", "1.3.6.1.2.1.2.2.1.1.1"], 0, 2)
        .await
        .unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    let oids: Vec<String> = response.varbinds.iter().map(|v| v.oid.display()).collect();
    assert_eq!(
        oids,
        vec![
            "1.3.6.1.2.1.2.2.1.2.1".to_string(), // ifDescr.1: successor of ifIndex.2 (x1)
            "1.3.6.1.2.1.2.2.1.1.2".to_string(), // ifIndex.2: successor of ifIndex.1 (y1)
            "1.3.6.1.2.1.2.2.1.2.2".to_string(), // ifDescr.2: successor of ifDescr.1 (x2)
            "1.3.6.1.2.1.2.2.1.2.1".to_string(), // ifDescr.1: successor of ifIndex.2 (y2)
        ]
    );
    assert_eq!(agent.request_count(), 4);
    assert!(
        agent
            .requested_kinds()
            .iter()
            .all(|kind| *kind == PduKind::GetNextRequest)
    );
    agent.stop();
}

#[tokio::test]
async fn v1_get_bulk_error_response_carries_status_and_collected() {
    let script = vec![(
        oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]),
        vec![vb(&[1, 3, 6, 1, 2, 1, 1, 3, 0], SnmpValue::TimeTicks(1))],
    )];
    let errors = std::collections::HashMap::from([(oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]), (5, 1))]);
    let (agent, port) =
        FakeAgent::spawn(scripted_logic(script.into_iter().collect(), errors, false)).await;
    let manager = common::test_v1_manager(port).await;
    let response = manager
        .get_bulk(vec!["1.3.6.1.2.1.1.3.0"], 0, 5)
        .await
        .unwrap();
    assert_eq!(response.error_status, ErrorStatus::GenErr);
    assert_eq!(response.error_index, 1);
    agent.stop();
}

#[tokio::test]
async fn get_rejects_symbolic_target_without_bundle() {
    let (agent, port) = FakeAgent::spawn(scripted_logic(
        Default::default(),
        Default::default(),
        false,
    ))
    .await;
    let manager = common::test_v2c_manager(port).await;
    let err = manager.get(vec!["IF-MIB::ifDescr.1"]).await.unwrap_err();
    assert!(err.to_string().contains("requires a loaded bundle"));
    agent.stop();
}

#[tokio::test]
async fn get_rejects_unrecognized_target() {
    let (agent, port) = FakeAgent::spawn(scripted_logic(
        Default::default(),
        Default::default(),
        false,
    ))
    .await;
    let manager = common::test_v2c_manager(port).await;
    let err = manager.get(vec!["not-an-oid"]).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("Unrecognized target format: not-an-oid")
    );
    agent.stop();
}

#[tokio::test]
async fn get_rejects_empty_targets() {
    let (agent, port) = FakeAgent::spawn(scripted_logic(
        Default::default(),
        Default::default(),
        false,
    ))
    .await;
    let manager = common::test_v2c_manager(port).await;
    let err = manager.get(Vec::<&str>::new()).await.unwrap_err();
    assert!(err.to_string().contains("At least one target is required"));
    agent.stop();
}

#[tokio::test]
async fn v2c_manager_wrong_community_times_out() {
    let (agent, port) = FakeAgent::spawn(scripted_logic(
        Default::default(),
        Default::default(),
        false,
    ))
    .await;
    let manager = common::test_v2c_manager_with(port, "wrong", Duration::from_millis(300), 0).await;
    let err = manager.get(vec!["1.3.6.1.2.1.1.3.0"]).await.unwrap_err();
    assert!(matches!(err, Error::Timeout { attempts: 1 }), "got {err:?}");
    agent.stop();
}

#[tokio::test]
async fn manager_walk_uses_getnext_for_v1() {
    let objects = vec![
        (
            oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
            SnmpValue::OctetString(b"a".to_vec()),
        ),
        (oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]), SnmpValue::TimeTicks(1)),
    ];
    let (agent, port) = FakeAgent::spawn(object_logic(objects, true)).await;
    let manager = common::test_v1_manager(port).await;
    let results = manager
        .walk(
            "1.3.6.1.2.1.1",
            trishul_snmp::manager::walk::WalkOptions::default(),
        )
        .await
        .unwrap();
    assert!(!results.is_empty());
    assert!(
        agent
            .requested_kinds()
            .iter()
            .all(|kind| *kind == PduKind::GetNextRequest)
    );
    agent.stop();
}

#[tokio::test]
async fn bulkwalk_uses_getbulk_with_max_repetitions() {
    let objects = vec![
        (
            oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
            SnmpValue::OctetString(b"a".to_vec()),
        ),
        (oid(&[1, 3, 6, 1, 2, 1, 1, 3, 0]), SnmpValue::TimeTicks(1)),
    ];
    let (agent, port) = FakeAgent::spawn(object_logic(objects, false)).await;
    let manager = common::test_v2c_manager(port).await;
    let results = manager
        .walk(
            "1.3.6.1.2.1.1",
            trishul_snmp::manager::walk::WalkOptions {
                bulk: true,
                max_repetitions: 7,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(results.len(), 2);
    assert!(
        agent
            .requested_kinds()
            .iter()
            .all(|kind| *kind == PduKind::GetBulkRequest)
    );
    assert!(agent.requested_max_repetitions().iter().all(|n| *n == 7));
    agent.stop();
}

#[test]
fn response_error_status_rejects_unknown_values() {
    let err = trishul_snmp::codec::pdu::response_error_status(999).unwrap_err();
    assert!(
        err.to_string()
            .contains("Unsupported SNMP error-status value 999")
    );
}

#[tokio::test]
async fn v2c_get_ipv6_loopback_roundtrip() {
    let objects = vec![(oid(&SYS_UPTIME), SnmpValue::TimeTicks(54321))];
    let Ok((agent, port)) = FakeAgent::spawn_configured(
        common::agent::multi_object_logic(objects, false),
        common::agent::FakeAgentConfig {
            host: "::1".to_string(),
            ..Default::default()
        },
    )
    .await
    else {
        return; // IPv6 loopback disabled in kernel
    };
    let manager = trishul_snmp::manager::Manager::connect_v2c(
        trishul_snmp::security::community::CommunityConfig {
            host: "::1".to_string(),
            port,
            community: "public".to_string(),
            timeout: Duration::from_secs(1),
            retries: 0,
            retry_policy: Default::default(),
            rng: Arc::new(trishul_snmp::time::SystemRng),
        },
    )
    .await
    .unwrap();
    let response = manager.get(vec!["1.3.6.1.2.1.1.3.0"]).await.unwrap();
    assert_eq!(response.error_status, ErrorStatus::NoError);
    assert_eq!(response.varbinds[0].value, SnmpValue::TimeTicks(54321));
    agent.stop();
}

#[tokio::test]
async fn manager_connect_v2c_shared_multiplexes_two_agents_over_one_socket() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use trishul_snmp::{Manager, SharedUdpTransport, V2cConfig};

    let (agent_a, port_a) = FakeAgent::spawn_configured(
        common::agent::multi_object_logic(
            vec![(oid(&SYS_UPTIME), SnmpValue::TimeTicks(1111))],
            false,
        ),
        common::agent::FakeAgentConfig::default(),
    )
    .await
    .unwrap();
    let (agent_b, port_b) = FakeAgent::spawn_configured(
        common::agent::multi_object_logic(
            vec![(oid(&SYS_UPTIME), SnmpValue::TimeTicks(2222))],
            false,
        ),
        common::agent::FakeAgentConfig::default(),
    )
    .await
    .unwrap();

    let shared = SharedUdpTransport::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();

    let mgr_a = Manager::connect_v2c_shared(
        V2cConfig::new("127.0.0.1", "public")
            .with_port(port_a)
            .with_timeout(Duration::from_secs(1))
            .with_retries(0),
        &shared,
    )
    .await
    .unwrap();
    let mgr_b = Manager::connect_v2c_shared(
        V2cConfig::new("127.0.0.1", "public")
            .with_port(port_b)
            .with_timeout(Duration::from_secs(1))
            .with_retries(0),
        &shared,
    )
    .await
    .unwrap();

    let (resp_a, resp_b) = tokio::join!(
        mgr_a.get(["1.3.6.1.2.1.1.3.0"]),
        mgr_b.get(["1.3.6.1.2.1.1.3.0"])
    );
    assert_eq!(
        resp_a.unwrap().varbinds[0].value,
        SnmpValue::TimeTicks(1111)
    );
    assert_eq!(
        resp_b.unwrap().varbinds[0].value,
        SnmpValue::TimeTicks(2222)
    );

    shared.close().await;
    agent_a.stop();
    agent_b.stop();
}

#[tokio::test]
async fn retry_policy_backoff_delays_between_timed_out_attempts() {
    use std::time::Instant;
    use trishul_snmp::{Error, Manager, RetryPolicy, V2cConfig};

    let (agent, port) = common::agent::silent_agent().await;
    let mgr = Manager::connect_v2c(
        V2cConfig::new("127.0.0.1", "public")
            .with_port(port)
            .with_timeout(Duration::from_millis(20))
            .with_retries(2)
            .with_retry_policy(RetryPolicy::fixed(Duration::from_millis(35))),
    )
    .await
    .unwrap();

    let start = Instant::now();
    let err = mgr.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap_err();
    let elapsed = start.elapsed();
    assert!(matches!(err, Error::Timeout { attempts: 3 }));
    // 3 * 20ms timeout + 2 * 35ms backoff = 130ms nominal; allow generous lower bound.
    assert!(
        elapsed >= Duration::from_millis(110),
        "expected backoff delay in elapsed time, got {elapsed:?}"
    );
    agent.stop();
}

async fn spawn_raw_v2c_agent<F>(handler: F) -> (tokio::task::JoinHandle<()>, u16)
where
    F: Fn(&Pdu) -> Pdu + Send + Sync + 'static,
{
    use tokio::net::UdpSocket;
    use trishul_snmp::codec::message::{SnmpMessage, decode_message, encode_message};

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let Ok(msg) = decode_message(&buf[..n]) else {
                continue;
            };
            let reply_pdu = handler(&msg.pdu);
            let reply_msg = SnmpMessage {
                version: msg.version,
                community: msg.community,
                pdu: reply_pdu,
            };
            if let Ok(encoded) = encode_message(&reply_msg) {
                let _ = sock.send_to(&encoded, peer).await;
            }
        }
    });
    (handle, port)
}

#[tokio::test]
async fn get_and_get_next_automatically_split_batches_on_too_big() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use trishul_snmp::{Oid, oid};

    let oids = [
        oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
        oid!(1, 3, 6, 1, 2, 1, 1, 2, 0),
        oid!(1, 3, 6, 1, 2, 1, 1, 3, 0),
        oid!(1, 3, 6, 1, 2, 1, 1, 4, 0),
        oid!(1, 3, 6, 1, 2, 1, 1, 5, 0),
    ];
    let requests_seen = Arc::new(AtomicUsize::new(0));
    let seen_clone = Arc::clone(&requests_seen);

    let (agent, port) = spawn_raw_v2c_agent(move |req: &Pdu| {
        seen_clone.fetch_add(1, Ordering::SeqCst);
        let vbs = req.varbinds();
        // Simulate an agent that rejects any batch with > 2 varbinds as TooBig.
        if vbs.len() > 2 {
            return Pdu::response(req.request_id(), ErrorStatus::TooBig.as_raw(), 0, vec![]);
        }
        let reply_vbs: Vec<VarBind> = vbs
            .iter()
            .map(|vb| {
                let last_arc = vb.oid.arcs()[vb.oid.arcs().len() - 2];
                match req.kind() {
                    PduKind::GetRequest => {
                        VarBind::new(vb.oid.clone(), SnmpValue::Integer(last_arc as i32))
                    }
                    PduKind::GetNextRequest => {
                        let next_oid =
                            Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, last_arc + 10, 0]).unwrap();
                        VarBind::new(next_oid, SnmpValue::Integer((last_arc + 10) as i32))
                    }
                    _ => VarBind::new(vb.oid.clone(), SnmpValue::Null),
                }
            })
            .collect();
        Pdu::response(req.request_id(), 0, 0, reply_vbs)
    })
    .await;

    let mgr = common::test_v2c_manager(port).await;

    // GET 5 OIDs -> splits recursively until chunks <= 2, stitched in original order.
    let resp = mgr.get(oids.iter().cloned()).await.unwrap();
    assert_eq!(resp.error_status, ErrorStatus::NoError);
    assert_eq!(resp.varbinds.len(), 5);
    for (idx, vb) in resp.varbinds.iter().enumerate() {
        assert_eq!(vb.oid, oids[idx]);
        assert_eq!(vb.value, SnmpValue::Integer((idx + 1) as i32));
    }
    assert!(
        requests_seen.load(Ordering::SeqCst) >= 4,
        "expected recursive batch splitting"
    );

    // GETNEXT 5 OIDs -> also splits recursively and preserves order.
    let next_resp = mgr.get_next(oids.iter().cloned()).await.unwrap();
    assert_eq!(next_resp.error_status, ErrorStatus::NoError);
    assert_eq!(next_resp.varbinds.len(), 5);
    for (idx, vb) in next_resp.varbinds.iter().enumerate() {
        assert_eq!(vb.value, SnmpValue::Integer((idx + 11) as i32));
    }

    agent.abort();
}

#[tokio::test]
async fn single_oid_too_big_propagates_without_infinite_splitting() {
    use trishul_snmp::oid;

    let (agent, port) = spawn_raw_v2c_agent(|req: &Pdu| {
        Pdu::response(req.request_id(), ErrorStatus::TooBig.as_raw(), 0, vec![])
    })
    .await;

    let mgr = common::test_v2c_manager(port).await;
    let resp = mgr.get([oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)]).await.unwrap();
    assert_eq!(resp.error_status, ErrorStatus::TooBig);
    agent.abort();
}

#[tokio::test]
async fn walk_strict_vs_allow_non_increasing_and_cycle_detection() {
    use trishul_snmp::{Oid, WalkOptions, oid};

    // Buggy agent that returns OIDs out-of-order and then loops back into a cycle:
    // root (.1) -> .1.3 -> .1.2 (non-increasing!) -> .1.5 -> .1.3 (cycle!)
    let root = oid!(1, 3, 6, 1, 4, 1, 99999, 1);
    let o3 = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 3);
    let o2 = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 2);
    let o5 = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 5);

    let (agent, port) = spawn_raw_v2c_agent({
        let root = root.clone();
        let o3 = o3.clone();
        let o2 = o2.clone();
        let o5 = o5.clone();
        move |req: &Pdu| {
            let cur = &req.varbinds()[0].oid;
            let next_vb = if *cur == root {
                VarBind::new(o3.clone(), SnmpValue::Integer(3))
            } else if *cur == o3 {
                VarBind::new(o2.clone(), SnmpValue::Integer(2))
            } else if *cur == o2 {
                VarBind::new(o5.clone(), SnmpValue::Integer(5))
            } else {
                // Cycle back to o3!
                VarBind::new(o3.clone(), SnmpValue::Integer(3))
            };
            Pdu::response(req.request_id(), 0, 0, vec![next_vb])
        }
    })
    .await;

    let mgr = common::test_v2c_manager(port).await;

    // Strict mode (default): stops as soon as .1.2 < .1.3.
    let strict_rows = mgr
        .walk(root.clone(), WalkOptions::default().with_bulk(false))
        .await
        .unwrap();
    assert_eq!(strict_rows.len(), 1);
    assert_eq!(strict_rows[0].oid, o3);

    // Non-increasing mode: collects .1.3, .1.2, .1.5, then breaks cleanly when .1.3 repeats.
    let tolerant_rows = mgr
        .walk(
            root.clone(),
            WalkOptions::default()
                .with_bulk(false)
                .with_allow_non_increasing(true),
        )
        .await
        .unwrap();
    let got_oids: Vec<Oid> = tolerant_rows.into_iter().map(|vb| vb.oid).collect();
    assert_eq!(got_oids, vec![o3, o2, o5]);

    agent.abort();
}

#[tokio::test]
async fn get_one_validates_response_shape() {
    use trishul_snmp::{Error, oid};

    let target = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);

    // 1. Valid single varbind succeeds.
    let (agent_ok, port_ok) = spawn_raw_v2c_agent(|req: &Pdu| {
        Pdu::response(
            req.request_id(),
            0,
            0,
            vec![VarBind::new(
                req.varbinds()[0].oid.clone(),
                SnmpValue::Integer(7),
            )],
        )
    })
    .await;
    let mgr_ok = common::test_v2c_manager(port_ok).await;
    let vb = mgr_ok.get_one(target.clone()).await.unwrap();
    assert_eq!(vb.value, SnmpValue::Integer(7));
    agent_ok.abort();

    // 2. Empty response fails with Protocol error.
    let (agent_empty, port_empty) =
        spawn_raw_v2c_agent(|req: &Pdu| Pdu::response(req.request_id(), 0, 0, vec![])).await;
    let mgr_empty = common::test_v2c_manager(port_empty).await;
    let err = mgr_empty.get_one(target.clone()).await.unwrap_err();
    assert!(
        matches!(err, Error::Protocol(ref p) if p.to_string().contains("no varbinds")),
        "expected empty varbinds protocol error, got {err:?}"
    );
    agent_empty.abort();

    // 3. Multiple varbinds fails with Protocol error.
    let (agent_multi, port_multi) = spawn_raw_v2c_agent(|req: &Pdu| {
        let oid0 = req.varbinds()[0].oid.clone();
        Pdu::response(
            req.request_id(),
            0,
            0,
            vec![
                VarBind::new(oid0.clone(), SnmpValue::Integer(1)),
                VarBind::new(oid0, SnmpValue::Integer(2)),
            ],
        )
    })
    .await;
    let mgr_multi = common::test_v2c_manager(port_multi).await;
    let err = mgr_multi.get_one(target).await.unwrap_err();
    assert!(
        matches!(err, Error::Protocol(ref p) if p.to_string().contains("expected exactly 1")),
        "expected multi-varbind protocol error, got {err:?}"
    );
    agent_multi.abort();
}
