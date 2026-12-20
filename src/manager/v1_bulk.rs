//! V1 GETBULK→GETNEXT downgrade

use crate::error::Error;
use crate::manager::Manager;
use crate::target::IntoTarget;
use crate::types::value::SnmpValue;
use crate::types::varbind::{ErrorStatus, Response, VarBind};

/// Implements GETBULK semantics for v1 managers by downgrading to repeated
/// GETNEXT requests.
pub(crate) async fn v1_get_bulk(
    manager: &Manager,
    targets: impl IntoIterator<Item = impl IntoTarget>,
    non_repeaters: u32,
    max_repetitions: u32,
) -> Result<Response, Error> {
    let mut parsed = Vec::new();
    for t in targets {
        parsed.push(t.try_into_target()?);
    }
    let oids = manager.session.resolve_targets(&parsed)?;
    let split = (non_repeaters as usize).min(oids.len());

    let mut collected: Vec<VarBind> = Vec::new();
    let mut last_request_id: i32 = 0;

    // Non-repeater columns: single GETNEXT each.
    for (idx, oid) in oids[..split].iter().enumerate() {
        let response = manager.get_oid(oid, None).await?;
        last_request_id = response.request_id;
        match response.error_status {
            ErrorStatus::NoError => {
                if let Some(varbind) = response.varbinds.into_iter().next() {
                    collected.push(varbind);
                } else {
                    collected.push(VarBind::new(oid.clone(), SnmpValue::EndOfMibView));
                }
            }
            ErrorStatus::NoSuchName => {
                collected.push(VarBind::new(oid.clone(), SnmpValue::EndOfMibView));
            }
            status => {
                return Ok(error_response(
                    last_request_id,
                    status,
                    u32::try_from(idx + 1).unwrap_or(u32::MAX),
                    collected,
                ));
            }
        }
    }

    // Repeater columns: repetition-major interleaved GETNEXTs.
    let mut current: Vec<Option<crate::types::oid::Oid>> =
        oids[split..].iter().cloned().map(Some).collect();
    for _round in 0..max_repetitions {
        if current.iter().all(Option::is_none) {
            break;
        }
        for (col_idx, column) in current.iter_mut().enumerate() {
            let Some(oid) = column.as_ref() else {
                continue;
            };
            let response = manager.get_oid(oid, None).await?;
            last_request_id = response.request_id;
            match response.error_status {
                ErrorStatus::NoError => {
                    if let Some(varbind) = response.varbinds.into_iter().next() {
                        if varbind.value == SnmpValue::EndOfMibView {
                            *column = None;
                        } else {
                            *column = Some(varbind.oid.clone());
                        }
                        collected.push(varbind);
                    } else {
                        collected.push(VarBind::new(oid.clone(), SnmpValue::EndOfMibView));
                        *column = None;
                    }
                }
                ErrorStatus::NoSuchName => {
                    collected.push(VarBind::new(oid.clone(), SnmpValue::EndOfMibView));
                    *column = None;
                }
                status => {
                    return Ok(error_response(
                        last_request_id,
                        status,
                        u32::try_from(split + col_idx + 1).unwrap_or(u32::MAX),
                        collected,
                    ));
                }
            }
        }
    }

    Ok(Response {
        request_id: last_request_id,
        error_status: ErrorStatus::NoError,
        error_index: 0,
        varbinds: collected,
    })
}

fn error_response(
    request_id: i32,
    status: ErrorStatus,
    index: u32,
    collected: Vec<VarBind>,
) -> Response {
    Response {
        request_id,
        error_status: status,
        error_index: index,
        varbinds: collected,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::*;
    use crate::codec::message::{SnmpMessage, SnmpVersion, decode_message, encode_message};
    use crate::codec::pdu::{Pdu, PduKind};
    use crate::error::TransportError;
    use crate::security::SecurityModel;
    use crate::security::community::CommunityModel;
    use crate::session::SnmpSession;
    use crate::time::FastRng;
    use crate::transport::dispatcher::RequestDispatcher;
    use crate::transport::udp::UdpTransport;
    use crate::types::oid::Oid;

    type ReplyHandler = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

    struct ScriptTransport {
        handler: ReplyHandler,
        queued: Mutex<VecDeque<Vec<u8>>>,
    }

    impl ScriptTransport {
        fn new(handler: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Arc<Self> {
            Arc::new(Self {
                handler: Box::new(handler),
                queued: Mutex::new(VecDeque::new()),
            })
        }
    }

    impl UdpTransport for ScriptTransport {
        fn open(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
        fn close(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
        fn send(
            &self,
            data: &[u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
            let reply = (self.handler)(data);
            self.queued.lock().unwrap().push_back(reply);
            Box::pin(async { Ok(()) })
        }
        fn receive(
            &self,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + '_>> {
            let next = self.queued.lock().unwrap().pop_front();
            Box::pin(async move { next.ok_or(TransportError::Timeout) })
        }
    }

    fn v1_manager(transport: Arc<ScriptTransport>) -> Manager {
        let security = Arc::new(SecurityModel::Community(
            CommunityModel::new(b"public".to_vec(), SnmpVersion::V1).unwrap(),
        ));
        let client: Arc<dyn UdpTransport> = transport;
        let dispatcher = RequestDispatcher::new(
            Arc::clone(&client),
            Arc::clone(&security),
            Duration::from_millis(50),
            0,
            Arc::new(FastRng),
        )
        .unwrap();
        let session = SnmpSession::from_parts(
            security,
            client,
            dispatcher,
            #[cfg(feature = "mib")]
            None,
        );
        Manager::from_session(session, SnmpVersion::V1)
    }

    #[tokio::test]
    async fn v1_get_bulk_handles_non_repeaters_and_no_such_name() {
        let transport = ScriptTransport::new(|req| {
            let msg = decode_message(req).unwrap();
            assert_eq!(msg.pdu.kind(), PduKind::GetNextRequest);
            let req_oid = &msg.pdu.varbinds()[0].oid;
            let (status, vb) = if req_oid.display() == "1.3.6.1.2.1.1.1" {
                (
                    0,
                    VarBind::new(
                        Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap(),
                        SnmpValue::Integer(1),
                    ),
                )
            } else {
                (2, VarBind::new(req_oid.clone(), SnmpValue::Null))
            };
            encode_message(&SnmpMessage {
                version: SnmpVersion::V1,
                community: b"public".to_vec(),
                pdu: Pdu::response(
                    msg.pdu.request_id(),
                    status,
                    if status == 0 { 0 } else { 1 },
                    vec![vb],
                ),
            })
            .unwrap()
        });
        let mgr = v1_manager(transport);
        let resp = v1_get_bulk(&mgr, ["1.3.6.1.2.1.1.1", "1.3.6.1.2.1.9.9"], 1, 2)
            .await
            .unwrap();
        assert_eq!(resp.error_status, ErrorStatus::NoError);
        assert_eq!(resp.varbinds.len(), 2);
        assert_eq!(resp.varbinds[0].value, SnmpValue::Integer(1));
        assert_eq!(resp.varbinds[1].value, SnmpValue::EndOfMibView);
    }

    #[tokio::test]
    async fn v1_get_bulk_surfaces_non_no_such_name_error_with_collected() {
        let transport = ScriptTransport::new(|req| {
            let msg = decode_message(req).unwrap();
            let req_oid = &msg.pdu.varbinds()[0].oid;
            let (status, idx, vb) = if req_oid.display() == "1.3.6.1.2.1.1.1" {
                (
                    0,
                    0,
                    VarBind::new(
                        Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap(),
                        SnmpValue::Integer(1),
                    ),
                )
            } else {
                (5, 1, VarBind::new(req_oid.clone(), SnmpValue::Null))
            };
            encode_message(&SnmpMessage {
                version: SnmpVersion::V1,
                community: b"public".to_vec(),
                pdu: Pdu::response(msg.pdu.request_id(), status, idx, vec![vb]),
            })
            .unwrap()
        });
        let mgr = v1_manager(transport);
        let resp = v1_get_bulk(&mgr, ["1.3.6.1.2.1.1.1", "1.3.6.1.2.1.1.2"], 1, 2)
            .await
            .unwrap();
        assert_eq!(resp.error_status, ErrorStatus::GenErr);
        assert_eq!(resp.error_index, 2);
        assert_eq!(resp.varbinds.len(), 1);
    }

    #[tokio::test]
    async fn v1_get_bulk_preserves_empty_non_repeater_response() {
        let transport = ScriptTransport::new(|req| {
            let msg = decode_message(req).unwrap();
            encode_message(&SnmpMessage {
                version: SnmpVersion::V1,
                community: b"public".to_vec(),
                pdu: Pdu::response(msg.pdu.request_id(), 0, 0, Vec::new()),
            })
            .unwrap()
        });
        let mgr = v1_manager(transport);
        let resp = v1_get_bulk(&mgr, ["1.3.6.1.2.1.1.1"], 1, 0)
            .await
            .unwrap();
        assert_eq!(resp.error_status, ErrorStatus::NoError);
        assert_eq!(resp.varbinds.len(), 1);
        assert_eq!(resp.varbinds[0].value, SnmpValue::EndOfMibView);
        assert_eq!(resp.varbinds[0].oid.display(), "1.3.6.1.2.1.1.1");
    }

    #[tokio::test]
    async fn v1_get_bulk_remaps_non_repeater_error_index() {
        let transport = ScriptTransport::new(|req| {
            let msg = decode_message(req).unwrap();
            let req_oid = &msg.pdu.varbinds()[0].oid;
            let (status, idx, vb) = if req_oid.display() == "1.3.6.1.2.1.1.1" {
                (
                    0,
                    0,
                    VarBind::new(
                        Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap(),
                        SnmpValue::Integer(42),
                    ),
                )
            } else {
                (5, 1, VarBind::new(req_oid.clone(), SnmpValue::Null))
            };
            encode_message(&SnmpMessage {
                version: SnmpVersion::V1,
                community: b"public".to_vec(),
                pdu: Pdu::response(msg.pdu.request_id(), status, idx, vec![vb]),
            })
            .unwrap()
        });
        let mgr = v1_manager(transport);
        let resp = v1_get_bulk(&mgr, ["1.3.6.1.2.1.1.1", "1.3.6.1.2.1.1.2"], 2, 1)
            .await
            .unwrap();
        assert_eq!(resp.error_status, ErrorStatus::GenErr);
        assert_eq!(resp.error_index, 2);
        assert_eq!(resp.varbinds.len(), 1);
    }
}
