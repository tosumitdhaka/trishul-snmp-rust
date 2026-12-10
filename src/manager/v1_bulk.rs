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
    for oid in &oids[..split] {
        let response = manager.get_oid(oid, None).await?;
        last_request_id = response.request_id;
        match response.error_status {
            ErrorStatus::NoError => {
                if let Some(varbind) = response.varbinds.into_iter().next() {
                    collected.push(varbind);
                }
            }
            ErrorStatus::NoSuchName => {
                collected.push(VarBind::new(oid.clone(), SnmpValue::EndOfMibView));
            }
            status => {
                return Ok(error_response(
                    last_request_id,
                    status,
                    response.error_index,
                    collected,
                ));
            }
        }
    }

    // Repeater columns: repetition-major interleaved GETNEXTs.
    let mut current: Vec<Option<crate::types::oid::Oid>> =
        oids[split..].iter().cloned().map(Some).collect();
    for _round in 0..max_repetitions {
        for column in current.iter_mut() {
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
                        response.error_index,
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
