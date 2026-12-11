//! Notification-specific SNMPv3 decode and inform-ack helpers.

use crate::codec::pdu::{Pdu, PduKind};
use crate::codec::v3::{MSG_FLAG_REPORTABLE, V3Message};
use crate::error::{Error, ProtocolError};
use crate::notify::replay::DropReason;
use crate::security::usm::{UsmLocalEngine, UsmModel, UsmUser};
pub use crate::server_support::v3::{
    V3DecodedDatagram, V3ResponseContext, encode_discovery_report, is_discovery_probe,
    security_level_from_flags,
};
use crate::server_support::v3::{
    decode_pdu_bytes, decode_scoped_fields, decode_v3_auth_priv, encode_v3_response,
};

const NOTIFICATION_PDU_TAGS: [u8; 2] = [0xA6, 0xA7]; // INFORM, SNMPV2-TRAP

type NotificationScoped = (Vec<u8>, Vec<u8>, Pdu);

/// Decoded inbound SNMPv3 notification plus v3 metadata.
#[derive(Clone, Debug)]
pub struct V3NotificationEnvelope {
    /// The decoded outer message.
    pub view: V3Message,
    /// The decoded notification PDU.
    pub pdu: Pdu,
    /// ScopedPDU contextEngineID.
    pub context_engine_id: Vec<u8>,
    /// ScopedPDU contextName.
    pub context_name: Vec<u8>,
    /// `"noAuthNoPriv"` | `"authNoPriv"` | `"authPriv"`.
    pub security_level: String,
}

/// Decodes an inbound SNMPv3 trap or inform for a single configured user.
pub fn decode_v3_notification_message(
    decoded: &V3DecodedDatagram,
    user: &UsmUser,
    codec: &UsmModel,
) -> Result<Option<V3NotificationEnvelope>, Error> {
    let Some(msg_data) = decode_v3_auth_priv(decoded, user, codec)? else {
        return Ok(None);
    };
    let view = &decoded.view;
    let Some((context_engine_id, context_name, pdu)) = decode_notification_scoped_pdu(&msg_data)?
    else {
        return Ok(None);
    };
    validate_notification_reportable_flag(view.msg_flags, pdu.kind())?;
    Ok(Some(V3NotificationEnvelope {
        view: view.clone(),
        pdu,
        context_engine_id,
        context_name,
        security_level: security_level_from_flags(view.msg_flags).to_string(),
    }))
}

/// Classifies a v3 datagram that decoded to no notification for `user`.
#[must_use]
pub fn classify_v3_unmatched(decoded: &V3DecodedDatagram, user: &UsmUser) -> DropReason {
    if decoded.view.usm_params.username != user.username().as_bytes() {
        DropReason::WrongUser
    } else {
        DropReason::NotNotification
    }
}

/// Encodes a USM RESPONSE that acknowledges an INFORM request.
pub fn encode_inform_response(
    envelope: &V3NotificationEnvelope,
    user: &UsmUser,
    local_engine: &UsmLocalEngine,
    codec: &UsmModel,
    engine_time: Option<u32>,
) -> Result<Vec<u8>, Error> {
    if envelope.pdu.kind() != PduKind::InformRequest {
        return Err(Error::Protocol(ProtocolError::new(format!(
            "Inform response requires INFORM-REQUEST, found {:?}",
            envelope.pdu.kind()
        ))));
    }
    let response_pdu = Pdu::response(
        envelope.pdu.request_id(),
        0,
        0,
        envelope.pdu.varbinds().to_vec(),
    );
    encode_v3_response(
        &V3ResponseContext {
            view: &envelope.view,
            context_engine_id: &envelope.context_engine_id,
            context_name: &envelope.context_name,
        },
        &response_pdu,
        user,
        local_engine,
        codec,
        engine_time,
    )
}

fn validate_notification_reportable_flag(flags: u8, kind: PduKind) -> Result<(), ProtocolError> {
    let reportable = flags & MSG_FLAG_REPORTABLE != 0;
    if kind == PduKind::SnmpV2Trap && reportable {
        return Err(ProtocolError::new(
            "SNMPv3 trap notifications must clear reportableFlag",
        ));
    }
    if kind == PduKind::InformRequest && !reportable {
        return Err(ProtocolError::new(
            "SNMPv3 inform notifications must set reportableFlag",
        ));
    }
    Ok(())
}

fn decode_notification_scoped_pdu(
    data: &[u8],
) -> Result<Option<NotificationScoped>, ProtocolError> {
    let (context_engine_id, context_name, pdu_tag, pdu_content) = decode_scoped_fields(data)?;
    if !NOTIFICATION_PDU_TAGS.contains(&pdu_tag) {
        return Ok(None);
    }
    let pdu = decode_pdu_bytes(pdu_tag, pdu_content)?;
    Ok(Some((
        context_engine_id.to_vec(),
        context_name.to_vec(),
        pdu,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reportable_flag_rules() {
        assert!(validate_notification_reportable_flag(0, PduKind::SnmpV2Trap).is_ok());
        let err = validate_notification_reportable_flag(MSG_FLAG_REPORTABLE, PduKind::SnmpV2Trap)
            .unwrap_err();
        assert!(
            err.message
                .contains("trap notifications must clear reportableFlag"),
            "{err}"
        );
        assert!(
            validate_notification_reportable_flag(MSG_FLAG_REPORTABLE, PduKind::InformRequest)
                .is_ok()
        );
        let err = validate_notification_reportable_flag(0, PduKind::InformRequest).unwrap_err();
        assert!(
            err.message
                .contains("inform notifications must set reportableFlag"),
            "{err}"
        );
    }
}
