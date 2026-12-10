//! Shared server-side helpers for `notify` and `responder`, keeping
//! `responder` independent of `notify`.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::codec::decode_tlv;
use crate::codec::types_codec::decode_signed_content;
use crate::error::{Error, ProtocolError};

/// Runs a per-datagram handler under `catch_unwind` so a panic cannot kill
/// a server's receive loop.
pub(crate) fn run_isolated<T>(
    component: &str,
    handler: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    match catch_unwind(AssertUnwindSafe(handler)) {
        Ok(value) => value,
        Err(payload) => Err(Error::Protocol(ProtocolError::new(format!(
            "{component} internal panic: {}",
            panic_payload_text(payload)
        )))),
    }
}

/// Like [`run_isolated`], but additionally returns the raw panic payload text
/// when the handler panicked (`Some`).
pub(crate) fn run_isolated_with_panic<T>(
    component: &str,
    handler: impl FnOnce() -> Result<T, Error>,
) -> (Result<T, Error>, Option<String>) {
    match catch_unwind(AssertUnwindSafe(handler)) {
        Ok(value) => (value, None),
        Err(payload) => {
            let text = panic_payload_text(payload);
            (
                Err(Error::Protocol(ProtocolError::new(format!(
                    "{component} internal panic: {text}"
                )))),
                Some(text),
            )
        }
    }
}

fn panic_payload_text(payload: Box<dyn Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// Decodes just the version INTEGER of an SNMP message without a full decode.
pub(crate) fn peek_message_version(data: &[u8]) -> Result<i64, ProtocolError> {
    let (tag, content, _offset) = decode_tlv(data, 0)?;
    if tag != 0x30 {
        return Err(ProtocolError::new(format!(
            "Expected SNMP message SEQUENCE, found 0x{tag:02x}"
        )));
    }
    let (tag, raw, _offset) = decode_tlv(content, 0)?;
    if tag != 0x02 {
        return Err(ProtocolError::new(format!(
            "Expected version INTEGER, found 0x{tag:02x}"
        )));
    }
    if raw.is_empty() {
        return Err(ProtocolError::new("INTEGER content cannot be empty"));
    }
    decode_signed_content(raw)
}

/// Community allow-listing shared by listeners and responders.
pub(crate) fn community_allowed(communities: &Option<Vec<Vec<u8>>>, community: &[u8]) -> bool {
    match communities {
        None => true,
        Some(allowed) => allowed.iter().any(|candidate| candidate == community),
    }
}

#[cfg(feature = "v3")]
pub(crate) mod v3 {
    use std::sync::atomic::{AtomicU32, Ordering};

    #[cfg(test)]
    use crate::codec::pdu::PduKind;
    use crate::codec::pdu::{Pdu, StandardPduKind, decode_pdu};
    use crate::codec::v3::{
        MSG_FLAG_AUTH, MSG_FLAG_PRIV, MSG_FLAG_REPORTABLE, UsmSecurityParameters, V3Message,
        decode_v3_message, encode_scoped_pdu, encode_v3_message,
    };
    use crate::codec::{decode_tlv, encode_length, expect_end};
    use crate::error::{Error, ProtocolError};
    use crate::security::usm::kdf::{PrivProtocol, auth_enabled, auth_tag_length};
    use crate::security::usm::{UsmLocalEngine, UsmModel, UsmUser};
    use crate::types::oid::Oid;
    use crate::types::value::SnmpValue;
    use crate::types::varbind::VarBind;

    const MAX_MSG_SIZE: i64 = 65507;
    const SEQUENCE_TAG: u8 = 0x30;
    const OCTET_STRING_TAG: u8 = 0x04;
    const GET_REQUEST_TAG: u8 = 0xA0;

    /// usmStatsUnknownEngineIDs.0 (RFC 3414 §5.2.3).
    pub(crate) const UNKNOWN_ENGINE_IDS_OID: [u32; 11] = [1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0];

    /// `(context_engine_id, context_name, pdu_tag, pdu_content)` from a ScopedPDU walk.
    pub(crate) type ScopedFields = (Vec<u8>, Vec<u8>, u8, Vec<u8>);

    /// Per-engine USM statistics counters (RFC 3414 §5.2.3).
    #[derive(Debug, Default)]
    pub(crate) struct UsmStatsCounters {
        pub unknown_engine_ids: AtomicU32,
        pub not_in_time_windows: AtomicU32,
    }

    impl UsmStatsCounters {
        pub(crate) fn next_unknown_engine_ids(&self) -> u32 {
            self.unknown_engine_ids
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1)
        }

        pub(crate) fn next_not_in_time_windows(&self) -> u32 {
            self.not_in_time_windows
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1)
        }
    }

    /// Decoded SNMPv3 message header plus its raw datagram bytes.
    #[derive(Clone, Debug)]
    pub struct V3DecodedDatagram {
        /// The raw datagram bytes (needed for HMAC verification).
        pub data: Vec<u8>,
        /// The decoded message header.
        pub view: V3Message,
    }

    impl V3DecodedDatagram {
        /// Decodes the header of `data` into a shared decoded structure.
        pub fn decode(data: &[u8]) -> Result<Self, ProtocolError> {
            Ok(Self {
                data: data.to_vec(),
                view: decode_v3_message(data)?,
            })
        }
    }

    /// The request-side context a USM RESPONSE echoes back: the decoded message
    /// header plus the ScopedPDU's contextEngineID/contextName (RFC 3412 §7.2.4).
    pub struct V3ResponseContext<'a> {
        /// The decoded request message header.
        pub view: &'a V3Message,
        /// The request's contextEngineID (echoed verbatim).
        pub context_engine_id: &'a [u8],
        /// The request's contextName (echoed verbatim).
        pub context_name: &'a [u8],
    }

    /// Whether `decoded` is the empty-engineID discovery probe.
    #[must_use]
    pub fn is_discovery_probe(decoded: &V3DecodedDatagram) -> bool {
        if !has_probe_header(&decoded.view) {
            return false;
        }
        let Ok((context_engine_id, context_name, pdu_tag, pdu_content)) =
            decode_scoped_fields(&decoded.view.msg_data_bytes)
        else {
            return false;
        };
        let Ok(probe) = decode_pdu_bytes(pdu_tag, &pdu_content) else {
            return false;
        };
        has_probe_payload(&context_engine_id, &context_name, pdu_tag, &probe)
    }

    /// The v3 security core shared by the notification and responder consume paths.
    pub(crate) fn decode_v3_auth_priv(
        decoded: &V3DecodedDatagram,
        user: &UsmUser,
        codec: &UsmModel,
    ) -> Result<Option<Vec<u8>>, Error> {
        let view = &decoded.view;
        if view.usm_params.username != user.username().as_bytes() {
            return Ok(None);
        }
        let flags = view.msg_flags;
        validate_security_level(flags, user)?;

        if flags & MSG_FLAG_AUTH != 0 {
            let expected_auth_len = codec.auth_tag_len();
            if view.usm_params.auth_params.len() != expected_auth_len {
                return Err(Error::Protocol(ProtocolError::new(format!(
                    "USM auth parameters must be exactly {expected_auth_len} octets for {}, \
                     got {}",
                    user.auth_protocol().name(),
                    view.usm_params.auth_params.len()
                ))));
            }
            codec.verify_auth(
                &decoded.data,
                view.auth_params_offset,
                &view.usm_params.auth_params,
                &view.usm_params.engine_id,
            )?;
        }

        let mut msg_data = view.msg_data_bytes.clone();
        if flags & MSG_FLAG_PRIV != 0 {
            msg_data = codec.decrypt_scoped_pdu(
                &msg_data,
                &view.usm_params.priv_params,
                &view.usm_params.engine_id,
                view.usm_params.engine_boots,
                view.usm_params.engine_time,
            )?;
        }
        Ok(Some(msg_data))
    }

    /// Encodes a minimal discovery REPORT for an empty-engineID probe.
    pub fn encode_discovery_report(
        decoded: &V3DecodedDatagram,
        local_engine: &UsmLocalEngine,
        engine_time: Option<u32>,
    ) -> Result<Vec<u8>, ProtocolError> {
        encode_discovery_report_with_count(decoded, local_engine, engine_time, 1)
    }

    pub(crate) fn encode_discovery_report_with_count(
        decoded: &V3DecodedDatagram,
        local_engine: &UsmLocalEngine,
        engine_time: Option<u32>,
        unknown_engine_ids_count: u32,
    ) -> Result<Vec<u8>, ProtocolError> {
        let (view, context_engine_id, context_name, probe) = decode_discovery_probe(decoded)?;
        encode_unknown_engine_id_report(
            &view,
            &context_engine_id,
            &context_name,
            probe.request_id(),
            local_engine,
            engine_time,
            unknown_engine_ids_count,
        )
    }

    pub(crate) fn encode_unknown_engine_id_report(
        view: &V3Message,
        context_engine_id: &[u8],
        context_name: &[u8],
        request_id: i32,
        local_engine: &UsmLocalEngine,
        engine_time: Option<u32>,
        count: u32,
    ) -> Result<Vec<u8>, ProtocolError> {
        let effective_engine_time = engine_time.unwrap_or(local_engine.engine_time);
        let report_pdu = Pdu::standard(
            StandardPduKind::Report,
            request_id,
            vec![VarBind::new(
                Oid::from_arcs(&UNKNOWN_ENGINE_IDS_OID).expect("fixed OID"),
                SnmpValue::Counter32(count),
            )],
        );
        let scoped = encode_scoped_pdu(context_engine_id, context_name, &report_pdu)?;
        let usm = UsmSecurityParameters {
            engine_id: local_engine.engine_id.clone(),
            engine_boots: i64::from(local_engine.engine_boots),
            engine_time: i64::from(effective_engine_time),
            username: Vec::new(),
            auth_params: Vec::new(),
            priv_params: Vec::new(),
        };
        encode_v3_message(view.msg_id, MAX_MSG_SIZE, 0, &usm, &scoped)
    }

    pub(crate) fn encode_not_in_time_windows_report(
        context: &V3ResponseContext<'_>,
        request_id: i32,
        user: &UsmUser,
        local_engine: &UsmLocalEngine,
        codec: &UsmModel,
        engine_time: Option<u32>,
        count: u32,
    ) -> Result<Vec<u8>, Error> {
        let report_pdu = Pdu::standard(
            StandardPduKind::Report,
            request_id,
            vec![VarBind::new(
                Oid::from_arcs(&crate::security::usm::NOT_IN_TIME_WINDOWS_OID).expect("fixed OID"),
                SnmpValue::Counter32(count),
            )],
        );
        let msg_data =
            encode_scoped_pdu(context.context_engine_id, context.context_name, &report_pdu)?;
        let effective_engine_time = engine_time.unwrap_or(local_engine.engine_time);
        let auth_flag = if auth_enabled(user.auth_protocol()) {
            MSG_FLAG_AUTH
        } else {
            0
        };
        let auth_params = if auth_flag != 0 {
            vec![0u8; auth_tag_length(user.auth_protocol())]
        } else {
            Vec::new()
        };
        let usm = UsmSecurityParameters {
            engine_id: local_engine.engine_id.clone(),
            engine_boots: i64::from(local_engine.engine_boots),
            engine_time: i64::from(effective_engine_time),
            username: user.username().as_bytes().to_vec(),
            auth_params,
            priv_params: Vec::new(),
        };
        let raw = encode_v3_message(
            context.view.msg_id,
            MAX_MSG_SIZE,
            auth_flag,
            &usm,
            &msg_data,
        )?;
        if auth_flag != 0 {
            codec.stamp_auth(&raw, &local_engine.engine_id)
        } else {
            Ok(raw)
        }
    }

    /// Encodes a USM RESPONSE for a received v3 message.
    pub fn encode_v3_response(
        context: &V3ResponseContext<'_>,
        response_pdu: &Pdu,
        user: &UsmUser,
        local_engine: &UsmLocalEngine,
        codec: &UsmModel,
        engine_time: Option<u32>,
    ) -> Result<Vec<u8>, Error> {
        let flags = context.view.msg_flags;
        validate_security_level(flags, user)?;

        let msg_data = encode_scoped_pdu(
            context.context_engine_id,
            context.context_name,
            response_pdu,
        )?;

        let effective_engine_time = engine_time.unwrap_or(local_engine.engine_time);
        let outbound_engine = UsmLocalEngine {
            engine_id: local_engine.engine_id.clone(),
            engine_boots: local_engine.engine_boots,
            engine_time: effective_engine_time,
        };
        let (priv_params, msg_data) = if flags & MSG_FLAG_PRIV != 0 {
            codec.encrypt_scoped_pdu(&msg_data, &outbound_engine)?
        } else {
            (Vec::new(), msg_data)
        };
        let auth_params = if flags & MSG_FLAG_AUTH != 0 {
            vec![0u8; auth_tag_length(user.auth_protocol())]
        } else {
            Vec::new()
        };
        let usm = UsmSecurityParameters {
            engine_id: outbound_engine.engine_id.clone(),
            engine_boots: i64::from(outbound_engine.engine_boots),
            engine_time: i64::from(outbound_engine.engine_time),
            username: user.username().as_bytes().to_vec(),
            auth_params,
            priv_params,
        };
        let raw = encode_v3_message(
            context.view.msg_id,
            MAX_MSG_SIZE,
            flags & (MSG_FLAG_AUTH | MSG_FLAG_PRIV),
            &usm,
            &msg_data,
        )?;
        if flags & MSG_FLAG_AUTH != 0 {
            codec.stamp_auth(&raw, &outbound_engine.engine_id)
        } else {
            Ok(raw)
        }
    }

    /// The security-level label for a msgFlags octet.
    #[must_use]
    pub fn security_level_from_flags(flags: u8) -> &'static str {
        if flags & MSG_FLAG_PRIV != 0 {
            "authPriv"
        } else if flags & MSG_FLAG_AUTH != 0 {
            "authNoPriv"
        } else {
            "noAuthNoPriv"
        }
    }

    /// Validates that the received msgFlags match the user's configured level.
    pub(crate) fn validate_security_level(flags: u8, user: &UsmUser) -> Result<(), ProtocolError> {
        if flags & MSG_FLAG_PRIV != 0 && flags & MSG_FLAG_AUTH == 0 {
            return Err(ProtocolError::new("SNMPv3 privacy requires authentication"));
        }
        let actual = flags & (MSG_FLAG_AUTH | MSG_FLAG_PRIV);
        let expected = expected_security_flags(user);
        if actual != expected {
            return Err(ProtocolError::new(format!(
                "Configured user requires {} messages, received {}",
                security_level_from_flags(expected),
                security_level_from_flags(actual)
            )));
        }
        Ok(())
    }

    fn expected_security_flags(user: &UsmUser) -> u8 {
        let mut expected = 0;
        if auth_enabled(user.auth_protocol()) {
            expected |= MSG_FLAG_AUTH;
        }
        if user.priv_protocol() != PrivProtocol::None {
            expected |= MSG_FLAG_PRIV;
        }
        expected
    }

    fn has_probe_header(view: &V3Message) -> bool {
        if view.msg_flags != MSG_FLAG_REPORTABLE {
            return false;
        }
        let p = &view.usm_params;
        !(!p.engine_id.is_empty()
            || p.engine_boots != 0
            || p.engine_time != 0
            || !p.username.is_empty()
            || !p.auth_params.is_empty()
            || !p.priv_params.is_empty())
    }

    fn has_probe_payload(
        context_engine_id: &[u8],
        context_name: &[u8],
        pdu_tag: u8,
        probe: &Pdu,
    ) -> bool {
        if !context_engine_id.is_empty() || !context_name.is_empty() || pdu_tag != GET_REQUEST_TAG {
            return false;
        }
        let varbinds = probe.varbinds();
        if varbinds.is_empty() {
            return true;
        }
        if varbinds.len() != 1 {
            return false;
        }
        let varbind = &varbinds[0];
        varbind.oid.arcs() == UNKNOWN_ENGINE_IDS_OID && varbind.value == SnmpValue::Null
    }

    fn decode_discovery_probe(
        decoded: &V3DecodedDatagram,
    ) -> Result<(V3Message, Vec<u8>, Vec<u8>, Pdu), ProtocolError> {
        if !has_probe_header(&decoded.view) {
            return Err(ProtocolError::new("Invalid discovery probe"));
        }
        let (context_engine_id, context_name, pdu_tag, pdu_content) =
            decode_scoped_fields(&decoded.view.msg_data_bytes)
                .map_err(|error| ProtocolError::new(format!("Invalid discovery probe: {error}")))?;
        let probe = decode_pdu_bytes(pdu_tag, &pdu_content)
            .map_err(|error| ProtocolError::new(format!("Invalid discovery probe: {error}")))?;
        if !has_probe_payload(&context_engine_id, &context_name, pdu_tag, &probe) {
            return Err(ProtocolError::new("Invalid discovery probe"));
        }
        Ok((decoded.view.clone(), context_engine_id, context_name, probe))
    }

    pub(crate) fn decode_scoped_fields(data: &[u8]) -> Result<ScopedFields, ProtocolError> {
        let (tag, content, end) = decode_tlv(data, 0)?;
        if tag != SEQUENCE_TAG {
            return Err(ProtocolError::new(format!(
                "Expected ScopedPDU SEQUENCE, found 0x{tag:02x}"
            )));
        }
        expect_end(data, end)?;

        let mut offset = 0usize;
        let (context_engine_id, next) = decode_octets(content, offset, "contextEngineID")?;
        offset = next;
        let (context_name, next) = decode_octets(content, offset, "contextName")?;
        offset = next;
        let (pdu_tag, pdu_content, next) = decode_tlv(content, offset)?;
        expect_end(content, next)?;
        Ok((
            context_engine_id,
            context_name,
            pdu_tag,
            pdu_content.to_vec(),
        ))
    }

    fn decode_octets(
        data: &[u8],
        offset: usize,
        label: &str,
    ) -> Result<(Vec<u8>, usize), ProtocolError> {
        let (tag, content, end) = decode_tlv(data, offset)?;
        if tag != OCTET_STRING_TAG {
            return Err(ProtocolError::new(format!(
                "Expected {label} OCTET STRING, found 0x{tag:02x}"
            )));
        }
        Ok((content.to_vec(), end))
    }

    pub(crate) fn decode_pdu_bytes(tag: u8, content: &[u8]) -> Result<Pdu, ProtocolError> {
        let mut tlv = vec![tag];
        tlv.extend(encode_length(content.len())?);
        tlv.extend_from_slice(content);
        decode_pdu(&tlv)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::codec::v3::decode_scoped_pdu;
        use crate::security::usm::kdf::AuthProtocol;
        use crate::security::usm::{AuthKey, PrivKey};
        use crate::time::{Clock, Rng, SystemClock};
        use std::sync::Arc;

        fn clock() -> Arc<dyn Clock> {
            Arc::new(SystemClock)
        }

        fn rng() -> Arc<dyn Rng> {
            Arc::new(crate::time::SystemRng)
        }

        fn user(username: &str) -> UsmUser {
            UsmUser::no_auth_no_priv(username)
        }

        fn oid(arcs: &[u32]) -> Oid {
            Oid::from_arcs(arcs).unwrap()
        }

        #[test]
        fn security_level_labels_match_reference() {
            assert_eq!(security_level_from_flags(0), "noAuthNoPriv");
            assert_eq!(security_level_from_flags(MSG_FLAG_AUTH), "authNoPriv");
            assert_eq!(
                security_level_from_flags(MSG_FLAG_AUTH | MSG_FLAG_PRIV),
                "authPriv"
            );
        }

        #[test]
        fn probe_oid_constant_is_valid() {
            assert_eq!(
                oid(&UNKNOWN_ENGINE_IDS_OID).display(),
                "1.3.6.1.6.3.15.1.1.4.0"
            );
        }

        #[test]
        fn scoped_fields_decode_rejects_wrong_first_tag() {
            let err = decode_scoped_fields(&[0x04, 0x00]).unwrap_err();
            assert!(err.message.contains("ScopedPDU SEQUENCE"), "{err}");
        }

        #[test]
        fn discovery_report_rejects_non_probe() {
            let model = UsmModel::new(
                user("x"),
                Vec::new(),
                Some(UsmLocalEngine {
                    engine_id: vec![0xaa; 11],
                    engine_boots: 1,
                    engine_time: 2,
                }),
                clock(),
                rng(),
            );
            let trap = Pdu::standard(
                StandardPduKind::SnmpV2Trap,
                9,
                vec![VarBind::new(
                    oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
                    SnmpValue::Null,
                )],
            );
            let raw = model.wrap_pdu(&trap).unwrap();
            let decoded = V3DecodedDatagram::decode(&raw).unwrap();
            assert!(!is_discovery_probe(&decoded));
            let err = encode_discovery_report(
                &decoded,
                &UsmLocalEngine {
                    engine_id: vec![0xbb; 11],
                    engine_boots: 1,
                    engine_time: 2,
                },
                None,
            )
            .unwrap_err();
            assert!(err.message.contains("discovery probe"), "{err}");
        }

        #[test]
        fn discovery_probe_detected_and_report_shape() {
            let model = UsmModel::new(user("probe"), Vec::new(), None, clock(), rng());
            let probe = model.build_discovery_probe().unwrap();
            let probe_view = decode_v3_message(&probe).unwrap();
            let decoded = V3DecodedDatagram::decode(&probe).unwrap();
            assert!(is_discovery_probe(&decoded));

            let local = UsmLocalEngine {
                engine_id: [vec![0x80, 0x00, 0x01, 0x02, 0x03], vec![0xcc; 12]].concat(),
                engine_boots: 12,
                engine_time: 345,
            };
            let report = encode_discovery_report(&decoded, &local, None).unwrap();
            let view = decode_v3_message(&report).unwrap();
            assert_eq!(view.msg_id, probe_view.msg_id);
            assert_eq!(view.msg_flags, 0);
            assert_eq!(view.usm_params.engine_id, local.engine_id);
            assert_eq!(view.usm_params.engine_boots, 12);
            assert_eq!(view.usm_params.engine_time, 345);
            assert!(view.usm_params.username.is_empty());
            let (ctx_eid, ctx_name, pdu) = decode_scoped_pdu(&view.msg_data_bytes).unwrap();
            assert!(ctx_eid.is_empty());
            assert!(ctx_name.is_empty());
            assert_eq!(pdu.kind(), PduKind::Report);
            assert_eq!(pdu.request_id(), probe_view.msg_id as i32);
            assert_eq!(pdu.varbinds().len(), 1);
            assert_eq!(pdu.varbinds()[0].value, SnmpValue::Counter32(1));
        }

        #[test]
        fn probe_variants_are_rejected() {
            let model = UsmModel::new(user("probe"), Vec::new(), None, clock(), rng());
            let probe = model.build_discovery_probe().unwrap();
            let view = decode_v3_message(&probe).unwrap();
            let p = &view.usm_params;

            let scoped = encode_scoped_pdu(
                b"\x80\x00\x01",
                b"",
                &Pdu::standard(
                    StandardPduKind::GetRequest,
                    1,
                    vec![VarBind::new(oid(&UNKNOWN_ENGINE_IDS_OID), SnmpValue::Null)],
                ),
            )
            .unwrap();
            let with_context = encode_v3_message(
                view.msg_id,
                view.msg_max_size,
                view.msg_flags,
                &UsmSecurityParameters {
                    engine_id: p.engine_id.clone(),
                    engine_boots: p.engine_boots,
                    engine_time: p.engine_time,
                    username: p.username.clone(),
                    auth_params: p.auth_params.clone(),
                    priv_params: p.priv_params.clone(),
                },
                &scoped,
            )
            .unwrap();
            assert!(!is_discovery_probe(
                &V3DecodedDatagram::decode(&with_context).unwrap()
            ));

            let scoped = encode_scoped_pdu(
                b"",
                b"",
                &Pdu::standard(
                    StandardPduKind::GetRequest,
                    1,
                    vec![
                        VarBind::new(oid(&UNKNOWN_ENGINE_IDS_OID), SnmpValue::Null),
                        VarBind::new(oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]), SnmpValue::Null),
                    ],
                ),
            )
            .unwrap();
            let too_many = encode_v3_message(
                view.msg_id,
                view.msg_max_size,
                view.msg_flags,
                &UsmSecurityParameters {
                    engine_id: p.engine_id.clone(),
                    engine_boots: p.engine_boots,
                    engine_time: p.engine_time,
                    username: p.username.clone(),
                    auth_params: p.auth_params.clone(),
                    priv_params: p.priv_params.clone(),
                },
                &scoped,
            )
            .unwrap();
            assert!(!is_discovery_probe(
                &V3DecodedDatagram::decode(&too_many).unwrap()
            ));

            assert!(is_discovery_probe(
                &V3DecodedDatagram::decode(&probe).unwrap()
            ));
        }

        #[test]
        fn security_level_mismatch_rejected() {
            let auth_user =
                UsmUser::auth_no_priv("u", AuthProtocol::Md5, AuthKey::localized(vec![0xaa; 16]))
                    .unwrap();
            let err = validate_security_level(0, &auth_user).unwrap_err();
            assert!(err.message.contains("requires authNoPriv"), "{err}");
            let priv_user = UsmUser::auth_priv(
                "u",
                AuthProtocol::Md5,
                AuthKey::localized(vec![0xaa; 16]),
                PrivProtocol::Aes128,
                PrivKey::passphrase(b"privpassword12345".to_vec()),
            )
            .unwrap();
            let err = validate_security_level(MSG_FLAG_AUTH, &priv_user).unwrap_err();
            assert!(err.message.contains("requires authPriv"), "{err}");
            let err = validate_security_level(MSG_FLAG_PRIV, &auth_user).unwrap_err();
            assert!(
                err.message.contains("privacy requires authentication"),
                "{err}"
            );
        }
    }
}
