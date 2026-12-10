//! Structured inbound notification model (`NotificationEvent`).

use std::net::{IpAddr, SocketAddr};

use crate::codec::message::{SnmpMessage, decode_message};
use crate::codec::pdu::{Pdu, PduKind};
use crate::error::{Error, ProtocolError};
#[cfg(feature = "mib")]
use crate::mib::{MibBundle, MibMemberRef};
#[cfg(feature = "v3")]
use crate::notify::v3_path::{V3NotificationEnvelope, decode_v3_notification_message};
#[cfg(feature = "v3")]
use crate::security::usm::{UsmModel, UsmUser};
#[cfg(feature = "v3")]
use crate::time::{SystemClock, SystemRng};
use crate::types::oid::Oid;
use crate::types::value::SnmpValue;
use crate::types::varbind::VarBind;

/// The sysUpTime.0 instance OID.
const SYS_UPTIME_INSTANCE_OID: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];
/// The snmpTrapOID.0 instance OID.
const SNMP_TRAP_OID_INSTANCE_OID: [u32; 11] = [1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0];

/// The `pdu_type` label for a notification PDU kind.
#[must_use]
pub fn pdu_type_name(kind: PduKind) -> Option<&'static str> {
    match kind {
        PduKind::Trap => Some("trap"),
        PduKind::SnmpV2Trap => Some("snmpv2-trap"),
        PduKind::InformRequest => Some("inform-request"),
        _ => None,
    }
}

/// A declared notification member paired with its received varbind.
/// Populated from a loaded bundle; without a bundle the list is always empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationMemberBinding {
    /// `MODULE::symbol` form of the declared member.
    pub symbolic: String,
    /// The received varbind bound to this member, if any.
    pub varbind: Option<VarBind>,
}

impl NotificationMemberBinding {
    /// The declared member's symbolic name.
    #[must_use]
    pub fn symbolic(&self) -> &str {
        &self.symbolic
    }
}

/// SNMPv1 Trap-PDU metadata on a [`NotificationEvent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V1TrapMeta {
    /// v1 Trap-PDU enterprise OID.
    pub enterprise: Oid,
    /// v1 Trap-PDU agent address.
    pub agent_addr: IpAddr,
    /// v1 Trap-PDU generic trap.
    pub generic_trap: i32,
    /// v1 Trap-PDU specific trap.
    pub specific_trap: i32,
    /// v1 Trap-PDU timestamp.
    pub timestamp: u32,
}

/// SNMPv3 metadata on a [`NotificationEvent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V3EventMeta {
    /// `"3"` for v3 events.
    pub snmp_version: String,
    /// v3 user name.
    pub username: String,
    /// v3 security level label.
    pub security_level: String,
    /// v3 ScopedPDU contextEngineID.
    pub context_engine_id: Vec<u8>,
    /// v3 ScopedPDU contextName.
    pub context_name: Vec<u8>,
    /// v3 authoritative engine ID.
    pub authoritative_engine_id: Vec<u8>,
    /// v3 authoritative engine boots.
    pub authoritative_engine_boots: u32,
    /// v3 authoritative engine time.
    pub authoritative_engine_time: u32,
}

/// Structured inbound notification event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationEvent {
    /// The PDU request id (`0` for v1 traps).
    pub request_id: i32,
    /// v1/v2c community (bytewise); `None` for v3.
    pub community: Option<Vec<u8>>,
    /// The sending peer address; `None` for offline decodes.
    pub source_address: Option<SocketAddr>,
    /// `"trap"` | `"snmpv2-trap"` | `"inform-request"`.
    pub pdu_type: String,
    /// The notification varbinds (enriched when a bundle is present).
    pub varbinds: Vec<VarBind>,
    /// The `snmpTrapOID.0` value, when carried.
    pub notification_oid: Option<Oid>,
    /// `MODULE::symbol` of the notification, when a bundle resolves it.
    pub notification_name: Option<String>,
    /// The NOTIFICATION-TYPE description, when a bundle resolves it.
    pub notification_description: Option<String>,
    /// The `sysUpTime.0` value, when carried.
    pub uptime: Option<u32>,
    /// Declared member bindings, when a bundle resolves the notification.
    pub member_bindings: Vec<NotificationMemberBinding>,
    /// SNMPv1 Trap-PDU metadata (`Some` for v1 traps).
    pub v1: Option<V1TrapMeta>,
    /// SNMPv3 metadata (`Some` for v3 events).
    pub v3: Option<V3EventMeta>,
}

impl NotificationEvent {
    /// The source host, when a source address is present.
    #[must_use]
    pub fn source_host(&self) -> Option<String> {
        self.source_address.map(|addr| addr.ip().to_string())
    }

    /// The source port, when a source address is present.
    #[must_use]
    pub fn source_port(&self) -> Option<u16> {
        self.source_address.map(|addr| addr.port())
    }

    /// Whether this event is an inform.
    #[must_use]
    pub fn is_inform(&self) -> bool {
        self.pdu_type == "inform-request"
    }

    /// Builds the JSON-safe dict representation of this event.
    #[cfg(feature = "mib")]
    #[must_use]
    pub fn to_dict(&self) -> serde_json::Value {
        let mut payload = serde_json::Map::new();
        payload.insert("request_id".to_string(), serde_json::json!(self.request_id));
        payload.insert(
            "community".to_string(),
            opt_string(self.community.as_deref().map(community_to_string)),
        );
        payload.insert("source_host".to_string(), opt_string(self.source_host()));
        payload.insert(
            "source_port".to_string(),
            self.source_port()
                .map(|p| serde_json::json!(p))
                .unwrap_or(serde_json::Value::Null),
        );
        payload.insert("pdu_type".to_string(), serde_json::json!(self.pdu_type));
        payload.insert(
            "notification_oid".to_string(),
            opt_string(self.notification_oid.as_ref().map(Oid::display)),
        );
        payload.insert(
            "notification_name".to_string(),
            opt_string(self.notification_name.clone()),
        );
        payload.insert(
            "notification_description".to_string(),
            opt_string(self.notification_description.clone()),
        );
        payload.insert(
            "uptime".to_string(),
            self.uptime
                .map(|v| serde_json::json!(v))
                .unwrap_or(serde_json::Value::Null),
        );
        payload.insert(
            "varbinds".to_string(),
            serde_json::Value::Array(self.varbinds.iter().map(varbind_to_dict).collect()),
        );
        payload.insert(
            "member_bindings".to_string(),
            serde_json::Value::Array(
                self.member_bindings
                    .iter()
                    .map(member_binding_to_dict)
                    .collect(),
            ),
        );
        if let Some(v1) = &self.v1 {
            payload.insert(
                "enterprise".to_string(),
                serde_json::json!(v1.enterprise.display()),
            );
            payload.insert(
                "agent_addr".to_string(),
                serde_json::json!(v1.agent_addr.to_string()),
            );
            payload.insert(
                "generic_trap".to_string(),
                serde_json::json!(v1.generic_trap),
            );
            payload.insert(
                "specific_trap".to_string(),
                serde_json::json!(v1.specific_trap),
            );
            payload.insert("timestamp".to_string(), serde_json::json!(v1.timestamp));
        }
        if let Some(v3) = &self.v3 {
            payload.insert(
                "snmp_version".to_string(),
                serde_json::json!(v3.snmp_version),
            );
            payload.insert("username".to_string(), serde_json::json!(v3.username));
            payload.insert(
                "security_level".to_string(),
                serde_json::json!(v3.security_level),
            );
            payload.insert(
                "context_engine_id".to_string(),
                serde_json::json!(hex(&v3.context_engine_id)),
            );
            payload.insert(
                "context_name".to_string(),
                serde_json::json!(hex(&v3.context_name)),
            );
            payload.insert(
                "authoritative_engine_id".to_string(),
                serde_json::json!(hex(&v3.authoritative_engine_id)),
            );
            payload.insert(
                "authoritative_engine_boots".to_string(),
                serde_json::json!(v3.authoritative_engine_boots),
            );
            payload.insert(
                "authoritative_engine_time".to_string(),
                serde_json::json!(v3.authoritative_engine_time),
            );
        }
        serde_json::Value::Object(payload)
    }
}

#[cfg(all(feature = "serde", feature = "mib"))]
impl serde::Serialize for NotificationEvent {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_json::Value::serialize(&self.to_dict(), serializer)
    }
}

/// Converts a low-level v1/v2c notification message into the public event model.
pub fn notification_event_from_message(
    message: &SnmpMessage,
    source_address: Option<SocketAddr>,
    #[cfg(feature = "mib")] bundle: Option<&MibBundle>,
) -> Result<NotificationEvent, ProtocolError> {
    notification_event_from_pdu(
        &message.pdu,
        message.pdu.request_id(),
        Some(message.community.clone()),
        source_address,
        #[cfg(feature = "mib")]
        bundle,
        None,
    )
}

/// Converts a decoded v3 notification envelope into the public event model.
#[cfg(feature = "v3")]
pub fn notification_event_from_v3_envelope(
    envelope: &V3NotificationEnvelope,
    source_address: Option<SocketAddr>,
    #[cfg(feature = "mib")] bundle: Option<&MibBundle>,
) -> Result<NotificationEvent, ProtocolError> {
    let username = String::from_utf8(envelope.view.usm_params.username.clone())
        .map_err(|_| ProtocolError::new("username is not valid UTF-8"))?;
    let v3 = V3EventMeta {
        snmp_version: "3".to_string(),
        username,
        security_level: envelope.security_level.clone(),
        context_engine_id: envelope.context_engine_id.clone(),
        context_name: envelope.context_name.clone(),
        authoritative_engine_id: envelope.view.usm_params.engine_id.clone(),
        authoritative_engine_boots: envelope.view.usm_params.engine_boots.max(0) as u32,
        authoritative_engine_time: envelope.view.usm_params.engine_time.max(0) as u32,
    };
    notification_event_from_pdu(
        &envelope.pdu,
        envelope.pdu.request_id(),
        None,
        source_address,
        #[cfg(feature = "mib")]
        bundle,
        Some(v3),
    )
}

/// Decodes a BER-encoded trap or inform message.
pub fn decode_notification(
    data: &[u8],
    source_address: Option<SocketAddr>,
    #[cfg(feature = "v3")] user: Option<&UsmUser>,
    #[cfg(feature = "mib")] bundle: Option<&MibBundle>,
) -> Result<NotificationEvent, Error> {
    #[cfg(feature = "v3")]
    if let Some(user) = user {
        let decoded = crate::notify::v3_path::V3DecodedDatagram::decode(data)?;
        let codec = UsmModel::new(
            user.clone(),
            Vec::new(),
            None,
            std::sync::Arc::new(SystemClock),
            std::sync::Arc::new(SystemRng),
        );
        return match decode_v3_notification_message(&decoded, user, &codec)? {
            Some(envelope) => Ok(notification_event_from_v3_envelope(
                &envelope,
                source_address,
                #[cfg(feature = "mib")]
                bundle,
            )?),
            None => Err(Error::Protocol(ProtocolError::new(
                "Message is not a valid SNMPv3 trap or inform for the configured user",
            ))),
        };
    }

    let message = decode_message(data)?;
    Ok(notification_event_from_message(
        &message,
        source_address,
        #[cfg(feature = "mib")]
        bundle,
    )?)
}

fn notification_event_from_pdu(
    pdu: &Pdu,
    request_id: i32,
    community: Option<Vec<u8>>,
    source_address: Option<SocketAddr>,
    #[cfg(feature = "mib")] bundle: Option<&MibBundle>,
    v3: Option<V3EventMeta>,
) -> Result<NotificationEvent, ProtocolError> {
    let kind = pdu.kind();
    let pdu_type = pdu_type_name(kind).ok_or_else(|| {
        ProtocolError::new(format!("Unsupported notification PDU type: {kind:?}"))
    })?;

    #[cfg(feature = "mib")]
    let varbinds = crate::mib::render::enrich_varbinds(bundle, pdu.varbinds().to_vec());
    #[cfg(not(feature = "mib"))]
    let varbinds = pdu.varbinds().to_vec();

    let notification_oid = extract_notification_oid(&varbinds);
    let uptime = extract_uptime(&varbinds);

    #[cfg(feature = "mib")]
    let (notification_name, notification_description, member_bindings) =
        notification_metadata(bundle, notification_oid.as_ref(), &varbinds);
    #[cfg(not(feature = "mib"))]
    let (notification_name, notification_description, member_bindings) = (None, None, Vec::new());

    let v1 = match pdu {
        Pdu::V1Trap { fields, .. } => Some(V1TrapMeta {
            enterprise: fields.enterprise.clone(),
            agent_addr: IpAddr::V4(fields.agent_addr),
            generic_trap: i32::from(fields.generic_trap),
            specific_trap: fields.specific_trap,
            timestamp: fields.timestamp,
        }),
        _ => None,
    };

    Ok(NotificationEvent {
        request_id,
        community,
        source_address,
        pdu_type: pdu_type.to_string(),
        varbinds,
        notification_oid,
        notification_name,
        notification_description,
        uptime,
        member_bindings,
        v1,
        v3,
    })
}

#[cfg(feature = "mib")]
fn notification_metadata(
    bundle: Option<&MibBundle>,
    notification_oid: Option<&Oid>,
    varbinds: &[VarBind],
) -> (
    Option<String>,
    Option<String>,
    Vec<NotificationMemberBinding>,
) {
    let (Some(bundle), Some(notification_oid)) = (bundle, notification_oid) else {
        return (None, None, Vec::new());
    };
    let match_ = match bundle.lookup(notification_oid) {
        Ok(match_) => match_,
        Err(_) => return (None, None, Vec::new()),
    };
    if match_.matched_oid != *notification_oid || !match_.suffix.is_empty() {
        return (
            Some(bundle.display_symbolic_from_match(&match_)),
            None,
            Vec::new(),
        );
    }

    let notification_name = bundle.display_symbolic_from_match(&match_);
    let notification_node = bundle.resolve_node(&match_.module, &match_.symbol);
    let Some(node) = notification_node else {
        return (Some(notification_name), None, Vec::new());
    };
    if node.object_type != "NOTIFICATION-TYPE" {
        return (Some(notification_name), None, Vec::new());
    }
    (
        Some(notification_name),
        node.description.clone(),
        build_member_bindings(&node.members, varbinds),
    )
}

#[cfg(feature = "mib")]
fn build_member_bindings(
    declared_members: &Option<Vec<MibMemberRef>>,
    varbinds: &[VarBind],
) -> Vec<NotificationMemberBinding> {
    let Some(declared) = declared_members else {
        return Vec::new();
    };
    if declared.is_empty() {
        return Vec::new();
    }
    let payload_varbinds: Vec<&VarBind> = varbinds
        .iter()
        .filter(|varbind| {
            varbind.oid.arcs() != SYS_UPTIME_INSTANCE_OID
                && varbind.oid.arcs() != SNMP_TRAP_OID_INSTANCE_OID
        })
        .collect();
    declared
        .iter()
        .enumerate()
        .map(|(index, member)| NotificationMemberBinding {
            symbolic: member.symbolic(),
            varbind: payload_varbinds
                .get(index)
                .map(|varbind| (*varbind).clone()),
        })
        .collect()
}

fn extract_notification_oid(varbinds: &[VarBind]) -> Option<Oid> {
    varbinds.iter().find_map(|varbind| {
        if varbind.oid.arcs() == SNMP_TRAP_OID_INSTANCE_OID
            && let SnmpValue::ObjectIdentifier(oid) = &varbind.value
        {
            Some((**oid).clone())
        } else {
            None
        }
    })
}

fn extract_uptime(varbinds: &[VarBind]) -> Option<u32> {
    varbinds.iter().find_map(|varbind| {
        if varbind.oid.arcs() == SYS_UPTIME_INSTANCE_OID
            && let SnmpValue::TimeTicks(value) = varbind.value
        {
            Some(value)
        } else {
            None
        }
    })
}

#[cfg(feature = "mib")]
fn community_to_string(community: &[u8]) -> String {
    match std::str::from_utf8(community) {
        Ok(text) => text.to_string(),
        Err(_) => community.iter().map(|&byte| char::from(byte)).collect(),
    }
}

#[cfg(feature = "mib")]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(feature = "mib")]
fn opt_string(value: Option<String>) -> serde_json::Value {
    value
        .map(serde_json::Value::String)
        .unwrap_or(serde_json::Value::Null)
}

#[cfg(feature = "mib")]
fn varbind_to_dict(varbind: &VarBind) -> serde_json::Value {
    let display_value = varbind
        .display_value()
        .map(str::to_string)
        .unwrap_or_else(|| varbind.value.to_string());
    serde_json::json!({
        "oid": varbind.oid_str(),
        "display_name": varbind.display_name(),
        "value_type": varbind.value_type(),
        "value": display_value,
    })
}

#[cfg(feature = "mib")]
fn member_binding_to_dict(binding: &NotificationMemberBinding) -> serde_json::Value {
    match &binding.varbind {
        Some(varbind) => {
            let display_value = varbind
                .display_value()
                .map(str::to_string)
                .unwrap_or_else(|| varbind.value.to_string());
            serde_json::json!({
                "symbolic": binding.symbolic,
                "oid": varbind.oid_str(),
                "value_type": varbind.value_type(),
                "value": display_value,
            })
        }
        None => serde_json::json!({
            "symbolic": binding.symbolic,
            "oid": serde_json::Value::Null,
            "value_type": serde_json::Value::Null,
            "value": serde_json::Value::Null,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::message::SnmpVersion;
    use crate::codec::pdu::{StandardPduKind, V1TrapFields};
    #[cfg(feature = "v3")]
    use crate::security::usm::kdf::{AuthProtocol, PrivProtocol};
    #[cfg(feature = "v3")]
    use crate::security::usm::{AuthKey, PrivKey};
    use crate::types::oid::Oid;
    use std::net::Ipv4Addr;

    fn oid(arcs: &[u32]) -> Oid {
        Oid::from_arcs(arcs).unwrap()
    }

    #[cfg(feature = "v3")]
    fn trap_message() -> SnmpMessage {
        SnmpMessage {
            version: SnmpVersion::V2c,
            community: b"public".to_vec(),
            pdu: Pdu::standard(
                StandardPduKind::SnmpV2Trap,
                42,
                vec![
                    VarBind::new(oid(&SYS_UPTIME_INSTANCE_OID), SnmpValue::TimeTicks(123)),
                    VarBind::new(
                        oid(&SNMP_TRAP_OID_INSTANCE_OID),
                        SnmpValue::ObjectIdentifier(Box::new(oid(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 3]))),
                    ),
                    VarBind::new(
                        oid(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 7]),
                        SnmpValue::Integer(7),
                    ),
                ],
            ),
        }
    }

    #[cfg(feature = "mib")]
    #[test]
    fn to_dict_matches_reference_without_bundle() {
        let event = notification_event_from_message(
            &trap_message(),
            Some("10.0.0.1:12345".parse().unwrap()),
            None,
        )
        .unwrap();
        let d = event.to_dict();
        assert_eq!(d["request_id"], 42);
        assert_eq!(d["community"], "public");
        assert_eq!(d["source_host"], "10.0.0.1");
        assert_eq!(d["source_port"], 12345);
        assert_eq!(d["pdu_type"], "snmpv2-trap");
        assert_eq!(d["notification_oid"], "1.3.6.1.6.3.1.1.5.3");
        assert_eq!(d["notification_name"], serde_json::Value::Null);
        assert_eq!(d["notification_description"], serde_json::Value::Null);
        assert_eq!(d["uptime"], 123);
        assert_eq!(d["varbinds"].as_array().unwrap().len(), 3);
        assert_eq!(d["member_bindings"].as_array().unwrap().len(), 0);
        assert!(d.get("enterprise").is_none());
        assert!(d.get("snmp_version").is_none());
        #[cfg(feature = "serde")]
        {
            let _ = serde_json::to_string(&event).unwrap();
        }
    }

    #[cfg(feature = "mib")]
    #[test]
    fn to_dict_without_source_address() {
        let message = SnmpMessage {
            version: SnmpVersion::V2c,
            community: b"mgmt".to_vec(),
            pdu: Pdu::standard(StandardPduKind::SnmpV2Trap, 1, Vec::new()),
        };
        let event = notification_event_from_message(&message, None, None).unwrap();
        let d = event.to_dict();
        assert_eq!(d["source_host"], serde_json::Value::Null);
        assert_eq!(d["source_port"], serde_json::Value::Null);
        assert_eq!(d["varbinds"].as_array().unwrap().len(), 0);
        assert_eq!(d["member_bindings"].as_array().unwrap().len(), 0);
    }

    #[cfg(feature = "mib")]
    #[test]
    fn to_dict_varbind_fields_without_bundle() {
        let event = notification_event_from_message(&trap_message(), None, None).unwrap();
        let d = event.to_dict();
        let uptime_vb = &d["varbinds"][0];
        assert_eq!(uptime_vb["oid"], "1.3.6.1.2.1.1.3.0");
        assert_eq!(uptime_vb["value_type"], "timeticks");
        assert_eq!(uptime_vb["value"], "123");
        assert_eq!(uptime_vb["display_name"], serde_json::Value::Null);
    }

    #[test]
    fn v1_trap_event_carries_trap_metadata() {
        let message = SnmpMessage {
            version: SnmpVersion::V1,
            community: b"public".to_vec(),
            pdu: Pdu::v1_trap(
                V1TrapFields {
                    enterprise: oid(&[1, 3, 6, 1, 4, 1, 999]),
                    agent_addr: Ipv4Addr::new(192, 0, 2, 1),
                    generic_trap: 6,
                    specific_trap: 1,
                    timestamp: 10,
                },
                vec![VarBind::new(
                    oid(&SYS_UPTIME_INSTANCE_OID),
                    SnmpValue::TimeTicks(10),
                )],
            ),
        };
        let event = notification_event_from_message(
            &message,
            None,
            #[cfg(feature = "mib")]
            None,
        )
        .unwrap();
        assert_eq!(event.pdu_type, "trap");
        let v1 = event.v1.as_ref().unwrap();
        assert_eq!(v1.enterprise, oid(&[1, 3, 6, 1, 4, 1, 999]));
        assert_eq!(v1.agent_addr, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(v1.generic_trap, 6);
        assert_eq!(v1.specific_trap, 1);
        assert_eq!(v1.timestamp, 10);
        assert!(event.v3.is_none());
        #[cfg(feature = "mib")]
        {
            let d = event.to_dict();
            assert_eq!(d["enterprise"], "1.3.6.1.4.1.999");
            assert_eq!(d["agent_addr"], "192.0.2.1");
            assert_eq!(d["generic_trap"], 6);
            assert_eq!(d["specific_trap"], 1);
            assert_eq!(d["timestamp"], 10);
            assert!(d.get("snmp_version").is_none());
        }
    }

    #[test]
    fn non_notification_pdu_is_rejected() {
        let message = SnmpMessage {
            version: SnmpVersion::V2c,
            community: b"public".to_vec(),
            pdu: Pdu::standard(StandardPduKind::GetRequest, 8, Vec::new()),
        };
        let err = notification_event_from_message(
            &message,
            None,
            #[cfg(feature = "mib")]
            None,
        )
        .unwrap_err();
        assert!(
            err.message.contains("Unsupported notification PDU type"),
            "{err}"
        );
    }

    #[cfg(feature = "v3")]
    #[test]
    fn decode_notification_rejects_v2c_message_with_v3_user() {
        let message = trap_message();
        let encoded = crate::codec::message::encode_message(&message).unwrap();
        let user = UsmUser::new(
            "notify".to_string(),
            AuthProtocol::None,
            AuthKey::passphrase(Vec::new()),
            PrivProtocol::None,
            PrivKey::passphrase(Vec::new()),
        )
        .unwrap();
        let err = decode_notification(
            &encoded,
            None,
            Some(&user),
            #[cfg(feature = "mib")]
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("version 3"), "{err}");
    }

    #[cfg(feature = "v3")]
    #[test]
    fn decode_notification_v3_wrong_user_raises_protocol_error() {
        let user = UsmUser::no_auth_no_priv("notify");
        let other = UsmUser::no_auth_no_priv("someone-else");
        let model = UsmModel::new(
            other,
            b"alerts".to_vec(),
            Some(crate::security::usm::UsmLocalEngine {
                engine_id: [vec![0x80, 0x00, 0x01, 0x02, 0x03], vec![0x44; 12]].concat(),
                engine_boots: 9,
                engine_time: 321,
            }),
            std::sync::Arc::new(SystemClock),
            std::sync::Arc::new(SystemRng),
        );
        let raw = model
            .wrap_pdu(&Pdu::standard(StandardPduKind::SnmpV2Trap, 77, Vec::new()))
            .unwrap();
        let err = decode_notification(
            &raw,
            None,
            Some(&user),
            #[cfg(feature = "mib")]
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("configured user"), "{err}");
    }
}
