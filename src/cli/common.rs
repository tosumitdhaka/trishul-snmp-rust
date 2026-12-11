//! Shared CLI argument plumbing: security parsing, secret-via-env resolution,
//! notification varbind / value parsing, and version-specific flag validation
//!. Every error message is the reference's exact string —
//! the CLI tests pin them.
//!
//! `--auth-key-env`/`--priv-key-env` name an environment variable at runtime;
//! the passphrase is read from it here.
//! The clap `env` feature is not used because the variable name is a user
//! value, not a static attribute.

use std::net::Ipv4Addr;
use std::str::FromStr;

use crate::cli::args::{HiddenLocalEngineArgs, LocalEngineArgs, SecurityArgs, UsmArgs, V1TrapArgs};
use crate::mib::MibBundle;
use crate::security::usm::kdf::{AuthProtocol, PrivProtocol};
use crate::security::usm::{AuthKey, PrivKey, UsmLocalEngine, UsmUser};
use crate::target::Target;
use crate::types::oid::Oid;
use crate::types::value::SnmpValue;

/// The local-engine flag group, shared by the visible (trap) and hidden
/// (inform) variants so both can feed the same validation.
pub trait HasLocalEngine {
    /// The `--local-engine-id` value.
    fn local_engine_id(&self) -> Option<&str>;
    /// The `--local-engine-boots` value.
    fn local_engine_boots(&self) -> Option<i64>;
    /// The `--local-engine-time` value.
    fn local_engine_time(&self) -> Option<i64>;
}

impl HasLocalEngine for LocalEngineArgs {
    fn local_engine_id(&self) -> Option<&str> {
        self.local_engine_id.as_deref()
    }
    fn local_engine_boots(&self) -> Option<i64> {
        self.local_engine_boots
    }
    fn local_engine_time(&self) -> Option<i64> {
        self.local_engine_time
    }
}

impl HasLocalEngine for HiddenLocalEngineArgs {
    fn local_engine_id(&self) -> Option<&str> {
        self.local_engine_id.as_deref()
    }
    fn local_engine_boots(&self) -> Option<i64> {
        self.local_engine_boots
    }
    fn local_engine_time(&self) -> Option<i64> {
        self.local_engine_time
    }
}

/// A validated v1/v2c or v3 security configuration.
#[derive(Clone)]
pub enum CliSecurity {
    /// v1/v2c community security.
    Community {
        /// The effective community (default "public").
        community: String,
        /// The wire version ("1" or "2c").
        version: String,
    },
    /// v3 USM security.
    V3 {
        /// The validated user.
        user: UsmUser,
        /// Context name bytes.
        context_name: Vec<u8>,
        /// Optional ScopedPDU contextEngineID override (RFC 3413 proxy polling).
        context_engine_id: Option<Vec<u8>>,
        /// Sender-authoritative engine for traps, when supplied.
        local_engine: Option<UsmLocalEngine>,
    },
}

/// A validated listener security configuration
///.
#[derive(Clone)]
pub enum ListenerCliSecurity {
    /// v1/v2c community listener; `None` allows every community.
    Community {
        /// Normalized community allow-list (empty entries dropped).
        communities: Option<Vec<String>>,
    },
    /// v3 USM listener.
    V3 {
        /// The validated user.
        user: UsmUser,
        /// The required sender-authoritative local engine.
        local_engine: UsmLocalEngine,
    },
}

impl std::fmt::Debug for CliSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Community { version, .. } => f
                .debug_struct("Community")
                .field("community", &"<redacted>")
                .field("version", version)
                .finish(),
            Self::V3 {
                user,
                context_name,
                context_engine_id,
                local_engine,
            } => f
                .debug_struct("V3")
                .field("user", user)
                .field("context_name", context_name)
                .field("context_engine_id", context_engine_id)
                .field("local_engine", local_engine)
                .finish(),
        }
    }
}

impl std::fmt::Debug for ListenerCliSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Community { communities } => f
                .debug_struct("Community")
                .field(
                    "communities",
                    &communities
                        .as_ref()
                        .map(|list| vec!["<redacted>"; list.len()]),
                )
                .finish(),
            Self::V3 { user, local_engine } => f
                .debug_struct("V3")
                .field("user", user)
                .field("local_engine", local_engine)
                .finish(),
        }
    }
}

/// Builds the validated v1/v2c/v3 security configuration from CLI arguments
///.
#[cfg(test)]
pub fn parse_cli_security(
    security: &SecurityArgs,
    context_name: &str,
    require_local_engine: bool,
    allow_local_engine: bool,
    local_engine: &impl HasLocalEngine,
) -> Result<CliSecurity, String> {
    parse_cli_security_with_context_engine_id(
        security,
        context_name,
        None,
        require_local_engine,
        allow_local_engine,
        local_engine,
    )
}

/// Builds the validated v1/v2c/v3 security configuration from CLI arguments,
/// including an optional `-E` / `--context-engine-id` hex override.
pub fn parse_cli_security_with_context_engine_id(
    security: &SecurityArgs,
    context_name: &str,
    context_engine_id: Option<&str>,
    require_local_engine: bool,
    allow_local_engine: bool,
    local_engine: &impl HasLocalEngine,
) -> Result<CliSecurity, String> {
    if security.snmp_version == "3" {
        if security.community.is_some() {
            return Err("--community is invalid with --snmp-version 3".to_string());
        }
        let context_engine_id = match context_engine_id {
            Some(raw) => {
                let bytes = parse_hex_bytes(raw)?;
                if bytes.is_empty() {
                    return Err("--context-engine-id cannot be empty".to_string());
                }
                Some(bytes)
            }
            None => None,
        };
        let local_engine = parse_local_engine(
            local_engine,
            require_local_engine,
            allow_local_engine,
            "trap",
        )?;
        let user = parse_v3_user(&security.usm)?;
        Ok(CliSecurity::V3 {
            user,
            context_name: context_name.as_bytes().to_vec(),
            context_engine_id,
            local_engine,
        })
    } else {
        if context_engine_id.is_some() {
            return Err(format!(
                "--context-engine-id is invalid with --snmp-version {}",
                security.snmp_version
            ));
        }
        let community = parse_community_cli_security(security, context_name, local_engine)?;
        Ok(CliSecurity::Community {
            community,
            version: security.snmp_version.clone(),
        })
    }
}

/// Builds the validated listener security configuration
///.
pub fn parse_listener_cli_security(
    snmp_version: &str,
    communities: &[String],
    usm: &UsmArgs,
    local_engine: &impl HasLocalEngine,
) -> Result<ListenerCliSecurity, String> {
    if snmp_version == "3" {
        if !communities.is_empty() {
            return Err("--community is invalid with --snmp-version 3".to_string());
        }
        let user = parse_v3_user(usm)?;
        let local_engine = parse_local_engine(local_engine, true, true, "listener")?;
        Ok(ListenerCliSecurity::V3 {
            user,
            local_engine: local_engine.expect("required by the call above"),
        })
    } else {
        reject_community_usm_flags(usm, snmp_version)?;
        if local_engine_supplied(local_engine) {
            return Err(format!(
                "--local-engine-* options are invalid with --snmp-version {snmp_version}"
            ));
        }
        let normalized: Vec<String> = communities
            .iter()
            .filter(|c| !c.is_empty())
            .cloned()
            .collect();
        let communities = if normalized.is_empty() {
            None
        } else {
            Some(normalized)
        };
        Ok(ListenerCliSecurity::Community { communities })
    }
}

/// Builds the optional v3 user for offline decode commands
///.
pub fn parse_decode_notification_user(
    snmp_version: &str,
    usm: &UsmArgs,
) -> Result<Option<UsmUser>, String> {
    if snmp_version == "3" {
        return Ok(Some(parse_v3_user(usm)?));
    }
    reject_community_usm_flags(usm, snmp_version)?;
    Ok(None)
}

/// Validates SNMP-version-specific flag mixing for the trap command
///.
pub fn validate_trap_version_flags(
    snmp_version: &str,
    notification: &Option<String>,
    uptime: u32,
    v1_trap: &V1TrapArgs,
) -> Result<(), String> {
    if snmp_version == "1" {
        if notification.is_some() {
            return Err(
                "a positional notification OID is invalid with --snmp-version 1; use --enterprise"
                    .to_string(),
            );
        }
        if uptime != 0 {
            return Err("--uptime is invalid with --snmp-version 1; use --timestamp".to_string());
        }
        if v1_trap.enterprise.is_none() {
            return Err("--enterprise is required with --snmp-version 1".to_string());
        }
        return Ok(());
    }
    if v1_trap.enterprise.is_some() {
        return Err("--enterprise requires --snmp-version 1".to_string());
    }
    if v1_trap.agent_addr.is_some() {
        return Err("--agent-addr requires --snmp-version 1".to_string());
    }
    if v1_trap.generic_trap.is_some() {
        return Err("--generic-trap requires --snmp-version 1".to_string());
    }
    if v1_trap.specific_trap.is_some() {
        return Err("--specific-trap requires --snmp-version 1".to_string());
    }
    if v1_trap.timestamp.is_some() {
        return Err("--timestamp requires --snmp-version 1".to_string());
    }
    Ok(())
}

/// Fails fast when an inform is requested over SNMPv1
///.
pub fn validate_inform_version(snmp_version: &str) -> Result<(), String> {
    if snmp_version == "1" {
        return Err("SNMPv1 has no inform operations — use trap".to_string());
    }
    Ok(())
}

/// Parses repeated CLI notification varbind specifications
///. Varbind OIDs are resolved eagerly
/// to numeric targets so symbolic-resolution failures surface before the
/// network connect, like the reference.
pub fn parse_notification_varbinds(
    values: &[String],
    bundle: Option<&MibBundle>,
) -> Result<Vec<(Target, SnmpValue)>, String> {
    values
        .iter()
        .map(|value| parse_notification_varbind(value, bundle))
        .collect()
}

/// Parses a single `OID=TYPE:VALUE` notification varbind specification
///.
pub fn parse_notification_varbind(
    value: &str,
    bundle: Option<&MibBundle>,
) -> Result<(Target, SnmpValue), String> {
    let (oid_text, sep, value_spec) = partition_once(value, '=');
    let oid_target = oid_text.trim();
    if sep.is_empty() || oid_target.is_empty() {
        return Err(format!("Varbind must use OID=TYPE:VALUE form: {value}"));
    }
    let target = resolve_oid_target(oid_target, bundle)?;
    let snmp_value = parse_snmp_value(value_spec.trim(), bundle)?;
    Ok((Target::Numeric(target), snmp_value))
}

/// Parses a typed CLI value specification.
pub fn parse_snmp_value(value: &str, bundle: Option<&MibBundle>) -> Result<SnmpValue, String> {
    let (type_name, sep, raw_value) = partition_once(value, ':');
    let normalized_type = type_name.trim().to_lowercase();
    if normalized_type.is_empty() {
        return Err(format!("Value type cannot be empty: {value}"));
    }
    if normalized_type == "null" {
        if !sep.is_empty() && !raw_value.trim().is_empty() {
            return Err("null values must not include a payload".to_string());
        }
        return Ok(SnmpValue::Null);
    }
    if sep.is_empty() {
        return Err(format!("Value must use TYPE:VALUE form: {value}"));
    }
    match normalized_type.as_str() {
        "int" | "integer" => {
            let v = parse_int(raw_value, "integer")?;
            let v32 = i32::try_from(v)
                .map_err(|_| format!("Integer out of 32-bit range: {raw_value}"))?;
            Ok(SnmpValue::Integer(v32))
        }
        // The reference encodes the raw (untrimmed) payload for str/string.
        "str" | "string" => Ok(SnmpValue::OctetString(raw_value.as_bytes().to_vec())),
        "hex" => Ok(SnmpValue::OctetString(parse_hex_bytes(raw_value)?)),
        "oid" => Ok(SnmpValue::ObjectIdentifier(Box::new(resolve_oid_target(
            raw_value.trim(),
            bundle,
        )?))),
        "ip" | "ip-address" => {
            let addr = Ipv4Addr::from_str(raw_value.trim())
                .map_err(|_| format!("Invalid IP address: {value}"))?;
            Ok(SnmpValue::IpAddress(addr))
        }
        "counter32" => Ok(SnmpValue::Counter32(parse_non_negative_u32(
            raw_value,
            "counter32",
        )?)),
        "gauge32" => Ok(SnmpValue::Gauge32(parse_non_negative_u32(
            raw_value, "gauge32",
        )?)),
        "timeticks" => Ok(SnmpValue::TimeTicks(parse_non_negative_u32(
            raw_value,
            "timeticks",
        )?)),
        "opaque" => Ok(SnmpValue::Opaque(parse_hex_bytes(raw_value)?)),
        "counter64" => Ok(SnmpValue::Counter64(parse_non_negative_u64(
            raw_value,
            "counter64",
        )?)),
        _ => Err(format!("Unsupported value type: {}", type_name.trim())),
    }
}

/// Resolves a numeric or symbolic OID target for CLI inputs
///.
pub fn resolve_oid_target(target: &str, bundle: Option<&MibBundle>) -> Result<Oid, String> {
    if target.contains("::") {
        let bundle = bundle.ok_or_else(|| format!("Symbolic OID requires --bundle: {target}"))?;
        let parsed = Target::from_str(target).map_err(|e| e.to_string())?;
        bundle.resolve(&parsed).map_err(|e| e.to_string())
    } else {
        Oid::parse(target).map_err(|e| e.to_string())
    }
}

/// Parses raw hex bytes while tolerating common separators
///.
pub fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, String> {
    let mut normalized = value.trim().to_string();
    if let Some(rest) = normalized
        .strip_prefix("0x")
        .or_else(|| normalized.strip_prefix("0X"))
    {
        normalized = rest.to_string();
    }
    for separator in [' ', '\n', '\r', '\t', ':', '-'] {
        normalized = normalized.replace(separator, "");
    }
    if !normalized.is_ascii() {
        return Err(format!("Invalid hex payload: {value}"));
    }
    if !normalized.len().is_multiple_of(2) {
        return Err(format!(
            "Hex payload must contain an even number of digits: {value}"
        ));
    }
    (0..normalized.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&normalized[i..i + 2], 16)
                .map_err(|_| format!("Invalid hex payload: {value}"))
        })
        .collect()
}

/// The v3 user parse + key validation.
fn parse_v3_user(usm: &UsmArgs) -> Result<UsmUser, String> {
    let username = usm
        .username
        .clone()
        .ok_or("--username is required with --snmp-version 3")?;
    let auth_protocol = parse_auth_protocol(&usm.auth_protocol)?;
    let priv_protocol = parse_priv_protocol(&usm.priv_protocol)?;
    let auth_key = resolve_secret(&usm.auth_key, &usm.auth_key_env, "auth")?;
    let priv_key = resolve_secret(&usm.priv_key, &usm.priv_key_env, "priv")?;

    if auth_protocol == AuthProtocol::None {
        if auth_key.is_some() {
            return Err(
                "--auth-key and --auth-key-env require --auth-protocol to be md5, sha1, sha224, sha256, sha384, or sha512"
                    .to_string(),
            );
        }
    } else if auth_key.is_none() {
        return Err("SNMPv3 auth requires exactly one of --auth-key or --auth-key-env".to_string());
    }

    if priv_protocol == PrivProtocol::None {
        if priv_key.is_some() {
            return Err(
                "--priv-key and --priv-key-env require --priv-protocol to be aes128, aes192, aes256, or 3des-ede"
                    .to_string(),
            );
        }
    } else {
        if auth_protocol == AuthProtocol::None {
            return Err("--priv-protocol requires --auth-protocol to be enabled".to_string());
        }
        if priv_key.is_none() {
            return Err(
                "SNMPv3 privacy requires exactly one of --priv-key or --priv-key-env".to_string(),
            );
        }
    }

    UsmUser::new(
        username,
        auth_protocol,
        AuthKey::passphrase(auth_key.unwrap_or_default()),
        priv_protocol,
        PrivKey::passphrase(priv_key.unwrap_or_default()),
    )
    .map_err(|e| e.to_string())
}

/// The v1/v2c security parse with every v3-flag rejection
///.
fn parse_community_cli_security(
    security: &SecurityArgs,
    context_name: &str,
    local_engine: &impl HasLocalEngine,
) -> Result<String, String> {
    let version = &security.snmp_version;
    reject_community_usm_flags(&security.usm, version)?;
    if !context_name.is_empty() {
        return Err(format!(
            "--context-name is invalid with --snmp-version {version}"
        ));
    }
    if local_engine_supplied(local_engine) {
        return Err(format!(
            "--local-engine-* options are invalid with --snmp-version {version}"
        ));
    }
    Ok(security
        .community
        .clone()
        .unwrap_or_else(|| "public".to_string()))
}

/// The v3-flag-with-community-version rejections shared by the manager,
// listener, and decode paths (common.py `_parse_community_cli_security` /
/// `parse_listener_cli_security` / `parse_decode_notification_user`).
fn reject_community_usm_flags(usm: &UsmArgs, version: &str) -> Result<(), String> {
    if usm.username.is_some() {
        return Err(format!(
            "--username is invalid with --snmp-version {version}"
        ));
    }
    if usm.auth_protocol != "none" {
        return Err(format!(
            "--auth-protocol is invalid with --snmp-version {version}"
        ));
    }
    if usm.auth_key.is_some() || usm.auth_key_env.is_some() {
        return Err(format!(
            "--auth-key and --auth-key-env are invalid with --snmp-version {version}"
        ));
    }
    if usm.priv_protocol != "none" {
        return Err(format!(
            "--priv-protocol is invalid with --snmp-version {version}"
        ));
    }
    if usm.priv_key.is_some() || usm.priv_key_env.is_some() {
        return Err(format!(
            "--priv-key and --priv-key-env are invalid with --snmp-version {version}"
        ));
    }
    Ok(())
}

/// Resolves a secret from the inline flag or the named environment variable
///. The user names the variable: `--auth-key-env
/// TSNMP_AUTH` reads the passphrase from `$TSNMP_AUTH`.
fn resolve_secret(
    inline: &Option<String>,
    env_name: &Option<String>,
    label: &str,
) -> Result<Option<Vec<u8>>, String> {
    let flag = if label == "auth" {
        "auth-key"
    } else {
        "priv-key"
    };
    match (inline, env_name) {
        (Some(_), Some(_)) => Err(format!("Use only one of --{flag} or --{flag}-env")),
        (Some(value), None) => Ok(Some(value.clone().into_bytes())),
        (None, Some(var)) => match std::env::var(var) {
            Ok(value) => Ok(Some(value.into_bytes())),
            Err(_) => Err(format!(
                "Environment variable {var} is not set for SNMPv3 {label} credentials"
            )),
        },
        (None, None) => Ok(None),
    }
}

/// The local-engine parse. The usage string is
/// "trap" for the live notifier path and "listener" for the listen command.
fn parse_local_engine(
    args: &impl HasLocalEngine,
    required: bool,
    allowed: bool,
    usage: &str,
) -> Result<Option<UsmLocalEngine>, String> {
    let supplied = local_engine_supplied(args);
    if supplied && !allowed {
        return Err(format!(
            "--local-engine-* options are only valid for SNMPv3 {usage}"
        ));
    }
    if !supplied {
        if required {
            return Err(format!(
                "SNMPv3 {usage} requires --local-engine-id, --local-engine-boots, and --local-engine-time"
            ));
        }
        return Ok(None);
    }
    let Some(engine_id) = args.local_engine_id() else {
        return Err(format!("SNMPv3 {usage} requires --local-engine-id"));
    };
    let Some(engine_boots) = args.local_engine_boots() else {
        return Err(format!("SNMPv3 {usage} requires --local-engine-boots"));
    };
    let Some(engine_time) = args.local_engine_time() else {
        return Err(format!("SNMPv3 {usage} requires --local-engine-time"));
    };
    if engine_boots < 0 {
        return Err("--local-engine-boots cannot be negative".to_string());
    }
    if engine_time < 0 {
        return Err("--local-engine-time cannot be negative".to_string());
    }
    if engine_boots > i64::from(i32::MAX) {
        return Err(format!(
            "--local-engine-boots exceeds {}: {engine_boots}",
            i32::MAX
        ));
    }
    if engine_time > i64::from(i32::MAX) {
        return Err(format!(
            "--local-engine-time exceeds {}: {engine_time}",
            i32::MAX
        ));
    }
    let engine_id = parse_hex_bytes(engine_id)?;
    if engine_id.is_empty() {
        return Err("--local-engine-id cannot be empty".to_string());
    }
    Ok(Some(UsmLocalEngine {
        engine_id,
        engine_boots: u32::try_from(engine_boots)
            .map_err(|_| format!("--local-engine-boots out of range: {engine_boots}"))?,
        engine_time: u32::try_from(engine_time)
            .map_err(|_| format!("--local-engine-time out of range: {engine_time}"))?,
    }))
}

fn local_engine_supplied(args: &impl HasLocalEngine) -> bool {
    args.local_engine_id().is_some()
        || args.local_engine_boots().is_some()
        || args.local_engine_time().is_some()
}

/// Maps the reference's `_parse_int`.
fn parse_int(value: &str, field: &str) -> Result<i64, String> {
    value
        .trim()
        .parse::<i64>()
        .map_err(|_| format!("Invalid {field} value: {value}"))
}

/// Maps the reference's `_parse_non_negative_int` for u32 fields. Values the
/// u32 type cannot hold fail here (the reference's dataclasses accept them and
/// fail at encode; the typed `SnmpValue` enum cannot represent them — §8).
fn parse_non_negative_u32(value: &str, field: &str) -> Result<u32, String> {
    let parsed = value
        .trim()
        .parse::<i64>()
        .map_err(|_| format!("Invalid {field} value: {value}"))?;
    if parsed < 0 {
        return Err(format!("{field} cannot be negative: {value}"));
    }
    u32::try_from(parsed).map_err(|_| format!("{field} value out of range: {value}"))
}

/// Maps the reference's `_parse_non_negative_int` for the u64 counter64 field.
fn parse_non_negative_u64(value: &str, field: &str) -> Result<u64, String> {
    match value.trim().parse::<i64>() {
        Ok(parsed) if parsed < 0 => Err(format!("{field} cannot be negative: {value}")),
        Ok(parsed) => Ok(parsed as u64),
        Err(_) => value
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("Invalid {field} value: {value}")),
    }
}

fn parse_auth_protocol(value: &str) -> Result<AuthProtocol, String> {
    match value {
        "none" => Ok(AuthProtocol::None),
        "md5" => Ok(AuthProtocol::Md5),
        "sha1" => Ok(AuthProtocol::Sha1),
        "sha224" => Ok(AuthProtocol::Sha224),
        "sha256" => Ok(AuthProtocol::Sha256),
        "sha384" => Ok(AuthProtocol::Sha384),
        "sha512" => Ok(AuthProtocol::Sha512),
        _ => Err(format!("Unsupported auth protocol: {value}")),
    }
}

fn parse_priv_protocol(value: &str) -> Result<PrivProtocol, String> {
    match value {
        "none" => Ok(PrivProtocol::None),
        "des" => Err(
            "DES-CBC privacy is unavailable: tsnmp locks DES-CBC out; use aes128, aes192, aes256, or 3des-ede"
                .to_string(),
        ),
        "aes128" => Ok(PrivProtocol::Aes128),
        "aes192" => Ok(PrivProtocol::Aes192),
        "aes256" => Ok(PrivProtocol::Aes256),
        "3des-ede" => Ok(PrivProtocol::Des3Ede),
        _ => Err(format!("Unsupported privacy protocol: {value}")),
    }
}

/// Splits `text` at the first `separator`, returning the parts (an empty
/// separator marker means it was absent, mirroring Python's `partition`).
fn partition_once(text: &str, separator: char) -> (&str, &str, &str) {
    match text.find(separator) {
        Some(index) => (
            &text[..index],
            &text[index..index + separator.len_utf8()],
            &text[index + separator.len_utf8()..],
        ),
        None => (text, "", ""),
    }
}

#[cfg(test)]
#[path = "common_tests.rs"]
mod tests;
