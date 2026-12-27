//! Enum, `BITS`, `UNITS`, and RFC 2579 `DISPLAY-HINT` value enrichment.
//!
//! [`enrich_varbinds`] attaches symbolic names and value-rendering metadata to
//! each varbind when a [`MibBundle`] is available: enum labels render as
//! `up(1)`, `BITS` octet strings as `red(0) green(1)`, textual conventions with
//! RFC 2579 `DISPLAY-HINT` format integers and octet strings (scaled decimals,
//! MAC addresses, IPv4, `DateAndTime`, ASCII/UTF-8), `OBJECT IDENTIFIER` values
//! translate to symbolic form, and `UNITS` clauses are attached for consumers.
//! Without a bundle, only the raw display string is populated.

use std::collections::BTreeMap;

use crate::mib::MibBundle;
use crate::types::value::SnmpValue;
use crate::types::varbind::{OidMatch, VarBind, VarBindEnrichment};

/// Attaches symbolic names and value metadata when a bundle is available.
pub fn enrich_varbinds(bundle: Option<&MibBundle>, varbinds: Vec<VarBind>) -> Vec<VarBind> {
    if bundle.is_none() {
        // Fresh varbinds, exactly like render.py:22–30: enrichment fields are
        // reset (a caller re-enriching an already-enriched varbind loses the
        // stale metadata), only the raw display string is populated.
        return varbinds
            .into_iter()
            .map(|mut varbind| {
                let dv = varbind.value.to_string();
                varbind.enrichment = Some(Box::new(VarBindEnrichment {
                    display_value: Some(dv),
                    ..Default::default()
                }));
                varbind
            })
            .collect();
    }
    let bundle = bundle.expect("checked above");

    let mut enriched = Vec::with_capacity(varbinds.len());
    for mut varbind in varbinds {
        let match_ = bundle.lookup(&varbind.oid).ok();
        let node = match_
            .as_ref()
            .and_then(|m| bundle.resolve_node(&m.module, &m.symbol));
        let enum_label = match (&varbind.value, &match_) {
            (SnmpValue::Integer(value), Some(match_)) => {
                resolve_enum_label(bundle, match_, i64::from(*value))
            }
            _ => None,
        };
        let display_name = match_
            .as_ref()
            .map(|m| bundle.display_symbolic_from_match(m));
        let display_value = render_value(bundle, &varbind, match_.as_ref(), enum_label.as_deref());
        varbind.enrichment = Some(Box::new(VarBindEnrichment {
            matched: match_,
            display_name,
            display_value: Some(display_value),
            enum_label,
            units: node.and_then(|n| n.units.clone()),
        }));
        enriched.push(varbind);
    }
    enriched
}

/// The rendered value text for a varbind.
fn render_value(
    bundle: &MibBundle,
    varbind: &VarBind,
    match_: Option<&OidMatch>,
    enum_label: Option<&str>,
) -> String {
    let display_hint = match_.and_then(|m| resolve_display_hint(bundle, m));
    match &varbind.value {
        SnmpValue::ObjectIdentifier(oid) => bundle
            .display_symbolic(oid)
            .unwrap_or_else(|_| varbind.value.to_string()),
        SnmpValue::Integer(value) if enum_label.is_some() => {
            format!("{}({value})", enum_label.expect("checked above"))
        }
        SnmpValue::Integer(value) => display_hint
            .and_then(|hint| format_integer_display_hint(i128::from(*value), hint))
            .unwrap_or_else(|| varbind.value.to_string()),
        SnmpValue::Gauge32(value) | SnmpValue::Counter32(value) => display_hint
            .and_then(|hint| format_integer_display_hint(i128::from(*value), hint))
            .unwrap_or_else(|| varbind.value.to_string()),
        SnmpValue::Counter64(value) => display_hint
            .and_then(|hint| format_integer_display_hint(i128::from(*value), hint))
            .unwrap_or_else(|| varbind.value.to_string()),
        SnmpValue::OctetString(bytes) if match_.is_some() => {
            let match_ = match_.expect("checked above");
            let bits = resolve_bits_labels(bundle, match_, bytes);
            if let Some(bits) = bits.filter(|bits| !bits.is_empty()) {
                return bits
                    .iter()
                    .map(|(label, bit)| format!("{label}({bit})"))
                    .collect::<Vec<_>>()
                    .join(" ");
            }
            if let Some(formatted) =
                display_hint.and_then(|hint| format_octet_display_hint(bytes, hint))
            {
                return formatted;
            }
            varbind.value.to_string()
        }
        _ => varbind.value.to_string(),
    }
}

/// Resolves the RFC 2579 `DISPLAY-HINT` clause from the node's textual
/// convention type record, if any.
fn resolve_display_hint<'a>(bundle: &'a MibBundle, match_: &OidMatch) -> Option<&'a str> {
    let node = resolve_node(bundle, match_)?;
    let syntax = node.syntax.as_deref()?;
    let base_syntax = syntax.split('(').next().unwrap_or(syntax).trim();
    let type_record = bundle.resolve_type(&match_.module, base_syntax)?;
    type_record
        .display_hint
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
}

/// Formats an integer according to an RFC 2579 §3.1 integer `DISPLAY-HINT`:
/// `d`, `d-<N>`, `x`, `o`, or `b`. Returns `None` if `hint` is malformed.
pub(crate) fn format_integer_display_hint(value: i128, hint: &str) -> Option<String> {
    let hint = hint.trim();
    if hint == "d" {
        return Some(value.to_string());
    }
    if let Some(scale_str) = hint.strip_prefix("d-") {
        if scale_str.is_empty() || !scale_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let scale: usize = scale_str.parse().ok()?;
        if scale == 0 {
            return Some(value.to_string());
        }
        if scale > 38 {
            return None;
        }
        let neg = value < 0;
        let digits = value.unsigned_abs().to_string();
        let formatted = if digits.len() <= scale {
            let zeros = scale - digits.len();
            format!("0.{}{digits}", "0".repeat(zeros))
        } else {
            let split = digits.len() - scale;
            format!("{}.{}", &digits[..split], &digits[split..])
        };
        return Some(if neg {
            format!("-{formatted}")
        } else {
            formatted
        });
    }
    match hint {
        "x" => {
            if value < 0 {
                Some(format!("-{:x}", value.unsigned_abs()))
            } else {
                Some(format!("{value:x}"))
            }
        }
        "o" => {
            if value < 0 {
                Some(format!("-{:o}", value.unsigned_abs()))
            } else {
                Some(format!("{value:o}"))
            }
        }
        "b" => {
            if value < 0 {
                Some(format!("-{:b}", value.unsigned_abs()))
            } else {
                Some(format!("{value:b}"))
            }
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
struct OctetFormatSpec {
    repeat_from_octet: bool,
    length: usize,
    format: char,
    separator: Option<char>,
    terminator: Option<char>,
}

fn parse_octet_display_hint(hint: &str) -> Option<Vec<OctetFormatSpec>> {
    let chars: Vec<char> = hint.chars().collect();
    let mut i = 0;
    let mut specs = Vec::new();
    while i < chars.len() {
        let repeat_from_octet = if chars[i] == '*' {
            i += 1;
            true
        } else {
            false
        };
        let len_start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        if i == len_start {
            return None;
        }
        let len_str: String = chars[len_start..i].iter().collect();
        let length: usize = len_str.parse().ok()?;
        if length == 0 {
            return None;
        }
        if i >= chars.len() {
            return None;
        }
        let format = chars[i];
        if !matches!(format, 'x' | 'd' | 'o' | 'a' | 't') {
            return None;
        }
        i += 1;

        let separator = if i < chars.len() && !chars[i].is_ascii_digit() && chars[i] != '*' {
            let sep = chars[i];
            i += 1;
            Some(sep)
        } else {
            None
        };

        let terminator = if repeat_from_octet
            && separator.is_some()
            && i < chars.len()
            && !chars[i].is_ascii_digit()
            && chars[i] != '*'
        {
            let term = chars[i];
            i += 1;
            Some(term)
        } else {
            None
        };

        specs.push(OctetFormatSpec {
            repeat_from_octet,
            length,
            format,
            separator,
            terminator,
        });
    }
    if specs.is_empty() { None } else { Some(specs) }
}

/// Formats an octet string according to an RFC 2579 §3.1 octet-string
/// `DISPLAY-HINT` (e.g., `1x:` for MAC addresses, `1d.` for IPv4,
/// `2d-1d-1d,1d:1d:1d.1d` for `DateAndTime`, `255a` for ASCII, `255t` for UTF-8).
/// Returns `None` if `hint` is malformed or incompatible with `bytes`.
pub(crate) fn format_octet_display_hint(bytes: &[u8], hint: &str) -> Option<String> {
    let specs = parse_octet_display_hint(hint.trim())?;
    if bytes.is_empty() {
        return Some(String::new());
    }

    let mut out = String::with_capacity(bytes.len() * 3);
    let mut pos = 0usize;
    let mut spec_idx = 0usize;

    while pos < bytes.len() {
        let spec = specs[spec_idx.min(specs.len() - 1)];
        spec_idx = spec_idx.saturating_add(1);

        let repeat_times = if spec.repeat_from_octet {
            let count = usize::from(bytes[pos]);
            pos += 1;
            count
        } else {
            1
        };

        if repeat_times == 0 {
            if pos < bytes.len()
                && let Some(term) = spec.terminator
            {
                out.push(term);
            }
            continue;
        }

        for rep in 0..repeat_times {
            if pos >= bytes.len() {
                break;
            }
            let take = spec.length.min(bytes.len() - pos);
            let slice = &bytes[pos..pos + take];
            pos += take;

            match spec.format {
                'x' => {
                    use std::fmt::Write as _;
                    for &b in slice {
                        let _ = write!(out, "{b:02x}");
                    }
                }
                'd' => {
                    if slice.len() > 16 {
                        return None;
                    }
                    let mut val = 0u128;
                    for &b in slice {
                        val = (val << 8) | u128::from(b);
                    }
                    use std::fmt::Write as _;
                    let _ = write!(out, "{val}");
                }
                'o' => {
                    if slice.len() > 16 {
                        return None;
                    }
                    let mut val = 0u128;
                    for &b in slice {
                        val = (val << 8) | u128::from(b);
                    }
                    use std::fmt::Write as _;
                    let _ = write!(out, "{val:o}");
                }
                'a' => {
                    if !slice.iter().all(u8::is_ascii) {
                        return None;
                    }
                    out.push_str(std::str::from_utf8(slice).ok()?);
                }
                't' => {
                    out.push_str(std::str::from_utf8(slice).ok()?);
                }
                _ => return None,
            }

            let is_last_rep = rep + 1 == repeat_times;
            if pos < bytes.len() {
                if is_last_rep && let Some(term) = spec.terminator {
                    out.push(term);
                } else if let Some(sep) = spec.separator {
                    out.push(sep);
                }
            }
        }
    }

    Some(out)
}

/// Resolves the enum label for an INTEGER value: the node's
/// inline `enums` map first, then the node's enum constraints, then the
/// imported textual convention's enum constraints.
fn resolve_enum_label(bundle: &MibBundle, match_: &OidMatch, value: i64) -> Option<String> {
    let node = resolve_node(bundle, match_)?;

    if let Some(label) = node
        .enums
        .as_ref()
        .and_then(|enums| enum_label_from_map(enums, value))
    {
        return Some(label);
    }

    if let Some(label) = enum_label_from_constraints(node.constraints.as_ref(), value) {
        return Some(label);
    }

    let syntax = node.syntax.as_ref()?;
    let type_record = bundle.resolve_type(&match_.module, syntax)?;
    enum_label_from_constraints(type_record.constraints.as_ref(), value)
}

/// Resolves `(label, bit)` pairs for set bits when `match_` owns a BITS
/// object. BITS octet strings encode bit 0 as the most
/// significant bit of the first byte. `None` for non-BITS objects.
fn resolve_bits_labels(
    bundle: &MibBundle,
    match_: &OidMatch,
    value: &[u8],
) -> Option<Vec<(String, u32)>> {
    let node = resolve_node(bundle, match_)?;
    let enum_map = bits_enum_map(bundle, match_, node)?;
    if enum_map.is_empty() {
        return None;
    }

    let mut labels = Vec::new();
    for (byte_index, byte) in value.iter().enumerate() {
        for bit in 0..8 {
            if byte & (1 << (7 - bit)) != 0 {
                let bit_number = (byte_index * 8 + bit) as i64;
                if let Some(label) = enum_label_from_map(&enum_map, bit_number) {
                    labels.push((label, (byte_index * 8 + bit) as u32));
                }
            }
        }
    }
    Some(labels)
}

/// Resolves the label→bit map for a BITS object: the
/// node's inline `enums` when it is a BITS node, the node's bits constraints,
/// or the imported textual convention's bits constraints.
fn bits_enum_map(
    bundle: &MibBundle,
    match_: &OidMatch,
    node: &crate::mib::model::MibNode,
) -> Option<BTreeMap<String, i64>> {
    if node.enums.is_some() && is_bits_node(bundle, match_, node) {
        return node.enums.clone();
    }
    if constraint_kind(node.constraints.as_ref()) == Some("bits") {
        return constraint_enum_map(node.constraints.as_ref());
    }
    let syntax = node.syntax.as_ref()?;
    let type_record = bundle.resolve_type(&match_.module, syntax)?;
    if constraint_kind(type_record.constraints.as_ref()) == Some("bits") {
        return constraint_enum_map(type_record.constraints.as_ref());
    }
    None
}

/// Whether `node` is a BITS object: inline BITS syntax or
/// bits constraints, or a textual convention whose base type is BITS.
fn is_bits_node(bundle: &MibBundle, match_: &OidMatch, node: &crate::mib::model::MibNode) -> bool {
    if node.syntax.as_deref() == Some("BITS")
        || constraint_kind(node.constraints.as_ref()) == Some("bits")
    {
        return true;
    }
    let Some(syntax) = node.syntax.as_ref() else {
        return false;
    };
    let Some(type_record) = bundle.resolve_type(&match_.module, syntax) else {
        return false;
    };
    type_record.base_type.as_deref() == Some("BITS")
        || constraint_kind(type_record.constraints.as_ref()) == Some("bits")
}

/// The `kind` field of a constraint object.
fn constraint_kind(constraints: Option<&serde_json::Value>) -> Option<&str> {
    constraints?.as_object()?.get("kind")?.as_str()
}

// Builds a label→number map from enum/bits constraint data (render.py:
/// 195–212).
fn constraint_enum_map(constraints: Option<&serde_json::Value>) -> Option<BTreeMap<String, i64>> {
    let kind = constraint_kind(constraints)?;
    if kind != "enum" && kind != "bits" {
        return None;
    }
    let data = constraints?.as_object()?.get("data")?;
    let data = data.as_array()?;
    let mut result = BTreeMap::new();
    for item in data {
        if let Some((label, number)) = constraint_pair(item) {
            result.insert(label, number);
        }
    }
    if result.is_empty() {
        None
    } else {
        Some(result)
    }
}

/// Extracts a `[label, number]` pair from one constraint-data item, skipping
/// malformed items the way the reference does. Numbers
/// accept JSON booleans (`isinstance(item[1], int)` in Python — `true` is an
/// int subclass, so `["up", true]` maps `up` → 1).
fn constraint_pair(item: &serde_json::Value) -> Option<(String, i64)> {
    let pair = item.as_array()?;
    if pair.len() != 2 {
        return None;
    }
    let label = pair[0].as_str()?;
    let number = pair[1]
        .as_i64()
        .or_else(|| pair[1].as_bool().map(i64::from));
    Some((label.to_string(), number?))
}

/// Resolves the label for `value` from a label→number map.
fn enum_label_from_map(enums: &BTreeMap<String, i64>, value: i64) -> Option<String> {
    enums
        .iter()
        .find_map(|(label, number)| (*number == value).then(|| label.clone()))
}

/// Resolves the label for `value` from an enum constraint.
fn enum_label_from_constraints(
    constraints: Option<&serde_json::Value>,
    value: i64,
) -> Option<String> {
    let kind = constraint_kind(constraints)?;
    if kind != "enum" {
        return None;
    }
    let data = constraints?.as_object()?.get("data")?;
    let data = data.as_array()?;
    for item in data {
        if let Some((label, number)) = constraint_pair(item)
            && number == value
        {
            return Some(label);
        }
    }
    None
}

/// The object or notification node behind a match.
fn resolve_node<'a>(
    bundle: &'a MibBundle,
    match_: &OidMatch,
) -> Option<&'a crate::mib::model::MibNode> {
    bundle.resolve_node(&match_.module, &match_.symbol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use serde_json::json;

    use crate::mib::model::normalize_module_payload;
    use crate::mib::registry::RegistryInner;
    use crate::types::oid::Oid;

    /// Builds an in-memory bundle from module payloads (the reference's
    // `_bundle_from_payloads`, test_mib_internals.py:120–131).
    fn bundle_from_payloads(payloads: &[&serde_json::Value]) -> MibBundle {
        let mut modules = BTreeMap::new();
        for payload in payloads {
            let record = normalize_module_payload(payload, Path::new("/virtual"))
                .expect("test payload is valid");
            modules.insert(record.module.clone(), record);
        }
        MibBundle::new(
            RegistryInner::new(modules, BTreeMap::new()),
            PathBuf::from("/virtual"),
        )
    }

    /// The reference's `_match` helper: a
    /// hand-rolled `OidMatch` keyed by symbol.
    fn match_for(symbol: &str, module: &str) -> OidMatch {
        let base_oid = match symbol {
            "status" => Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1]).unwrap(),
            "peerTarget" => Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 2]).unwrap(),
            "statusNotice" => Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 10]).unwrap(),
            "portFlags" => Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1]).unwrap(),
            _ => Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 99]).unwrap(),
        };
        OidMatch {
            oid: base_oid.clone(),
            module: module.to_string(),
            symbol: symbol.to_string(),
            matched_oid: base_oid,
            suffix: Vec::new(),
            class_name: None,
            object_type: None,
            nodetype: None,
        }
    }

    /// The APP-MIB payload builder.
    fn app_payload(
        syntax: Option<&str>,
        imports: Option<&serde_json::Value>,
        node_constraints: Option<&serde_json::Value>,
        include_local_type: bool,
    ) -> serde_json::Value {
        let imports = imports
            .cloned()
            .unwrap_or_else(|| json!({"ENUM-TC": ["TruthValue"]}));
        let mut payload = crate::mib::model::tests::test_base_module("APP-MIB", &imports);
        let mut status_node = json!({
            "oid": "1.3.6.1.4.1.99999.1",
            "oid_path": [1, 3, 6, 1, 4, 1, 99999, 1],
            "object_type": "OBJECT-TYPE",
            "class": "objecttype",
            "nodetype": "scalar",
            "max_access": "read-only",
            "status": "current",
        });
        if let Some(syntax) = syntax {
            status_node["syntax"] = serde_json::Value::String(syntax.to_string());
        }
        if let Some(constraints) = node_constraints {
            status_node["constraints"] = constraints.clone();
        }
        payload["objects"] = json!({
            "status": status_node,
            "peerTarget": {
                "oid": "1.3.6.1.4.1.99999.2",
                "oid_path": [1, 3, 6, 1, 4, 1, 99999, 2],
                "object_type": "OBJECT-TYPE",
                "class": "objecttype",
                "nodetype": "scalar",
                "syntax": "OBJECT IDENTIFIER",
                "max_access": "read-only",
                "status": "current",
            },
        });
        payload["notifications"] = json!({
            "statusNotice": {
                "oid": "1.3.6.1.4.1.99999.10",
                "oid_path": [1, 3, 6, 1, 4, 1, 99999, 10],
                "object_type": "NOTIFICATION-TYPE",
                "class": "notificationtype",
                "status": "current",
            }
        });
        if include_local_type {
            payload["types"] = json!({
                "LocalFlag": {
                    "class": "textualconvention",
                    "base_type": "Integer32",
                    "status": "current",
                }
            });
        }
        payload
    }

    fn base_module(module: &str) -> serde_json::Value {
        crate::mib::model::tests::test_base_module(module, &json!({}))
    }

    #[test]
    fn render_enum_helpers_cover_missing_node_missing_type_and_invalid_constraints() {
        let no_syntax_bundle = bundle_from_payloads(&[&app_payload(None, None, None, false)]);
        let missing_type_bundle = bundle_from_payloads(&[&app_payload(
            Some("MissingType"),
            Some(&json!({})),
            None,
            false,
        )]);
        let constrained_bundle = bundle_from_payloads(&[&app_payload(
            None,
            None,
            Some(&json!({"kind": "enum", "data": [["up", 1]]})),
            false,
        )]);

        assert_eq!(
            resolve_node(&no_syntax_bundle, &match_for("statusNotice", "APP-MIB"))
                .unwrap()
                .name,
            "statusNotice"
        );
        assert!(resolve_node(&no_syntax_bundle, &match_for("status", "MISSING")).is_none());
        assert_eq!(
            resolve_enum_label(&no_syntax_bundle, &match_for("missing", "APP-MIB"), 1),
            None
        );
        assert_eq!(
            resolve_enum_label(&no_syntax_bundle, &match_for("status", "APP-MIB"), 1),
            None
        );
        assert_eq!(
            resolve_enum_label(&missing_type_bundle, &match_for("status", "APP-MIB"), 1),
            None
        );
        assert_eq!(
            resolve_enum_label(&constrained_bundle, &match_for("status", "APP-MIB"), 1),
            Some("up".to_string())
        );

        assert_eq!(
            enum_label_from_constraints(Some(&json!({"kind": "range", "data": []})), 1),
            None
        );
        assert_eq!(
            enum_label_from_constraints(Some(&json!({"kind": "enum", "data": [["up", 1]]})), 2),
            None
        );
    }

    #[test]
    fn bits_helpers_cover_missing_nodes_and_non_bits_objects() {
        let bundle = bundle_from_payloads(&[&app_payload(Some("INTEGER"), None, None, false)]);

        assert_eq!(
            resolve_bits_labels(&bundle, &match_for("missing", "APP-MIB"), b"\x80"),
            None
        );
        assert_eq!(
            resolve_bits_labels(&bundle, &match_for("status", "APP-MIB"), b"\x80"),
            None
        );
        assert_eq!(
            constraint_enum_map(Some(&json!({"kind": "range", "data": []}))),
            None
        );
        assert_eq!(
            constraint_enum_map(Some(&json!({"kind": "enum", "data": "bad"}))),
            None
        );
        assert_eq!(constraint_enum_map(None), None);
        assert_eq!(constraint_kind(Some(&json!({"kind": 3}))), None);
        assert_eq!(enum_label_from_map(&BTreeMap::new(), 1), None);
    }

    #[test]
    fn constraint_scan_skips_malformed_items_and_accepts_bools() {
        // Python's constraint scan skips malformed items instead of aborting
        // (render.py:204–211, 235–243), and `isinstance(item[1], int)`
        // accepts JSON booleans (a Python bool is an int subclass).
        let constraints = json!({
            "kind": "enum",
            "data": [["up", 1], "bad", [1, 2], [null, 3], ["down", true], ["dup", 1]]
        });
        let map = constraint_enum_map(Some(&constraints)).expect("map builds");
        assert_eq!(map.get("up"), Some(&1));
        assert_eq!(map.get("down"), Some(&1), "bool true == int 1");
        assert!(!map.contains_key("bad"));
        // A later duplicate label overwrites the earlier entry.
        assert_eq!(map.get("dup"), Some(&1));

        assert_eq!(
            enum_label_from_constraints(
                Some(&json!({"kind": "enum", "data": ["bad", ["up", true]]})),
                1,
            ),
            Some("up".to_string())
        );
        // A non-enum constraint keeps returning None even with malformed data.
        assert_eq!(
            enum_label_from_constraints(Some(&json!({"kind": "range", "data": "bad"})), 1),
            None
        );
    }

    #[test]
    fn enrich_without_bundle_resets_preexisting_enrichment() {
        // render.py:22–30 builds fresh varbinds: a no-bundle enrichment of an
        // already-enriched varbind resets the stale metadata, keeping only the
        // raw display string.
        let input = VarBind {
            oid: Oid::from_arcs(&[1, 3, 6, 1]).unwrap(),
            value: SnmpValue::Integer(1),
            enrichment: Some(Box::new(crate::types::varbind::VarBindEnrichment {
                matched: Some(match_for("status", "APP-MIB")),
                display_name: Some("APP-MIB::status".to_string()),
                display_value: Some("stale".to_string()),
                enum_label: Some("up".to_string()),
                units: Some("bits".to_string()),
            })),
        };
        let enriched = enrich_varbinds(None, vec![input]);
        assert_eq!(enriched[0].matched(), None);
        assert_eq!(enriched[0].display_name(), None);
        assert_eq!(enriched[0].display_value(), Some("1"));
        assert_eq!(enriched[0].enum_label(), None);
        assert_eq!(enriched[0].units(), None);
    }

    #[test]
    fn bits_helpers_cover_inline_bits_and_tc_edges() {
        let inline_bits = app_payload(
            Some("BITS"),
            None,
            Some(&json!({"kind": "bits", "data": [["red", 0], ["green", 1]]})),
            false,
        );
        let inline_bundle = bundle_from_payloads(&[&inline_bits]);
        let inline_node = resolve_node(&inline_bundle, &match_for("status", "APP-MIB")).unwrap();
        assert_eq!(
            bits_enum_map(&inline_bundle, &match_for("status", "APP-MIB"), inline_node),
            Some(BTreeMap::from([
                ("red".to_string(), 0),
                ("green".to_string(), 1)
            ]))
        );

        let bare_bits = app_payload(Some("BITS"), None, None, false);
        let bare_bundle = bundle_from_payloads(&[&bare_bits]);
        let bare_node = resolve_node(&bare_bundle, &match_for("status", "APP-MIB")).unwrap();
        assert_eq!(
            bits_enum_map(&bare_bundle, &match_for("status", "APP-MIB"), bare_node),
            None
        );
        assert_eq!(
            resolve_bits_labels(&bare_bundle, &match_for("status", "APP-MIB"), b"\x80"),
            None
        );

        let no_syntax = bundle_from_payloads(&[&app_payload(None, None, None, false)]);
        let no_syntax_node = resolve_node(&no_syntax, &match_for("status", "APP-MIB")).unwrap();
        assert_eq!(
            bits_enum_map(&no_syntax, &match_for("status", "APP-MIB"), no_syntax_node),
            None
        );
        assert!(!is_bits_node(
            &no_syntax,
            &match_for("status", "APP-MIB"),
            no_syntax_node
        ));

        let mut tc_payload = base_module("BITS-TC");
        tc_payload["types"] = json!({
            "PortFlags": {
                "class": "textualconvention",
                "base_type": "BITS",
                "status": "current",
                "constraints": {"kind": "bits", "data": [["red", 0]]},
            }
        });
        let mut tc_app = base_module("APP-MIB");
        tc_app["imports"] = json!({"BITS-TC": ["PortFlags"]});
        tc_app["objects"] = json!({
            "portFlags": {
                "oid": "1.3.6.1.4.1.99999.1",
                "oid_path": [1, 3, 6, 1, 4, 1, 99999, 1],
                "object_type": "OBJECT-TYPE",
                "class": "objecttype",
                "nodetype": "scalar",
                "syntax": "PortFlags",
                "max_access": "read-only",
                "status": "current",
                "enums": {"red": 0, "green": 1},
            }
        });
        let tc_bundle = bundle_from_payloads(&[&tc_payload, &tc_app]);
        let tc_node = resolve_node(&tc_bundle, &match_for("portFlags", "APP-MIB")).unwrap();
        assert!(is_bits_node(
            &tc_bundle,
            &match_for("portFlags", "APP-MIB"),
            tc_node
        ));
        assert_eq!(
            bits_enum_map(&tc_bundle, &match_for("portFlags", "APP-MIB"), tc_node),
            Some(BTreeMap::from([
                ("red".to_string(), 0),
                ("green".to_string(), 1)
            ]))
        );
        assert_eq!(
            resolve_bits_labels(&tc_bundle, &match_for("portFlags", "APP-MIB"), b"\x80"),
            Some(vec![("red".to_string(), 0)])
        );
    }

    #[test]
    fn integer_display_hints_scale_and_format() {
        assert_eq!(format_integer_display_hint(42, "d").as_deref(), Some("42"));
        assert_eq!(
            format_integer_display_hint(1234, "d-2").as_deref(),
            Some("12.34")
        );
        assert_eq!(
            format_integer_display_hint(-5, "d-2").as_deref(),
            Some("-0.05")
        );
        assert_eq!(
            format_integer_display_hint(0, "d-2").as_deref(),
            Some("0.00")
        );
        assert_eq!(
            format_integer_display_hint(1234, "d-0").as_deref(),
            Some("1234")
        );
        assert_eq!(format_integer_display_hint(255, "x").as_deref(), Some("ff"));
        assert_eq!(
            format_integer_display_hint(-16, "x").as_deref(),
            Some("-10")
        );
        assert_eq!(format_integer_display_hint(64, "o").as_deref(), Some("100"));
        assert_eq!(
            format_integer_display_hint(10, "b").as_deref(),
            Some("1010")
        );
        assert_eq!(format_integer_display_hint(10, "d-"), None);
        assert_eq!(format_integer_display_hint(10, "z"), None);
    }

    #[test]
    fn octet_display_hints_cover_mac_ipv4_datetime_ascii_utf8_and_repeat() {
        // MAC address: 1x:
        assert_eq!(
            format_octet_display_hint(&[0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e], "1x:").as_deref(),
            Some("00:1a:2b:3c:4d:5e")
        );
        // IPv4: 1d.
        assert_eq!(
            format_octet_display_hint(&[192, 168, 1, 10], "1d.").as_deref(),
            Some("192.168.1.10")
        );
        // DateAndTime: 2d-1d-1d,1d:1d:1d.1d,1a1d:1d
        let dt = [0x07, 0xea, 12, 11, 15, 30, 45, 5, b'+', 8, 0];
        assert_eq!(
            format_octet_display_hint(&dt, "2d-1d-1d,1d:1d:1d.1d,1a1d:1d").as_deref(),
            Some("2026-12-11,15:30:45.5,+8:0")
        );
        // ASCII & UTF-8
        assert_eq!(
            format_octet_display_hint(b"eth0", "255a").as_deref(),
            Some("eth0")
        );
        assert_eq!(
            format_octet_display_hint("router-α".as_bytes(), "255t").as_deref(),
            Some("router-α")
        );
        // Non-ASCII falls back for 'a'
        assert_eq!(format_octet_display_hint(&[0xff, 0xfe], "255a"), None);
        // Invalid UTF-8 falls back for 't'
        assert_eq!(format_octet_display_hint(&[0xff, 0xfe], "255t"), None);
        // Repeat indicator '*' with separator and terminator
        assert_eq!(
            format_octet_display_hint(&[2, 10, 20, 30, 40], "*1d./1d:").as_deref(),
            Some("10.20/30:40")
        );
        // Malformed hints fall back cleanly
        assert_eq!(format_octet_display_hint(b"abc", ""), None);
        assert_eq!(format_octet_display_hint(b"abc", "0x:"), None);
        assert_eq!(format_octet_display_hint(b"abc", "1q:"), None);
    }

    #[test]
    fn enrich_varbinds_applies_display_hints_from_textual_conventions() {
        let payload = json!({
            "module": "HINT-MIB",
            "language": "SMIv2",
            "generated_by": "trishul-smi",
            "schema_version": "1.1",
            "imports": {},
            "objects": {
                "tempC": {
                    "oid": "1.3.6.1.4.1.99999.1",
                    "object_type": "OBJECT-TYPE",
                    "class": "objecttype",
                    "syntax": "TenthsC"
                },
                "macAddr": {
                    "oid": "1.3.6.1.4.1.99999.2",
                    "object_type": "OBJECT-TYPE",
                    "class": "objecttype",
                    "syntax": "MacAddress"
                },
                "badHintObj": {
                    "oid": "1.3.6.1.4.1.99999.3",
                    "object_type": "OBJECT-TYPE",
                    "class": "objecttype",
                    "syntax": "BrokenHint"
                }
            },
            "notifications": {},
            "types": {
                "TenthsC": {
                    "class": "textualconvention",
                    "base_type": "Integer32",
                    "display_hint": "d-1"
                },
                "MacAddress": {
                    "class": "textualconvention",
                    "base_type": "OctetString",
                    "display_hint": "1x:"
                },
                "BrokenHint": {
                    "class": "textualconvention",
                    "base_type": "Integer32",
                    "display_hint": "invalid-hint"
                }
            },
            "module_metadata": {}
        });
        let bundle = bundle_from_payloads(&[&payload]);
        let vbs = vec![
            VarBind::new(
                Oid::parse("1.3.6.1.4.1.99999.1.0").unwrap(),
                SnmpValue::Integer(235),
            ),
            VarBind::new(
                Oid::parse("1.3.6.1.4.1.99999.2.0").unwrap(),
                SnmpValue::OctetString(vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            ),
            VarBind::new(
                Oid::parse("1.3.6.1.4.1.99999.3.0").unwrap(),
                SnmpValue::Integer(99),
            ),
        ];
        let enriched = enrich_varbinds(Some(&bundle), vbs);
        assert_eq!(enriched[0].display_value(), Some("23.5"));
        assert_eq!(enriched[1].display_value(), Some("aa:bb:cc:dd:ee:ff"));
        // Malformed hint falls back to standard Display
        assert_eq!(enriched[2].display_value(), Some("99"));
    }

    #[test]
    fn octet_display_hint_zero_repeat_emits_terminator_when_bytes_remain() {
        // "*1x:/1d" with repeat count = 0 should still emit the '/' terminator
        // before formatting the remaining bytes with "1d".
        assert_eq!(
            format_octet_display_hint(&[0, 42], "*1x:/1d"),
            Some("/42".to_string())
        );
    }
}
