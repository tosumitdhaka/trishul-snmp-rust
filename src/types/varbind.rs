//! VarBind, VarBindEnrichment, OidMatch, Response, ErrorStatus

use crate::types::oid::Oid;
use crate::types::value::SnmpValue;

macro_rules! define_error_status {
    ($($variant:ident = $code:expr => $label:literal),* $(,)?) => {
        /// SNMP PDU error-status values (RFC 3416 §11.5).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[repr(i32)]
        pub enum ErrorStatus {
            $(#[doc = concat!("SNMP error-status `", $label, "`.")] $variant = $code,)*
        }

        impl ErrorStatus {
            /// The raw wire value of this status.
            #[inline]
            #[must_use]
            pub const fn as_raw(self) -> i32 {
                self as i32
            }

            /// Lower-case label (`"no_such_name"`, …).
            #[inline]
            #[must_use]
            pub const fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)*
                }
            }

            /// Maps a raw PDU error-status integer to the enum, if it is one of the
            /// 19 defined values.
            #[inline]
            #[must_use]
            pub const fn from_raw(raw: i32) -> Option<Self> {
                match raw {
                    $($code => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }

        impl std::fmt::Display for ErrorStatus {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.label())
            }
        }

        impl TryFrom<i32> for ErrorStatus {
            type Error = i32;

            #[inline]
            fn try_from(raw: i32) -> Result<Self, Self::Error> {
                Self::from_raw(raw).ok_or(raw)
            }
        }
    };
}

define_error_status! {
    NoError = 0 => "no_error",
    TooBig = 1 => "too_big",
    NoSuchName = 2 => "no_such_name",
    BadValue = 3 => "bad_value",
    ReadOnly = 4 => "read_only",
    GenErr = 5 => "gen_err",
    NoAccess = 6 => "no_access",
    WrongType = 7 => "wrong_type",
    WrongLength = 8 => "wrong_length",
    WrongEncoding = 9 => "wrong_encoding",
    WrongValue = 10 => "wrong_value",
    NoCreation = 11 => "no_creation",
    InconsistentValue = 12 => "inconsistent_value",
    ResourceUnavailable = 13 => "resource_unavailable",
    CommitFailed = 14 => "commit_failed",
    UndoFailed = 15 => "undo_failed",
    AuthorizationError = 16 => "authorization_error",
    NotWritable = 17 => "not_writable",
    InconsistentName = 18 => "inconsistent_name",
}

/// Resolved view of a numeric OID against a loaded MIB bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidMatch {
    /// The queried numeric OID.
    pub oid: Oid,
    /// The MIB module containing the match.
    pub module: String,
    /// The matched symbol name.
    pub symbol: String,
    /// The longest matching prefix OID.
    pub matched_oid: Oid,
    /// Arc suffix past the matched prefix (empty when exact).
    pub suffix: Vec<u32>,
    /// Producer class label (`objecttype`, `moduleidentity`, …).
    pub class_name: Option<String>,
    /// `OBJECT-TYPE`, `MODULE-IDENTITY`, `OBJECT IDENTIFIER`, `NOTIFICATION-TYPE`, …
    pub object_type: Option<String>,
    /// `scalar`, `table`, `column`, …
    pub nodetype: Option<String>,
}

impl OidMatch {
    /// `MODULE::symbol[.suffix]` form.
    #[must_use]
    pub fn symbolic(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(
            self.module.len() + 2 + self.symbol.len() + self.suffix.len() * 3,
        );
        let _ = write!(out, "{}::{}", self.module, self.symbol);
        for arc in &self.suffix {
            let _ = write!(out, ".{arc}");
        }
        out
    }
}

/// Optional MIB enrichment metadata attached to a [`VarBind`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VarBindEnrichment {
    /// Bundle resolution, when loaded.
    pub matched: Option<OidMatch>,
    /// Rendered symbolic name, when enriched.
    pub display_name: Option<String>,
    /// Rendered value text, when enriched.
    pub display_value: Option<String>,
    /// Enum/BITS label, when enriched.
    pub enum_label: Option<String>,
    /// Units suffix, when enriched.
    pub units: Option<String>,
}

/// Public varbind model. Enrichment is `None` until a MIB bundle renders it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarBind {
    /// The varbind's OID.
    pub oid: Oid,
    /// The varbind's value.
    pub value: SnmpValue,
    /// Boxed MIB enrichment metadata (`None` when unenriched).
    pub enrichment: Option<Box<VarBindEnrichment>>,
}

const _: () = assert!(std::mem::size_of::<VarBind>() <= 104);

impl VarBind {
    /// Creates a varbind with no enrichment.
    #[must_use]
    pub fn new(oid: Oid, value: SnmpValue) -> Self {
        Self {
            oid,
            value,
            enrichment: None,
        }
    }

    /// Bundle resolution, when loaded and enriched.
    #[must_use]
    pub fn matched(&self) -> Option<&OidMatch> {
        self.enrichment.as_ref().and_then(|e| e.matched.as_ref())
    }

    /// Rendered symbolic name, when enriched.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.enrichment
            .as_ref()
            .and_then(|e| e.display_name.as_deref())
    }

    /// Rendered value text, when enriched.
    #[must_use]
    pub fn display_value(&self) -> Option<&str> {
        self.enrichment
            .as_ref()
            .and_then(|e| e.display_value.as_deref())
    }

    /// Enum/BITS label, when enriched.
    #[must_use]
    pub fn enum_label(&self) -> Option<&str> {
        self.enrichment
            .as_ref()
            .and_then(|e| e.enum_label.as_deref())
    }

    /// Units suffix, when enriched.
    #[must_use]
    pub fn units(&self) -> Option<&str> {
        self.enrichment.as_ref().and_then(|e| e.units.as_deref())
    }

    /// Returns a mutable reference to the enrichment block, allocating it on demand.
    pub fn enrichment_mut(&mut self) -> &mut VarBindEnrichment {
        self.enrichment
            .get_or_insert_with(|| Box::new(VarBindEnrichment::default()))
    }

    /// Dotted-string form of the OID.
    #[must_use]
    pub fn oid_str(&self) -> String {
        self.oid.display()
    }

    /// Type name of the value (`"integer"`, `"octet-string"`, …).
    #[must_use]
    pub fn value_type(&self) -> &'static str {
        self.value.type_name()
    }
}

/// Public manager response model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The request id echoed by the agent.
    pub request_id: i32,
    /// The response error status.
    pub error_status: ErrorStatus,
    /// The error index (1-based into the varbinds).
    pub error_index: u32,
    /// The response varbinds.
    pub varbinds: Vec<VarBind>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_status_roundtrip_and_labels() {
        for raw in 0..=18 {
            let status = ErrorStatus::from_raw(raw).expect("defined status");
            assert_eq!(status.as_raw(), raw);
            assert_eq!(ErrorStatus::try_from(raw), Ok(status));
            assert_eq!(status.to_string(), status.label());
        }
        assert_eq!(ErrorStatus::from_raw(-1), None);
        assert_eq!(ErrorStatus::from_raw(19), None);
        assert_eq!(ErrorStatus::try_from(99), Err(99));
    }

    #[test]
    fn varbind_enrichment_allocates_lazily_and_exposes_accessors() {
        let oid = Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).unwrap();
        let mut vb = VarBind::new(oid.clone(), SnmpValue::TimeTicks(42));
        assert!(vb.enrichment.is_none());
        assert!(vb.matched().is_none());
        assert!(vb.display_name().is_none());
        assert!(vb.display_value().is_none());
        assert!(vb.enum_label().is_none());
        assert!(vb.units().is_none());
        assert_eq!(vb.oid_str(), "1.3.6.1.2.1.1.3.0");
        assert_eq!(vb.value_type(), "timeticks");

        let e = vb.enrichment_mut();
        e.display_name = Some("SNMPv2-MIB::sysUpTime.0".to_string());
        e.display_value = Some("42".to_string());
        e.enum_label = Some("up".to_string());
        e.units = Some("centiseconds".to_string());
        e.matched = Some(OidMatch {
            oid: oid.clone(),
            module: "SNMPv2-MIB".to_string(),
            symbol: "sysUpTime".to_string(),
            matched_oid: Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3]).unwrap(),
            suffix: vec![0],
            class_name: Some("objecttype".to_string()),
            object_type: Some("OBJECT-TYPE".to_string()),
            nodetype: Some("scalar".to_string()),
        });

        assert_eq!(vb.display_name(), Some("SNMPv2-MIB::sysUpTime.0"));
        assert_eq!(vb.display_value(), Some("42"));
        assert_eq!(vb.enum_label(), Some("up"));
        assert_eq!(vb.units(), Some("centiseconds"));
        assert_eq!(vb.matched().unwrap().symbolic(), "SNMPv2-MIB::sysUpTime.0");
    }
}
