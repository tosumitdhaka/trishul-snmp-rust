//! Oid newtype (types.py:9, registry.py:77-106)

use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

/// Maximum value of a single OID arc (SNMP sub-identifier width, u32).
pub(crate) const OID_ARC_MAX: u32 = u32::MAX;

/// Maximum number of arcs in an SNMP OBJECT IDENTIFIER (RFC 2578 §3.5).
pub const MAX_OID_ARCS: usize = 128;

/// An OBJECT IDENTIFIER: a non-empty sequence of u32 arcs.
///
/// `Ord` is lexicographic.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Oid(Vec<u32>);

/// An OID that cannot be represented: malformed, too few arcs, too many arcs,
/// or violating the arc rules.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct InvalidOid(pub String);

impl InvalidOid {
    #[must_use]
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl Oid {
    /// Builds an OID from arcs, enforcing the ASN.1/SNMP shape rules:
    /// at least two arcs, at most 128 arcs, first arc 0-2, and second arc < 40
    /// when the first arc is 0 or 1.
    pub fn from_arcs(arcs: &[u32]) -> Result<Self, InvalidOid> {
        if arcs.len() < 2 {
            return Err(InvalidOid::new(
                "OBJECT IDENTIFIER requires at least two arcs",
            ));
        }
        if arcs.len() > MAX_OID_ARCS {
            return Err(InvalidOid::new(format!(
                "OBJECT IDENTIFIER exceeds maximum of {MAX_OID_ARCS} arcs"
            )));
        }
        if arcs[0] > 2 {
            return Err(InvalidOid::new("First OID arc must be 0, 1, or 2"));
        }
        if arcs[0] < 2 && arcs[1] >= 40 {
            return Err(InvalidOid::new(
                "Second OID arc must be < 40 when the first arc is 0 or 1",
            ));
        }
        Ok(Self(arcs.to_vec()))
    }

    /// Parses a dotted-decimal OID string. Leading dots and surrounding
    /// whitespace are tolerated; negative or non-numeric arcs are rejected.
    /// Arc-shape rules then apply as in `from_arcs`.
    pub fn parse(s: &str) -> Result<Self, InvalidOid> {
        let text = s.trim().trim_start_matches('.');
        if text.is_empty() {
            return Err(InvalidOid::new("OID cannot be empty"));
        }
        let mut arcs = Vec::new();
        for part in text.split('.') {
            if part.starts_with('-') {
                return Err(InvalidOid::new(format!("OID contains a negative arc: {s}")));
            }
            if part.starts_with('+') {
                return Err(InvalidOid::new(format!(
                    "OID contains a non-numeric arc: {s}"
                )));
            }
            let arc: u128 = part
                .parse()
                .map_err(|_| InvalidOid::new(format!("OID contains a non-numeric arc: {s}")))?;
            let arc: u32 = u32::try_from(arc).map_err(|_| {
                InvalidOid::new(format!("OID arc {arc} exceeds maximum {OID_ARC_MAX}"))
            })?;
            arcs.push(arc);
        }
        Self::from_arcs(&arcs)
    }

    /// The arcs of this OID.
    #[must_use]
    pub fn arcs(&self) -> &[u32] {
        &self.0
    }

    /// True when `prefix`'s arcs are a prefix of this OID's arcs.
    #[must_use]
    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.starts_with(&prefix.0)
    }

    /// Dotted-decimal string form.
    #[must_use]
    pub fn display(&self) -> String {
        self.0
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(".")
    }

    /// Builds an OID without arc-shape validation. Internal-only for MIB
    /// registry prefix/root markers.
    #[cfg_attr(not(feature = "mib"), allow(dead_code))]
    pub(crate) fn from_arcs_unchecked(arcs: Vec<u32>) -> Self {
        Self(arcs)
    }
}

impl FromStr for Oid {
    type Err = InvalidOid;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl AsRef<[u32]> for Oid {
    fn as_ref(&self) -> &[u32] {
        &self.0
    }
}

impl Borrow<[u32]> for Oid {
    fn borrow(&self) -> &[u32] {
        &self.0
    }
}

impl TryFrom<&[u32]> for Oid {
    type Error = InvalidOid;

    fn try_from(arcs: &[u32]) -> Result<Self, Self::Error> {
        Self::from_arcs(arcs)
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, arc) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arcs(oid: &Oid) -> Vec<u32> {
        oid.arcs().to_vec()
    }

    #[test]
    fn from_arcs_rejects_invalid_shapes() {
        let err = Oid::from_arcs(&[1]).unwrap_err();
        assert_eq!(err.0, "OBJECT IDENTIFIER requires at least two arcs");
        let err = Oid::from_arcs(&[3, 0]).unwrap_err();
        assert_eq!(err.0, "First OID arc must be 0, 1, or 2");
        let err = Oid::from_arcs(&[1, 40]).unwrap_err();
        assert_eq!(
            err.0,
            "Second OID arc must be < 40 when the first arc is 0 or 1"
        );
        let err = Oid::from_arcs(&[0, 40]).unwrap_err();
        assert_eq!(
            err.0,
            "Second OID arc must be < 40 when the first arc is 0 or 1"
        );
        let too_many = vec![1u32; MAX_OID_ARCS + 1];
        assert!(Oid::from_arcs(&too_many).is_err());
    }

    #[test]
    fn from_arcs_accepts_boundary_shapes() {
        assert_eq!(arcs(&Oid::from_arcs(&[0, 39]).unwrap()), [0, 39]);
        assert_eq!(arcs(&Oid::from_arcs(&[1, 39]).unwrap()), [1, 39]);
        assert_eq!(arcs(&Oid::from_arcs(&[2, 39]).unwrap()), [2, 39]);
        assert_eq!(arcs(&Oid::from_arcs(&[2, 40]).unwrap()), [2, 40]);
        assert_eq!(
            arcs(&Oid::from_arcs(&[2, u32::MAX]).unwrap()),
            [2, u32::MAX]
        );
    }

    #[test]
    fn parse_and_from_str_normalize_and_validate() {
        assert_eq!(arcs(&Oid::parse("1.3.6.1").unwrap()), [1, 3, 6, 1]);
        assert_eq!(arcs(&"1.3.6.1".parse::<Oid>().unwrap()), [1, 3, 6, 1]);
        assert_eq!(arcs(&Oid::parse(" .1.3.6.1 ").unwrap()), [1, 3, 6, 1]);
        assert_eq!(arcs(&Oid::parse(".1.3.6.1").unwrap()), [1, 3, 6, 1]);
        assert_eq!(Oid::parse("").unwrap_err().0, "OID cannot be empty");
        assert_eq!(Oid::parse("...").unwrap_err().0, "OID cannot be empty");
        assert!(Oid::parse("1.3.x").unwrap_err().0.contains("non-numeric"));
        assert!(Oid::parse("1.3.-1").unwrap_err().0.contains("negative"));
        assert_eq!(
            Oid::parse("1").unwrap_err().0,
            "OBJECT IDENTIFIER requires at least two arcs"
        );
    }

    #[test]
    fn starts_with_and_display() {
        let base = Oid::from_arcs(&[1, 3, 6, 1]).unwrap();
        let child = Oid::from_arcs(&[1, 3, 6, 1, 2, 1]).unwrap();
        assert!(child.starts_with(&base));
        assert!(!base.starts_with(&child));
        assert!(base.starts_with(&base));
        assert_eq!(base.display(), "1.3.6.1");
        assert_eq!(base.to_string(), "1.3.6.1");
        assert_eq!(base.as_ref(), &[1, 3, 6, 1]);
        assert_eq!(Oid::try_from(&[1u32, 3, 6, 1][..]).unwrap(), base);
    }
}
