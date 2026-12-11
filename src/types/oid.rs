//! Oid newtype

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt::{self, Write as _};
use std::hash::{Hash, Hasher};
use std::str::FromStr;

/// Well-known SNMPv2/USM OID arc slices shared across modules.
pub(crate) mod well_known {
    /// `SNMPv2-MIB::sysUpTime.0` (`1.3.6.1.2.1.1.3.0`).
    pub const SYS_UPTIME_OID: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];
    /// `SNMPv2-MIB::snmpTrapOID.0` (`1.3.6.1.6.3.1.1.4.1.0`).
    pub const SNMP_TRAP_OID: [u32; 11] = [1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0];
    /// `SNMP-FRAMEWORK-MIB::enterprises` (`1.3.6.1.4.1`).
    pub const ENTERPRISES_OID: [u32; 6] = [1, 3, 6, 1, 4, 1];
    /// `SNMP-USER-BASED-SM-MIB::usmStatsNotInTimeWindows.0`.
    #[cfg(feature = "v3")]
    pub const NOT_IN_TIME_WINDOWS_OID: [u32; 11] = [1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0];
    /// `SNMP-USER-BASED-SM-MIB::usmStatsUnknownEngineIDs.0`.
    #[cfg(feature = "v3")]
    pub const UNKNOWN_ENGINE_IDS_OID: [u32; 11] = [1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0];
}

/// Maximum value of a single OID arc (SNMP sub-identifier width, u32).
pub(crate) const OID_ARC_MAX: u32 = u32::MAX;

/// Maximum number of arcs in an SNMP OBJECT IDENTIFIER (RFC 2578 §3.5).
pub const MAX_OID_ARCS: usize = 128;

/// Number of `u32` arcs stored inline without heap allocation.
const INLINE_ARCS: usize = 12;

#[derive(Clone)]
enum OidStorage {
    Inline { len: u8, arcs: [u32; INLINE_ARCS] },
    Heap(Box<[u32]>),
}

/// Constructs an [`Oid`] from a comma-separated list of `u32` arcs.
///
/// # Panics
///
/// Panics if the arcs violate ASN.1/SNMP OID shape rules (fewer than 2 arcs,
/// more than 128 arcs, first arc > 2, or second arc >= 40 when first arc < 2).
///
/// # Examples
///
/// ```
/// use trishul_snmp::oid;
///
/// let sys_descr = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
/// assert_eq!(sys_descr.to_string(), "1.3.6.1.2.1.1.1.0");
///
/// let if_index = 7u32;
/// let if_descr = oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 2, if_index);
/// assert_eq!(if_descr.arcs(), &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 7]);
/// ```
#[macro_export]
macro_rules! oid {
    ($($arc:expr),+ $(,)?) => {{
        let arcs: &[u32] = &[$($arc),+];
        $crate::Oid::from_arcs(arcs).expect("invalid SNMP OID arcs in oid!()")
    }};
}

/// An OBJECT IDENTIFIER: a non-empty sequence of u32 arcs.
///
/// Stores up to 12 arcs inline without heap allocation; longer OIDs spill to a
/// boxed slice. `Ord` is lexicographic.
#[derive(Clone)]
pub struct Oid(OidStorage);

const _: () = assert!(std::mem::size_of::<Oid>() <= 56);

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
    #[inline]
    pub fn from_arcs(arcs: &[u32]) -> Result<Self, InvalidOid> {
        validate_arcs(arcs)?;
        Ok(Self::from_arcs_unchecked(arcs))
    }

    /// Parses a dotted-decimal OID string. Leading dots and surrounding
    /// whitespace are tolerated; negative or non-numeric arcs are rejected.
    /// Arc-shape rules then apply as in `from_arcs`.
    pub fn parse(s: &str) -> Result<Self, InvalidOid> {
        let text = s.trim().trim_start_matches('.');
        if text.is_empty() {
            return Err(InvalidOid::new("OID cannot be empty"));
        }
        let mut inline = [0u32; INLINE_ARCS];
        let mut len = 0usize;
        let mut heap: Option<Vec<u32>> = None;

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
            if let Some(vec) = heap.as_mut() {
                if vec.len() >= MAX_OID_ARCS {
                    return Err(InvalidOid::new(format!(
                        "OBJECT IDENTIFIER exceeds maximum of {MAX_OID_ARCS} arcs"
                    )));
                }
                vec.push(arc);
            } else if len < INLINE_ARCS {
                inline[len] = arc;
                len += 1;
            } else {
                let mut vec = Vec::with_capacity(INLINE_ARCS + 4);
                vec.extend_from_slice(&inline);
                vec.push(arc);
                heap = Some(vec);
            }
        }

        match heap {
            Some(vec) => {
                validate_arcs(&vec)?;
                Ok(Self(OidStorage::Heap(vec.into_boxed_slice())))
            }
            None => {
                validate_arcs(&inline[..len])?;
                Ok(Self(OidStorage::Inline {
                    len: len as u8,
                    arcs: inline,
                }))
            }
        }
    }

    /// The arcs of this OID.
    #[inline]
    #[must_use]
    pub fn arcs(&self) -> &[u32] {
        match &self.0 {
            OidStorage::Inline { len, arcs } => &arcs[..usize::from(*len)],
            OidStorage::Heap(slice) => slice,
        }
    }

    /// True when `prefix`'s arcs are a prefix of this OID's arcs.
    #[inline]
    #[must_use]
    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.arcs().starts_with(prefix.arcs())
    }

    /// Dotted-decimal string form.
    #[must_use]
    pub fn display(&self) -> String {
        let arcs = self.arcs();
        let mut out = String::with_capacity(arcs.len() * 3);
        let _ = write!(out, "{self}");
        out
    }

    /// Builds an OID without arc-shape validation. Internal-only for MIB
    /// registry prefix/root markers and pre-validated slice construction.
    #[inline]
    pub(crate) fn from_arcs_unchecked(arcs: &[u32]) -> Self {
        if arcs.len() <= INLINE_ARCS {
            let mut buf = [0u32; INLINE_ARCS];
            buf[..arcs.len()].copy_from_slice(arcs);
            Self(OidStorage::Inline {
                len: arcs.len() as u8,
                arcs: buf,
            })
        } else {
            Self(OidStorage::Heap(arcs.into()))
        }
    }

    /// Builds an OID from an owned `Vec<u32>` whose invariants have already
    /// been validated (e.g. by the BER OID decoder), avoiding a second heap
    /// allocation when spilling past `INLINE_ARCS`.
    #[inline]
    pub(crate) fn from_vec_unchecked(arcs: Vec<u32>) -> Self {
        if arcs.len() <= INLINE_ARCS {
            Self::from_arcs_unchecked(&arcs)
        } else {
            Self(OidStorage::Heap(arcs.into_boxed_slice()))
        }
    }
}

#[inline]
fn validate_arcs(arcs: &[u32]) -> Result<(), InvalidOid> {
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
    Ok(())
}

impl PartialEq for Oid {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.arcs() == other.arcs()
    }
}

impl Eq for Oid {}

impl PartialOrd for Oid {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Oid {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.arcs().cmp(other.arcs())
    }
}

impl Hash for Oid {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.arcs().hash(state);
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Oid").field(&self.arcs()).finish()
    }
}

impl FromStr for Oid {
    type Err = InvalidOid;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl AsRef<[u32]> for Oid {
    #[inline]
    fn as_ref(&self) -> &[u32] {
        self.arcs()
    }
}

impl Borrow<[u32]> for Oid {
    #[inline]
    fn borrow(&self) -> &[u32] {
        self.arcs()
    }
}

impl TryFrom<&[u32]> for Oid {
    type Error = InvalidOid;

    #[inline]
    fn try_from(arcs: &[u32]) -> Result<Self, Self::Error> {
        Self::from_arcs(arcs)
    }
}

impl fmt::Display for Oid {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, arc) in self.arcs().iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Oid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.arcs().serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Oid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OidVisitor;

        impl<'de> serde::de::Visitor<'de> for OidVisitor {
            type Value = Oid;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of u32 OID arcs")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut inline = [0u32; INLINE_ARCS];
                let mut len = 0usize;
                let mut heap: Option<Vec<u32>> = None;
                while let Some(arc) = seq.next_element::<u32>()? {
                    let current_len = heap.as_ref().map_or(len, Vec::len);
                    if current_len >= MAX_OID_ARCS {
                        return Err(serde::de::Error::custom(format!(
                            "OBJECT IDENTIFIER exceeds maximum of {MAX_OID_ARCS} arcs"
                        )));
                    }
                    if let Some(vec) = heap.as_mut() {
                        vec.push(arc);
                    } else if len < INLINE_ARCS {
                        inline[len] = arc;
                        len += 1;
                    } else {
                        let mut vec = Vec::with_capacity(INLINE_ARCS + 4);
                        vec.extend_from_slice(&inline);
                        vec.push(arc);
                        heap = Some(vec);
                    }
                }
                match heap {
                    Some(vec) => {
                        validate_arcs(&vec).map_err(serde::de::Error::custom)?;
                        Ok(Oid(OidStorage::Heap(vec.into_boxed_slice())))
                    }
                    None => {
                        validate_arcs(&inline[..len]).map_err(serde::de::Error::custom)?;
                        Ok(Oid(OidStorage::Inline {
                            len: len as u8,
                            arcs: inline,
                        }))
                    }
                }
            }
        }

        deserializer.deserialize_seq(OidVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arcs(oid: &Oid) -> Vec<u32> {
        oid.arcs().to_vec()
    }

    #[test]
    fn size_of_oid_is_at_most_56() {
        assert!(std::mem::size_of::<Oid>() <= 56);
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
        // >12 arcs spills cleanly to Heap
        let long: Vec<u32> = [1, 3, 6, 1, 4, 1, 9999, 1, 2, 3, 4, 5, 6, 7].to_vec();
        let parsed = Oid::from_arcs(&long).unwrap();
        assert_eq!(parsed.arcs(), long.as_slice());
        assert_eq!(
            Oid::parse("1.3.6.1.4.1.9999.1.2.3.4.5.6.7").unwrap(),
            parsed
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

    #[test]
    fn oid_macro_constructs_valid_oids() {
        let static_oid = crate::oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
        assert_eq!(static_oid, Oid::parse("1.3.6.1.2.1.1.1.0").unwrap());

        let idx = 42u32;
        let dynamic_oid = crate::oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 2, idx,);
        assert_eq!(dynamic_oid, Oid::parse("1.3.6.1.2.1.2.2.1.2.42").unwrap());
    }

    #[test]
    #[should_panic(expected = "invalid SNMP OID arcs")]
    fn oid_macro_panics_on_invalid_arcs() {
        let _ = crate::oid!(3, 0);
    }
}
