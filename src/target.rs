//! Target enum, FromStr, TryFrom, Display, and IntoTarget.

use std::fmt;
use std::str::FromStr;

use crate::error::TranslationError;
use crate::types::oid::Oid;

/// An unresolved target reference: a numeric OID or a `MODULE::symbol[.suffix]`
/// reference.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// A numeric dotted OID (`1.3.6.1.2.1.1.3.0`).
    Numeric(Oid),
    /// A symbolic reference (`IF-MIB::ifDescr.1`).
    Symbolic {
        /// MIB module name.
        module: String,
        /// Symbol within the module.
        symbol: String,
        /// Numeric suffix after the symbol.
        suffix: Vec<u32>,
    },
}

impl Target {
    /// The `MODULE::symbol[.suffix]` or dotted-decimal display form.
    #[must_use]
    pub fn symbolic_text(&self) -> String {
        match self {
            Target::Numeric(oid) => oid.display(),
            Target::Symbolic {
                module,
                symbol,
                suffix,
            } => {
                let mut text = format!("{module}::{symbol}");
                if !suffix.is_empty() {
                    text.push('.');
                    text.push_str(
                        &suffix
                            .iter()
                            .map(u32::to_string)
                            .collect::<Vec<_>>()
                            .join("."),
                    );
                }
                text
            }
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.symbolic_text())
    }
}

/// True when every dotted segment is a non-negative digit run.
pub(crate) fn is_numeric_oid_text(text: &str) -> bool {
    let stripped = text.trim_start_matches('.');
    !stripped.is_empty()
        && stripped
            .split('.')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

impl FromStr for Target {
    type Err = TranslationError;

    fn from_str(raw: &str) -> Result<Self, TranslationError> {
        let stripped = raw.trim();
        if let Some(index) = stripped.find("::") {
            let module = &stripped[..index];
            let rest = &stripped[index + 2..];
            if module.is_empty() || rest.is_empty() {
                return Err(TranslationError::UnknownSymbol(format!(
                    "Symbolic target must use MODULE::symbol form: {raw}"
                )));
            }
            let (symbol, suffix_text) = match rest.split_once('.') {
                Some((symbol, suffix)) => (symbol, Some(suffix)),
                None => (rest, None),
            };
            if symbol.is_empty() {
                return Err(TranslationError::UnknownSymbol(format!(
                    "Symbolic target must use MODULE::symbol form: {raw}"
                )));
            }
            let mut suffix = Vec::new();
            if let Some(suffix_text) = suffix_text {
                for part in suffix_text.split('.') {
                    if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
                        return Err(TranslationError::UnknownSymbol(format!(
                            "Symbolic target suffix must be numeric: {raw}"
                        )));
                    }
                    match part.parse::<u32>() {
                        Ok(arc) => suffix.push(arc),
                        Err(_) => {
                            return Err(TranslationError::UnknownSymbol(format!(
                                "Symbolic target suffix arc out of range: {raw}"
                            )));
                        }
                    }
                }
            }
            return Ok(Target::Symbolic {
                module: module.to_string(),
                symbol: symbol.to_string(),
                suffix,
            });
        }
        if is_numeric_oid_text(stripped) {
            return Oid::parse(stripped)
                .map(Target::Numeric)
                .map_err(TranslationError::InvalidOid);
        }
        Err(TranslationError::UnknownSymbol(format!(
            "Unrecognized target format: {raw}"
        )))
    }
}

impl From<Oid> for Target {
    fn from(oid: Oid) -> Self {
        Target::Numeric(oid)
    }
}

impl From<&Oid> for Target {
    fn from(oid: &Oid) -> Self {
        Target::Numeric(oid.clone())
    }
}

impl TryFrom<&str> for Target {
    type Error = TranslationError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        Target::from_str(raw)
    }
}

impl TryFrom<String> for Target {
    type Error = TranslationError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Target::from_str(&raw)
    }
}

impl TryFrom<&[u32]> for Target {
    type Error = TranslationError;

    fn try_from(arcs: &[u32]) -> Result<Self, Self::Error> {
        Oid::from_arcs(arcs)
            .map(Target::Numeric)
            .map_err(TranslationError::InvalidOid)
    }
}

impl TryFrom<Vec<u32>> for Target {
    type Error = TranslationError;

    fn try_from(arcs: Vec<u32>) -> Result<Self, Self::Error> {
        Target::try_from(arcs.as_slice())
    }
}

/// Fallible conversion into [`Target`] for ergonomic manager and notifier calls
/// (`"1.3.6.1.2.1.1.1.0"`, `"IF-MIB::ifDescr.1"`, `Oid`, `&[u32]`, `Target`).
pub trait IntoTarget {
    /// Converts `self` into a validated [`Target`].
    fn try_into_target(self) -> Result<Target, TranslationError>;
}

impl IntoTarget for Target {
    fn try_into_target(self) -> Result<Target, TranslationError> {
        Ok(self)
    }
}

impl IntoTarget for &Target {
    fn try_into_target(self) -> Result<Target, TranslationError> {
        Ok(self.clone())
    }
}

impl IntoTarget for Oid {
    fn try_into_target(self) -> Result<Target, TranslationError> {
        Ok(Target::Numeric(self))
    }
}

impl IntoTarget for &Oid {
    fn try_into_target(self) -> Result<Target, TranslationError> {
        Ok(Target::Numeric(self.clone()))
    }
}

impl IntoTarget for &str {
    fn try_into_target(self) -> Result<Target, TranslationError> {
        Target::from_str(self)
    }
}

impl IntoTarget for String {
    fn try_into_target(self) -> Result<Target, TranslationError> {
        Target::from_str(&self)
    }
}

impl IntoTarget for &String {
    fn try_into_target(self) -> Result<Target, TranslationError> {
        Target::from_str(self)
    }
}

impl IntoTarget for &[u32] {
    fn try_into_target(self) -> Result<Target, TranslationError> {
        Target::try_from(self)
    }
}

impl IntoTarget for Vec<u32> {
    fn try_into_target(self) -> Result<Target, TranslationError> {
        Target::try_from(self.as_slice())
    }
}

impl<const N: usize> IntoTarget for &[u32; N] {
    fn try_into_target(self) -> Result<Target, TranslationError> {
        Target::try_from(self.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn parses_numeric_targets() {
        let target = Target::from_str("1.3.6.1.2.1.1.3.0").unwrap();
        assert_eq!(
            target,
            Target::Numeric(Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).unwrap())
        );
        assert_eq!(target.symbolic_text(), "1.3.6.1.2.1.1.3.0");
        assert_eq!(target.to_string(), "1.3.6.1.2.1.1.3.0");
    }

    #[test]
    fn parses_symbolic_targets_with_suffix() {
        let target = Target::from_str("IF-MIB::ifDescr.1").unwrap();
        assert_eq!(
            target,
            Target::Symbolic {
                module: "IF-MIB".to_string(),
                symbol: "ifDescr".to_string(),
                suffix: vec![1],
            }
        );
        assert_eq!(target.symbolic_text(), "IF-MIB::ifDescr.1");
    }

    #[test]
    fn try_from_rejects_invalid_inputs() {
        assert!(Target::try_from("not-an-oid").is_err());
        assert!(Target::try_from(&[1u32][..]).is_err());
    }
}
