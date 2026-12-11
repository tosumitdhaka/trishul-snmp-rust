//! SnmpValue enum, Display, accessors, and conversions.

use std::fmt;
use std::net::Ipv4Addr;

use crate::types::oid::Oid;

/// An SNMP value, one variant per wire type.
#[derive(Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SnmpValue {
    /// BER INTEGER (SNMPv2c Integer32: signed 32-bit integer).
    Integer(i32),
    /// OCTET STRING.
    OctetString(Vec<u8>),
    /// NULL.
    Null,
    /// OBJECT IDENTIFIER.
    ObjectIdentifier(Box<Oid>),
    /// IpAddress (`Ipv4Addr`).
    IpAddress(Ipv4Addr),
    /// Counter32.
    Counter32(u32),
    /// Gauge32 (shares the Unsigned32 wire format).
    Gauge32(u32),
    /// TimeTicks.
    TimeTicks(u32),
    /// Opaque.
    Opaque(Vec<u8>),
    /// Counter64.
    Counter64(u64),
    /// noSuchObject exception.
    NoSuchObject,
    /// noSuchInstance exception.
    NoSuchInstance,
    /// endOfMibView exception.
    EndOfMibView,
}

impl SnmpValue {
    /// Wire type name (`"integer"`, `"octet-string"`, …).
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Integer(_) => "integer",
            Self::OctetString(_) => "octet-string",
            Self::Null => "null",
            Self::ObjectIdentifier(_) => "object-identifier",
            Self::IpAddress(_) => "ip-address",
            Self::Counter32(_) => "counter32",
            Self::Gauge32(_) => "gauge32",
            Self::TimeTicks(_) => "timeticks",
            Self::Opaque(_) => "opaque",
            Self::Counter64(_) => "counter64",
            Self::NoSuchObject => "no-such-object",
            Self::NoSuchInstance => "no-such-instance",
            Self::EndOfMibView => "end-of-mib-view",
        }
    }

    /// Returns the `i32` payload if this is [`SnmpValue::Integer`].
    #[must_use]
    pub fn as_i32(&self) -> Option<i32> {
        match self {
            Self::Integer(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the `u32` payload if this is `Counter32`, `Gauge32`, or `TimeTicks`.
    #[must_use]
    pub fn as_u32(&self) -> Option<u32> {
        match self {
            Self::Counter32(v) | Self::Gauge32(v) | Self::TimeTicks(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the `u64` value for `Counter64`, or widens `Counter32`/`Gauge32`/`TimeTicks`.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Counter64(v) => Some(*v),
            Self::Counter32(v) | Self::Gauge32(v) | Self::TimeTicks(v) => Some(u64::from(*v)),
            _ => None,
        }
    }

    /// Returns the UTF-8 string slice if this is `OctetString` containing valid UTF-8.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::OctetString(bytes) => std::str::from_utf8(bytes).ok(),
            _ => None,
        }
    }

    /// Returns the raw byte slice if this is `OctetString` or `Opaque`.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::OctetString(bytes) | Self::Opaque(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// Returns the [`Oid`] reference if this is [`SnmpValue::ObjectIdentifier`].
    #[must_use]
    pub fn as_oid(&self) -> Option<&Oid> {
        match self {
            Self::ObjectIdentifier(oid) => Some(oid),
            _ => None,
        }
    }

    /// Returns the [`Ipv4Addr`] if this is [`SnmpValue::IpAddress`].
    #[must_use]
    pub fn as_ip(&self) -> Option<Ipv4Addr> {
        match self {
            Self::IpAddress(ip) => Some(*ip),
            _ => None,
        }
    }
}

impl From<i32> for SnmpValue {
    fn from(v: i32) -> Self {
        Self::Integer(v)
    }
}

impl From<&str> for SnmpValue {
    fn from(s: &str) -> Self {
        Self::OctetString(s.as_bytes().to_vec())
    }
}

impl From<String> for SnmpValue {
    fn from(s: String) -> Self {
        Self::OctetString(s.into_bytes())
    }
}

impl From<Vec<u8>> for SnmpValue {
    fn from(bytes: Vec<u8>) -> Self {
        Self::OctetString(bytes)
    }
}

impl From<&[u8]> for SnmpValue {
    fn from(bytes: &[u8]) -> Self {
        Self::OctetString(bytes.to_vec())
    }
}

impl From<Oid> for SnmpValue {
    fn from(oid: Oid) -> Self {
        Self::ObjectIdentifier(Box::new(oid))
    }
}

impl From<Ipv4Addr> for SnmpValue {
    fn from(ip: Ipv4Addr) -> Self {
        Self::IpAddress(ip)
    }
}

impl fmt::Display for SnmpValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integer(v) => write!(f, "{v}"),
            Self::OctetString(bytes) => fmt_octet_string(f, bytes),
            Self::Null => f.write_str("null"),
            Self::ObjectIdentifier(oid) => write!(f, "{oid}"),
            Self::IpAddress(addr) => write!(f, "{addr}"),
            Self::Counter32(v) => write!(f, "{v}"),
            Self::Gauge32(v) => write!(f, "{v}"),
            Self::TimeTicks(v) => write!(f, "{v}"),
            Self::Opaque(bytes) => fmt_hex(f, bytes),
            Self::Counter64(v) => write!(f, "{v}"),
            Self::NoSuchObject => f.write_str("noSuchObject"),
            Self::NoSuchInstance => f.write_str("noSuchInstance"),
            Self::EndOfMibView => f.write_str("endOfMibView"),
        }
    }
}

const HEX_LUT: &[u8; 16] = b"0123456789abcdef";

fn fmt_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    use std::fmt::Write as _;
    for &b in bytes {
        f.write_char(HEX_LUT[(b >> 4) as usize] as char)?;
        f.write_char(HEX_LUT[(b & 0x0f) as usize] as char)?;
    }
    Ok(())
}

fn fmt_octet_string(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    if bytes.is_empty() {
        return Ok(());
    }
    match std::str::from_utf8(bytes) {
        Ok(text) if text.chars().all(|c| !c.is_control()) => f.write_str(text),
        _ => fmt_hex(f, bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_strings_match_reference() {
        assert_eq!(SnmpValue::Integer(-42).to_string(), "-42");
        assert_eq!(SnmpValue::OctetString(b"eth0".to_vec()).to_string(), "eth0");
        assert_eq!(SnmpValue::OctetString(vec![0xFF, 0xFE]).to_string(), "fffe");
        assert_eq!(SnmpValue::OctetString(Vec::new()).to_string(), "");
        assert_eq!(SnmpValue::Null.to_string(), "null");
        assert_eq!(
            SnmpValue::ObjectIdentifier(Box::new(Oid::from_arcs(&[1, 3, 6]).unwrap())).to_string(),
            "1.3.6"
        );
        assert_eq!(
            SnmpValue::IpAddress(Ipv4Addr::new(192, 0, 2, 1)).to_string(),
            "192.0.2.1"
        );
        assert_eq!(SnmpValue::Counter32(7).to_string(), "7");
        assert_eq!(SnmpValue::Gauge32(7).to_string(), "7");
        assert_eq!(SnmpValue::TimeTicks(12345).to_string(), "12345");
        assert_eq!(SnmpValue::Opaque(vec![0x00, 0xFF]).to_string(), "00ff");
        assert_eq!(
            SnmpValue::Counter64(2_u64.pow(40)).to_string(),
            "1099511627776"
        );
        assert_eq!(SnmpValue::NoSuchObject.to_string(), "noSuchObject");
        assert_eq!(SnmpValue::NoSuchInstance.to_string(), "noSuchInstance");
        assert_eq!(SnmpValue::EndOfMibView.to_string(), "endOfMibView");
    }

    #[test]
    fn accessors_and_from_conversions() {
        let i: SnmpValue = (-7i32).into();
        assert_eq!(i.as_i32(), Some(-7));
        assert_eq!(i.as_u32(), None);

        let s: SnmpValue = "eth0".into();
        assert_eq!(s.as_str(), Some("eth0"));
        assert_eq!(s.as_bytes(), Some(b"eth0".as_slice()));

        let oid = Oid::from_arcs(&[1, 3, 6]).unwrap();
        let o: SnmpValue = oid.clone().into();
        assert_eq!(o.as_oid(), Some(&oid));

        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let ip_val: SnmpValue = ip.into();
        assert_eq!(ip_val.as_ip(), Some(ip));

        assert_eq!(SnmpValue::Counter32(5).as_u32(), Some(5));
        assert_eq!(SnmpValue::Counter32(5).as_u64(), Some(5));
        assert_eq!(SnmpValue::Counter64(9).as_u64(), Some(9));
    }

    #[test]
    fn type_names_match_reference() {
        assert_eq!(SnmpValue::Integer(1).type_name(), "integer");
        assert_eq!(SnmpValue::OctetString(vec![]).type_name(), "octet-string");
        assert_eq!(SnmpValue::Null.type_name(), "null");
        assert_eq!(
            SnmpValue::ObjectIdentifier(Box::new(Oid::from_arcs(&[1, 3]).unwrap())).type_name(),
            "object-identifier"
        );
        assert_eq!(
            SnmpValue::IpAddress(Ipv4Addr::LOCALHOST).type_name(),
            "ip-address"
        );
        assert_eq!(SnmpValue::Counter32(0).type_name(), "counter32");
        assert_eq!(SnmpValue::Gauge32(0).type_name(), "gauge32");
        assert_eq!(SnmpValue::TimeTicks(0).type_name(), "timeticks");
        assert_eq!(SnmpValue::Opaque(vec![]).type_name(), "opaque");
        assert_eq!(SnmpValue::Counter64(0).type_name(), "counter64");
        assert_eq!(SnmpValue::NoSuchObject.type_name(), "no-such-object");
        assert_eq!(SnmpValue::NoSuchInstance.type_name(), "no-such-instance");
        assert_eq!(SnmpValue::EndOfMibView.type_name(), "end-of-mib-view");
    }
}
