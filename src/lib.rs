//! Native Rust SNMP toolkit: manager operations, notifications, a read-only
//! responder, and compiled-JSON MIB enrichment for SNMPv1/v2c/v3-USM.
//!
//! Rust port of the Python `trishul-snmp` reference implementation — the Python
//! library is the reference for the feature surface; the API shape is Rust-native.
//!
//! Module tree and public API are fixed in `docs/architecture.md`.
//!
//! # Ergonomic imports
//!
//! The primary types are re-exported at the crate root:
//!
//! ```
//! #![allow(unused_imports)]
//! # fn main() {}
//! use trishul_snmp::{
//!     decode_notification, Error, ListenerConfig, Manager, NotificationListener,
//!     Notifier, Oid, SnmpResponder, SnmpValue, Target, V1Config, V2cConfig, VarBind,
//!     WalkOptions,
//! };
//! ```

/// Crate version, mirrored from Cargo.toml.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

mod log;
pub(crate) mod server_support;
pub(crate) mod util;

#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod cli;
pub mod codec;
pub mod error;
pub mod manager;
#[cfg(feature = "mib")]
pub mod mib;
pub mod notify;
pub mod responder;
pub mod security;
#[doc(hidden)]
pub mod session;
pub mod target;
#[doc(hidden)]
pub mod time;
#[doc(hidden)]
pub mod transport;
pub mod types;

pub use crate::error::Error;
pub use crate::manager::walk::WalkOptions;
pub use crate::manager::{Manager, V1Config, V2cConfig};
#[cfg(feature = "mib")]
pub use crate::mib::MibBundle;
#[cfg(feature = "mib")]
pub use crate::mib::loader::load_bundle;
pub use crate::notify::decode_notification;
pub use crate::notify::listener::{ListenerAuth, ListenerConfig, NotificationListener};
pub use crate::notify::sender::{Notifier, V1TrapSpec};
#[cfg(feature = "v3")]
pub use crate::responder::V3ResponderCredentials;
pub use crate::responder::{ResponderBackend, ResponderConfig, SnmpResponder};
#[cfg(feature = "v3")]
pub use crate::security::usm::kdf::{AuthProtocol, PrivProtocol};
#[cfg(feature = "v3")]
pub use crate::security::usm::{
    AuthKey, PrivKey, UsmLocalEngine, UsmSecurityLevel, UsmUser, V3Config,
};
pub use crate::target::{IntoTarget, Target};
pub use crate::types::oid::Oid;
pub use crate::types::value::SnmpValue;
pub use crate::types::varbind::{ErrorStatus, Response, VarBind};
