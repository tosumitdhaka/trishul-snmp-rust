//! Native Rust SNMP toolkit: manager operations, notifications, a read-only
//! responder, and compiled-JSON MIB enrichment for SNMPv1/v2c/v3-USM.
//!
//! # Quickstart
//!
//! Parse OIDs and targets and round-trip SNMP values:
//!
//! ```
//! use trishul_snmp::codec::{decode_value, encode_value};
//! use trishul_snmp::{Oid, SnmpValue, Target};
//!
//! let oid = Oid::parse("1.3.6.1.2.1.1.1.0")?;
//! let prefix = Oid::parse("1.3.6.1.2.1.1")?;
//! assert!(oid.starts_with(&prefix));
//!
//! let target = Target::try_from("1.3.6.1.2.1.1.1.0")?;
//! assert_eq!(target.to_string(), "1.3.6.1.2.1.1.1.0");
//!
//! let val = SnmpValue::OctetString(b"trishul-snmp".to_vec());
//! let encoded = encode_value(&val)?;
//! assert_eq!(decode_value(&encoded)?, val);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Poll an SNMPv2c agent with [`Manager`]:
//!
//! ```no_run
//! use std::time::Duration;
//! use trishul_snmp::{Manager, V2cConfig};
//!
//! # async fn run() -> Result<(), trishul_snmp::Error> {
//! let cfg = V2cConfig::new("127.0.0.1", "public")
//!     .with_port(161)
//!     .with_timeout(Duration::from_secs(2));
//! let mgr = Manager::connect_v2c(cfg).await?;
//! let resp = mgr.get(["1.3.6.1.2.1.1.1.0"]).await?;
//! for vb in &resp.varbinds {
//!     println!("{} = {:?}", vb.oid, vb.value);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Ergonomic imports
//!
//! The primary types are re-exported at the crate root:
//!
//! ```
//! use trishul_snmp::{
//!     decode_notification, Error, ListenerConfig, Manager, NotificationListener,
//!     Notifier, Oid, SnmpResponder, SnmpValue, Target, V1Config, V2cConfig, VarBind,
//!     WalkOptions,
//! };
//! assert!(!trishul_snmp::VERSION.is_empty());
//! ```

#![warn(missing_docs)]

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
    AuthKey, CachedEngineState, EngineCache, PrivKey, UsmKeyCache, UsmLocalEngine,
    UsmSecurityLevel, UsmUser, V3Config,
};
pub use crate::target::{IntoTarget, Target};
pub use crate::transport::dispatcher::RetryPolicy;
pub use crate::transport::shared::{SharedTargetTransport, SharedUdpTransport};
pub use crate::transport::udp::UdpClient;
pub use crate::types::oid::Oid;
pub use crate::types::value::SnmpValue;
pub use crate::types::varbind::{ErrorStatus, Response, VarBind};
