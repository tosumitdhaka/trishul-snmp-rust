//! Native Rust SNMP toolkit: async manager, notifications, read-only responder,
//! and compiled-JSON MIB enrichment for SNMPv1, SNMPv2c, and SNMPv3 (USM).
//!
//! # Quickstart
//!
//! Construct validated OIDs with [`oid!`] and round-trip BER values:
//!
//! ```
//! use trishul_snmp::codec::{decode_value, encode_value};
//! use trishul_snmp::{Oid, SnmpValue, Target, oid};
//!
//! let sys_descr = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
//! let prefix = Oid::parse("1.3.6.1.2.1.1")?;
//! assert!(sys_descr.starts_with(&prefix));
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
//! Poll an SNMPv2c agent with [`Manager`], automatic `tooBig` batch splitting,
//! and configurable [`RetryPolicy`]:
//!
//! ```no_run
//! use std::time::Duration;
//! use trishul_snmp::{Manager, RetryPolicy, V2cConfig, WalkOptions, oid};
//!
//! # async fn run() -> Result<(), trishul_snmp::Error> {
//! let cfg = V2cConfig::new("127.0.0.1", "public")
//!     .with_port(161)
//!     .with_timeout(Duration::from_secs(2))
//!     .with_retry_policy(RetryPolicy::exponential(
//!         Duration::from_millis(100),
//!         Duration::from_secs(2),
//!     ));
//! let mgr = Manager::connect_v2c(cfg).await?;
//!
//! let sys_descr = mgr.get_one(oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await?;
//! println!("{} = {}", sys_descr.oid, sys_descr.value);
//!
//! let rows = mgr
//!     .bulkwalk(
//!         oid!(1, 3, 6, 1, 2, 1, 2, 2),
//!         WalkOptions::default().with_allow_non_increasing(true),
//!     )
//!     .await?;
//! println!("walked {} varbinds", rows.len());
//! # Ok(())
//! # }
//! ```
//!
//! # Fleet Polling & Shared Caches
//!
//! Share a single UDP socket across many targets with [`SharedUdpTransport`]
//! and [`Manager::connect_v2c_shared`] (or `connect_v1_shared` /
//! `connect_v3_shared`). For SNMPv3 fleets, pair with [`UsmKeyCache`] and
//! [`EngineCache`] (requires the `v3` feature):
//!
//! ```no_run
//! use std::net::SocketAddr;
//! use trishul_snmp::{Manager, SharedUdpTransport, V2cConfig, oid};
//!
//! # async fn poll_fleet() -> Result<(), trishul_snmp::Error> {
//! let shared = SharedUdpTransport::bind("0.0.0.0:0".parse::<SocketAddr>().unwrap()).await?;
//! let mgr = Manager::connect_v2c_shared(V2cConfig::new("10.0.0.10", "public"), &shared).await?;
//! let vb = mgr.get_one(oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await?;
//! println!("sysUpTime = {}", vb.value);
//! # Ok(())
//! # }
//! ```
//!
//! # Feature Flags
//!
//! | Feature | Default | Description |
//! |---|:---:|---|
//! | `v3` | Yes | SNMPv3 USM auth/priv, engine discovery, [`UsmKeyCache`], [`EngineCache`] |
//! | `mib` | Yes | Compiled-JSON [`MibBundle`] loader, symbol lookup, enums/`BITS`/`UNITS`/`DISPLAY-HINT` |
//! | `cli` | Yes | `tsnmp` CLI binary target |
//! | `serde` | No | `Serialize`/`Deserialize` derives on core SNMP types |
//! | `tracing` | No | Zero-cost-when-disabled `tracing` spans & events (`RUST_LOG=trishul_snmp=debug`) |
//!
//! # Ergonomic imports
//!
//! Primary types and [`oid!`] are re-exported at the crate root:
//!
//! ```
//! use trishul_snmp::{
//!     decode_notification, oid, Error, ListenerConfig, Manager, NotificationListener,
//!     Notifier, Oid, RetryPolicy, SharedUdpTransport, SnmpResponder, SnmpValue, Target,
//!     UdpClient, V1Config, V2cConfig, VarBind, WalkOptions,
//! };
//! assert!(!trishul_snmp::VERSION.is_empty());
//! assert_eq!(oid!(1, 3, 6, 1).to_string(), "1.3.6.1");
//! ```

#![cfg_attr(docsrs, feature(doc_auto_cfg))]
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
