//! Crate error taxonomy (`Error`, `ProtocolError`, `TransportError`, etc.).

use std::fmt;
use std::sync::Arc;

use crate::types::oid::InvalidOid;
use crate::types::varbind::ErrorStatus;

/// A malformed or unsupported wire-data failure.
///
/// Carries the byte offset into the input where decoding failed when known.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct ProtocolError {
    /// Byte offset into the input where the failure was detected.
    pub offset: Option<usize>,
    /// Human-readable failure description.
    pub message: String,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.offset {
            Some(offset) => write!(f, "protocol error at offset {offset}: {}", self.message),
            None => write!(f, "protocol error: {}", self.message),
        }
    }
}

impl ProtocolError {
    /// Creates a protocol error without a byte offset.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            offset: None,
            message: message.into(),
        }
    }

    /// Creates a protocol error with the byte offset of the failure.
    #[must_use]
    pub fn at(offset: usize, message: impl Into<String>) -> Self {
        Self {
            offset: Some(offset),
            message: message.into(),
        }
    }
}

/// A socket or network transport failure.
#[non_exhaustive]
#[derive(Debug, Clone, thiserror::Error)]
pub enum TransportError {
    /// An I/O or resolution failure, preserving the underlying `std::io::Error`
    /// as `Error::source()` while keeping `TransportError: Clone`.
    #[error("transport failure: {0}")]
    Io(#[source] Arc<std::io::Error>),
    /// A receive timed out.
    #[error("SNMP request timed out waiting for a response")]
    Timeout,
}

impl TransportError {
    /// Wraps an `std::io::Error` into `TransportError::Io`.
    #[must_use]
    pub fn io(err: std::io::Error) -> Self {
        Self::Io(Arc::new(err))
    }
}

impl From<std::io::Error> for TransportError {
    fn from(err: std::io::Error) -> Self {
        Self::io(err)
    }
}

/// A bundled-MIB load or validation failure.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    /// A module or bundle artifact is structurally invalid, with its path.
    #[error("bundle validation failed: {message} (path: {path})")]
    Validation { path: String, message: String },
    /// The bundle could not be loaded.
    #[error("bundle load failed: {0}")]
    Load(String),
}

/// Symbolic or numeric translation failure.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TranslationError {
    /// A base-class translation failure with a free-form message.
    #[error("{0}")]
    Message(String),
    /// An OID string or path is malformed.
    #[error("invalid OID: {0}")]
    InvalidOid(#[from] InvalidOid),
    /// A symbolic identifier cannot be resolved.
    #[error("unknown symbol: {0}")]
    UnknownSymbol(String),
    /// A numeric OID cannot be resolved.
    #[error("unknown OID: {0}")]
    UnknownOid(String),
}

/// A `usmStatsNotInTimeWindows` REPORT's raw bytes plus the adopted peer engine
/// state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineReport {
    /// The raw REPORT message bytes.
    pub raw: Vec<u8>,
    /// The peer engine ID adopted from the REPORT.
    pub engine_id: Vec<u8>,
    /// The peer engine boots value adopted from the REPORT.
    pub engine_boots: u32,
    /// The peer engine time value adopted from the REPORT.
    pub engine_time: u32,
}

/// Top-level crate error.
#[non_exhaustive]
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// Malformed or unsupported wire data; carries a byte offset.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// Bind/connect/send failures.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Retries exhausted.
    #[error("request timed out after {attempts} attempt(s)")]
    Timeout { attempts: u32 },
    /// HMAC mismatch; `Debug` never contains key material.
    #[error("authentication failed")]
    Authentication,
    /// Engine-recovery REPORT pending adoption.
    #[error("engine recovery pending")]
    EngineRecovery(EngineReport),
    /// A walk terminated early on an error response.
    #[error("walk aborted: {} at index {index}", status.label())]
    WalkAborted { status: ErrorStatus, index: u32 },
    /// Bundle loading or validation failure.
    #[error(transparent)]
    Bundle(#[from] BundleError),
    /// Symbolic or numeric translation failure.
    #[error(transparent)]
    Translation(#[from] TranslationError),
    /// Constructor or argument validation failure.
    #[error("invalid input: {0}")]
    InvalidInput(String),
}
