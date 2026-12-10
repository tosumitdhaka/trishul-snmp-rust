//! Crate-internal micro-utilities (zero external dependencies).

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Ergonomic unpoisoning lock helper for internal `Mutex`es.
pub(crate) trait MutexExt<T> {
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T>;
}

impl<T> MutexExt<T> for Mutex<T> {
    #[inline]
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Ergonomic unpoisoning lock helpers for internal `RwLock`s.
pub(crate) trait RwLockExt<T> {
    fn read_unpoisoned(&self) -> RwLockReadGuard<'_, T>;
    fn write_unpoisoned(&self) -> RwLockWriteGuard<'_, T>;
}

impl<T> RwLockExt<T> for RwLock<T> {
    #[inline]
    fn read_unpoisoned(&self) -> RwLockReadGuard<'_, T> {
        self.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[inline]
    fn write_unpoisoned(&self) -> RwLockWriteGuard<'_, T> {
        self.write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Lowercase hex encoding using a stack nibble lookup table (single allocation).
#[cfg(any(feature = "mib", feature = "cli"))]
#[inline]
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Community byte-slice decoding: UTF-8 first, then latin-1 (each byte maps to
/// its Unicode scalar value).
#[cfg(any(feature = "mib", feature = "cli"))]
pub(crate) fn community_to_string(community: &[u8]) -> String {
    match std::str::from_utf8(community) {
        Ok(text) => text.to_string(),
        Err(_) => community.iter().map(|&byte| char::from(byte)).collect(),
    }
}
