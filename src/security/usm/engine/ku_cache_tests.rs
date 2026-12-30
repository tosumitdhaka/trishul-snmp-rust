//! Synthetic cache contract checks. No key bytes are included in diagnostics.
use super::{AuthProtocol, UsmKeyCache};
use std::sync::Barrier;

#[test]
fn shared_hit_preserves_protocol_boundaries_fifo_and_returned_ownership() {
    use AuthProtocol::{Sha1, Sha256};
    let cache = UsmKeyCache::with_capacity(2);
    let p = b"fixture-a";
    let longer = b"fixture-a\0b";
    let (mut returned, inserted) = cache.get_or_derive(Sha256, p);
    assert!(inserted);
    returned.fill(0);
    assert!(cache.get_or_derive(Sha256, longer).1);
    // A separate byte owner must find the same entry, without promoting it.
    let independent = p.to_vec();
    let (hit, inserted) = cache.get_or_derive(Sha256, &independent);
    assert!(!inserted);
    assert!(hit.as_slice() != returned.as_slice());
    assert!(cache.get_or_derive(Sha1, p).1);
    assert!(!cache.get_or_derive(Sha256, longer).1);
    assert!(cache.get_or_derive(Sha256, p).1);
    assert_eq!(cache.len(), 2);
    assert_eq!(format!("{cache:?}"), "UsmKeyCache(<redacted>)");
    cache.clear();
    assert!(cache.is_empty());
    assert!(cache.get_or_derive(Sha1, p).1);
}

#[test]
fn shared_parallel_first_use_inserts_once_per_key() {
    let cache = UsmKeyCache::new();
    let barrier = Barrier::new(4);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let cache = &cache;
                let barrier = &barrier;
                scope.spawn(move || {
                    let p: &[u8] = if i < 2 { b"fixture-a" } else { b"fixture-b" };
                    barrier.wait();
                    cache.get_or_derive(AuthProtocol::Sha256, p).1
                })
            })
            .collect();
        let inserted: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_ne!(inserted[0], inserted[1]);
        assert_ne!(inserted[2], inserted[3]);
    });
    assert_eq!(cache.len(), 2);
    let singleton = UsmKeyCache::with_capacity(0);
    assert!(
        singleton
            .get_or_derive(AuthProtocol::Sha256, b"fixture-a")
            .1
    );
    assert!(
        singleton
            .get_or_derive(AuthProtocol::Sha256, b"fixture-b")
            .1
    );
    assert_eq!(singleton.len(), 1);
}

#[test]
fn returned_ku_outlives_eviction_and_clear() {
    let cache = UsmKeyCache::with_capacity(1);
    let (returned, inserted) = cache.get_or_derive(AuthProtocol::Sha256, b"public-fixture-one");
    assert!(inserted);
    let (reference, inserted) = cache.get_or_derive(AuthProtocol::Sha256, b"public-fixture-one");
    assert!(!inserted);
    let (_, eviction_inserted) = cache.get_or_derive(AuthProtocol::Sha1, b"public-fixture-two");
    assert!(eviction_inserted);
    cache.clear();
    assert!(cache.is_empty());
    assert!(!returned.is_empty() && returned.as_slice() == reference.as_slice());
}

#[test]
fn parallel_clear_and_insert_preserve_capacity_after_quiescence() {
    let cache = UsmKeyCache::with_capacity(2);
    let barrier = Barrier::new(4);
    std::thread::scope(|scope| {
        for worker in 0..4 {
            let cache = &cache;
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                for round in 0..8 {
                    if worker == 3 {
                        cache.clear();
                    } else {
                        let values: [&[u8]; 3] =
                            [b"public-fixture-a", b"public-fixture-b", b"public-fixture-c"];
                        let (returned, _) =
                            cache.get_or_derive(AuthProtocol::Sha256, values[(worker + round) % 3]);
                        assert!(!returned.is_empty());
                    }
                    assert!(cache.len() <= 2);
                }
            });
        }
    });
    // clear() does not cancel an in-flight derivation. Only this quiescent
    // clear is required to leave the cache empty.
    cache.clear();
    assert!(cache.is_empty());
}
