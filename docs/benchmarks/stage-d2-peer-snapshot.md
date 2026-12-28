# D2: snapshot the peer engine ID without allocating per ordinary outgoing request

> **Experimental result, not in the v0.2.5 candidate.** The measurements below describe the pinned treatment, not the shipping runtime. See the [final Stage D disposition](stage-d-disposition.md).

A discovered SNMPv3 peer has a 5–32-byte engine ID. The manager previously cloned its `Vec<u8>` under the model mutex on every outgoing wrap, even after discovery. The change copies at most 32 bytes into wrap-local storage in that same transaction. The private snapshot borrows that local storage, **not** the mutex guard or mutable model state. Encoding and authentication still happen after the lock is released. The ID remains owned by the state exactly as before.

This does not truncate the public direct-adoption API: a longer ID still takes the original heap-copy path. Local traps keep their separately owned local authoritative identity, while peer INFORMs and proxy context IDs keep their original selection rules. No public type, wire format, cipher, authentication procedure, key-cache behavior, feature or package version changed in this experiment.

## Matched measurements

[Initial paired job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52302820238/job/161753683262) ([archive](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52302820238/artifacts/18054370314), SHA-256 `05f26b50a467462af67586d13d39360a6405ec743573b70db7304b3d66d610c0`). Both arms had the same ownership regression tests and synthetic fixtures. Control `1b8f5d85aa24c12447733dd74a1ed71938826979` contains the D1-approved production code. Treatment `fac618fe70fb2bf828f9d45542463bcab125e1f2` differs only in `src/security/usm/mod.rs`. The exact [measurement scripts](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/d8c4265588e1f4add4dd6fe3c93d3eca7ea8688d/.github/bench/d2) are pinned; the costly job is not part of ordinary CI.

Six alternating AB/BA pairs, 18 cohorts, 432 fresh processes on one runner and CPU. Identical locked release settings and Rust 1.101.0, separate source/build/target directories, checked Cargo artifacts and distinct executable hashes. For each arm/round/cohort: 30,000 individual timed operations without an allocator wrapper, and 512 observations in a separately calibrated allocator executable. The eight normal wrap cohorts used the same **8-byte** ID and 1 or 16 varbinds. Timed network cases used normal randomness, loopback and 0 retries. Warm target allocations are Rust allocator calls and requested bytes, not resident heap size. RSS is the whole fresh process high-water mark in KiB.

| Per completed operation | Median measured calls, A → B | Requested bytes, A → B |
| --- | ---: | ---: |
| noAuthNoPriv, 1-varbind wrap | 3 → 2 | 218 → 210 |
| SHA-256 authNoPriv, 1 / 16 varbind wrap | 3 → 2 / 3 → 2 | 242 → 234 / 875 → 867 |
| SHA-256/AES-128, 1 / 16 varbind wrap | 3 → 2 / 3 → 2 | 254 → 246 / 887 → 879 |
| SHA-1/3DES, 1 / 16 varbind wrap | 5 → 4 / 5 → 4 | 345 → 337 / 1,389 → 1,381 |
| 96-byte direct-adopt ID, SHA-256 wrap | 3 → 3 | 594 → 594 |
| One established SHA-256 manager GET | 27.00 → 26.00 | 1,907.83 → 1,899.83 |
| Two sessions, same peer, 16 in-flight SHA-256 GETs | 31.08 → 30.08 | 4,008.41 → 4,000.41 |
| Two sessions, distinct peers, 16 in-flight AES GETs | 36.09 → 35.09 | 4,162.48 → 4,154.48 |

All eight normal wrap cohorts saved exactly one allocation and eight requested bytes in every pair. In the 16-varbind noAuthNoPriv case: 3 → 2 calls, 851 → 843 bytes. All four same/distinct-peer fleet cases also saved one call and eight bytes per request, including task/response machinery. Repeated adoption (input vector prepared before timing), cold and cached connect, and rediscovery did **not** gain or add allocator calls. These data concern the peer snapshot, not faster cryptographic primitives.

## Observed limits

6,590,592 measured or counted operations in the initial grid. Loopback servers confirmed the 3,662,016 expected successful replies including setup. For fleet timing, throughput is elapsed wall time including issued batches of 16, while percentiles use each request’s own duration. Fleet allocation observations count the complete issuing/handling interval, rather than adding overlapping per-request allocator differences. Fleet shared-channel drop counts were checked; a raw kernel drop counter was not available. All returned OIDs, values and peer-specific expected results were checked. The two same-peer sessions have distinct requested OIDs, not distinct users.

Most scoping lines have more signal in allocation count than end-to-end speed: the sequential GET throughput median ratio was 1.001×; the four shared-fleet throughput median ratios were 0.998–1.003×. No first-pass cohort median breached the agreed stop thresholds (>5% sustained throughput degradation/p95 increase, >10% p99/RSS increase). Two p99 pairs exceeded 1.10: cached connect 1.2726× (one of six), distinct-peer AES 1.2404× (one of six). See the targeted follow-up below instead of treating those values as pass/fail by themselves.

### Compatibility checks

Both release-built arms passed 39 selected USM tests and 18 V3 manager integration tests. The new regression exercised immutable wire and independent cloned/cleared state for 1-, 5-, 32-, 33- and 255-byte direct-adopted IDs, boot changes, and proxy context. A separate test-only fixed-clock/RNG oracle compared each byte of 80 emitted envelopes, covering 1/16-varbind GETs, local traps and peer INFORMs, proxy context, five adoptions and all four security modes; raw messages were neither printed nor archived. Production time/randomness was not changed. The [candidate conformance log](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52302830955/job/161753824801) records actual live local net-snmp authNoPriv and authPriv success; external privacy interop was AES, not 3DES. Existing cancellation, key invalidation and wrong-input assertions remain intact. This is functional parity on fixtures, not a certification, exhaustive interoperability proof or release.

### Tail follow-up

[Targeted paired job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52304009144/job/161757667599) ([archive](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52304009144/artifacts/18052119574), SHA-256 `325b2f53cc60980ef973c680a7cdaecaad89ff09d711bae4387a644b025f96f0`). The source arms and probe stayed fixed. For each of the two named cohorts, 12 ABBA/BAAB blocks used two fresh timing processes per arm per block, 30,000 samples each. Across the 96 processes, 2,880,000 operations and 2,880,288 completed local replies including setup. The 80-message wire comparison and both arms’ functional suites passed again.

| Cohort | Median paired throughput ratio | p95 ratio | p99 ratio (range; blocks above 1.10) | Peak RSS ratio |
| --- | ---: | ---: | --- | ---: |
| Cached connect, SHA-256 | 0.9970 | 1.0062 | 0.9957 (0.9073–1.2553; 1/12) | 0.9982 |
| Distinct peers, AES-128, 16 concurrent | 0.9984 | 1.0014 | 1.0009 (0.9615–1.0578; 0/12) | 1.0060 |

Ratios are candidate/control, taking the median of each arm’s two processes within a block first. The cached-connect p99 remained noisy: in block 8, BAAB produced 10,038 / 7,087 / 7,066 / 7,728 ns. That cohort’s timed operation does not wrap a request, and no reproducible direction of harm emerged. These runs do not establish tail equivalence, zero loss on arbitrary networks or a release-wide latency gain. The supportable result is one fewer heap allocation for a wrap whose peer engine ID fits in local storage, with the previously documented long-ID fallback.

All [528 process observations](stage-d2-peer-snapshot.csv) are retained, including the two adverse initial observations and all duplicate controls. Empty allocation/latency columns mean that metric was not measured in that process; the last column is unavailable kernel-drop telemetry, not zero. For materializing both measurement conditions, use the pinned [initial scripts](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/d8c4265588e1f4add4dd6fe3c93d3eca7ea8688d/.github/bench/d2) and [supplemental scripts](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/65f1340c68cde14bd5bb5fee1d57dde0f5be0359/.github/bench/d2).
