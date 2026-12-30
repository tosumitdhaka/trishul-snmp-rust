# D3 isolated borrowed-Ku-cache-query experiment — HOLD

**Research branch only. Unmerged. Not included in the conservative v0.2.5 draft PR #44.** Issue #36 remains open. This report preserves a completed predeclared experiment; it is not a recommendation to merge, publish or release the candidate.

## Exact source and evidence

- A: [conservative baseline 9a6a9eea](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/9a6a9eea29a91f447006821fc173e06c7259b146).
- B: [isolated D3 candidate 8b33a269](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/8b33a269a2a0687b480b45a6075ddd063992b7fe). The only runtime difference is the historical lawful borrowed Ku lookup in `src/security/usm/engine.rs`. No D1, D2, D4, crypto, public API or dependency changes.
- A overlays the common additional regression tests at `fcfc01f5`; B also tests the private borrowed-key equivalence and collisions. These are test-only differences.
- Exact driver and protocol: [cea09082](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/cea09082834e6b031cec5e60495826c338f77bbc/.github/research/d3).
- [Benchmark job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664931384/job/162982096643), [ordinary CI](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664931400): all 12 ordinary jobs passed, while the benchmark's *decision* was HOLD. Runner success is not a performance pass.
- [Original evidence ZIP](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664931384/artifacts/18208807336), 48,322,527 bytes, SHA-256 `d0d033669e2e4a15db96450c5ac21e1462cc88a78bfce724301eaadbc3a9390e`. The exact ZIP digest and size were independently verified before extraction. Original GitHub artifact expiry: 2027-02-28 03:50:46 UTC. Compressed duration traces for all 580 timed process records remain in that original artifact, **not** in this branch's data archive.

## What was measured

A and B built separately, all-features/release/locked, using Rust 1.101.0 under Ubuntu 24.04 on the same runner (4 logical Intel Xeon 6975P-C CPUs, client pinned to CPU 0). Distinct worktrees, target directories, allocator and plain executables; dependency graphs and fixture hashes verified equal. All inputs are fixed, synthetic, public fixture data; network cases use actual loopback SNMPv3 sessions. No production devices or private credentials.

26 predeclared panels; fresh processes, balanced AB/BA or ABBA/BAAB blocks, distinct calibrated allocator/time/RSS passes. Established noAuth16/auth16 wrap bypass each had 32 duplicate-arm blocks and 120,000 measured operations/process after 4,096 warmups. Fresh authenticated Ku-hit16 had 12 duplicate-arm blocks and 32,768 operations/process after 2,048 warmups. Other fresh hit/miss and real fresh-session engine-cache/Ku-cache combinations ran six balanced pairs with 8,192 hit or 4,096 slow/cold observations/process and 256 warmups. The pinned script is the exact protocol source.

Service rate uses the sum of individually timed operations, not the whole fixture wall time. RSS is an independent process high-water measure, and does not measure live heap. The calibrated Rust allocator records requested calls/bytes, not all external allocations or currently retained bytes. The loopback responder reply count is not a kernel-drop metric.

- 1,472 actual process rows (580 timing, 580 RSS, 312 allocation). 33,816,576 timed duration samples; separate RSS runs same measured observation count; 26,112 allocator observations; 67,659,264 total measured observations across all three passes.
- 2,079,072 recorded validated loopback replies across measurement passes; no fixture validation failures recorded.
- A/B matched 63/64 USM tests, 18 V3 integration tests each (one existing ignored each), 80/80 deterministic synthetic wire messages equal. Ordinary net-SNMP conformance 7/7, including authenticated and privacy cases; Python wheel/bindings suite 22/22; all 12 ordinary CI checks green.
- Independently re-read all per-operation timed samples and recomputed count, sum, p50/p95/p99 for every trace plus every process-level paired metric; all 182 summary records reconciled. Raw process records retain every individual observation at the process-summary level, including adverse excursions; summaries retain full paired ratios and same-arm duplicates. All 14 isolated allocator checks passed.

## Frozen decision gates

Compare candidate/baseline block ratios, taking geometric means within duplicate-arm blocks; use the stated distribution-free median interval ranks 10/23 for 32 blocks, 3/10 for 12, 1/6 for 6. For each of 26 panels, require lower rate bound ≥0.95 and upper p95, p99, RSS bounds ≤1.05, 1.10, 1.10, respectively. This is a single-runner study, not a universal worst-case guarantee.

**102/104 gated metrics passed, 2 remain inconclusive, 0 prove an adverse interval. HOLD.** Both unresolved intervals overlap the acceptable range and exceed the p95 limit at the upper bound. The median is near neutral in both cases; the result shows uncertainty, not a demonstrated harmful median.

| Panel / mode / varbinds | Metric | Median paired B/A | Interval | Above 1.05 |
| --- | --- | ---: | ---: | ---: |
| ku-hit / aes / 16 | p95_ns | 0.9993 | [0.9824, 1.0679] | 1/6 |
| new-both / aes-same / 1 | p95_ns | 0.9950 | [0.9720, 1.0575] | 1/6 |

All primary high-sample controls passed:

| Panel / mode / width | Service rate | p95 | p99 | RSS |
| --- | --- | --- | --- | --- |
| wrap / none / 16 | 1.0280 [1.0269, 1.0298] | 0.9681 [0.9658, 0.9703] | 0.9537 [0.9329, 0.9632] | 0.9988 [0.9894, 1.0088] |
| wrap / auth / 16 | 1.0141 [1.0124, 1.0161] | 0.9872 [0.9860, 0.9896] | 0.9853 [0.9747, 1.0116] | 1.0069 [1.0000, 1.0179] |
| ku-hit / auth / 16 | 1.0179 [1.0117, 1.0237] | 0.9964 [0.9901, 1.0126] | 1.0480 [1.0021, 1.0725] | 0.9948 [0.9865, 1.0105] |

Fresh auth-hit16 p99 increased about 4.8% in median paired ratio, but its upper interval stayed below 1.10. Same-arm duplicate p99 varied materially in some cohorts; all duplicate values are preserved. Passing primary gates here does not resolve combined D1–D3 uncertainty on another code combination.

## Allocation findings

| Isolated operation | A → B calls | Requested bytes saved |
| --- | ---: | ---: |
| Fresh auth cache hit, 1 or 16 VB | 14 → 13 | 21 |
| Fresh AES cache hit, same or distinct phrase, 1 or 16 VB | 23 → 21 | 42 |
| True empty auth cache | 18 → 18 | 0 |
| True empty AES, distinct phrases | 29 → 29 | 0 |
| Initially empty AES, same phrase | 27 → 26 | 21 |
| Established noAuth/auth width16 wrap bypass | 3 → 3 | 0 |

Initially empty AES with the same authentication/privacy fixture phrase has a second cache lookup hit after the first insertion, not two independent KDF misses. Fresh actual loopback session with both caches primed records about 53.0156→52.0156 Rust allocator calls for auth and 69.0156→67.0156 for AES. No global single-KDF or cache-clear barrier claim, no blanket throughput improvement, no zeroization certification inferred from this measurement.

## Evidence files

- [process-alloc.jsonl](process-alloc.jsonl), [process-time.jsonl](process-time.jsonl), [process-rss.jsonl](process-rss.jsonl): all original process summary fields, reserialized as JSONL and partitioned by pass; counts sum to 1,472.
- [summary.json](summary.json): all 182 metric records, including complete paired ratios and same-arm values.
- [allocation-checks.json](allocation-checks.json): all 14 original allocator gate checks.
- [provenance.json](provenance.json): source/build/fixture SHA-256, exact artifact digest and sanitized runner details; absolute runner paths, private host identifiers, signed URLs, raw protocol payloads and credentials are not archived.
- [protocol.json](protocol.json): frozen panel matrix/gating manifest reproduced from the exact pinned driver, with identical sample counts and thresholds. Use the pinned driver for authoritative orchestration.

Raw per-operation duration arrays are separately retained by the original CI artifact only and subject to expiry. These files preserve all measured process-level data without making any new runtime or benchmark workflow change. This isolated experiment remains HOLD and unmerged.
