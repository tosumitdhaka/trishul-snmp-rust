# D3: borrow the fleet Ku lookup key on a new session

> **Experimental result, not in the v0.2.5 candidate.** The measurements below describe the pinned treatment, not the shipping runtime. See the [final Stage D disposition](stage-d-disposition.md).

A new SNMPv3 session can reuse a fleet cache entry even though it has no localized or compiled keys yet. In this case the first wrap of a GET took **one fewer Rust allocation** for authNoPriv with one fixture passphrase, or **two fewer** for AES authPriv with distinct authentication and privacy fixture passphrases. In both cases the owned, zeroizing Ku returned to the caller is still cloned. An established session bypasses this lookup, and an empty fleet cache still creates its key. This is neither a zero-allocation request nor a change to the key derivation or security protocol.

## What changed and what did not

Compared with the [common cache tests and D2 production baseline](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/5f861b9029ccb4f2ae8b0986cf06d1ec3677af0f), the [treatment](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/09390eb3f89ab2ac2a91f11a70c2751c91b83cc0) changes only `src/security/usm/engine.rs`. The old lookup allocated an owned length-prefixed query before consulting the fleet map. The new borrowed view points at the caller's existing bytes for that call only. Both views compare and hash the same typed pair (authentication protocol and byte slice). The map and insertion-order queue still own zeroizing keys, and only a genuine insertion after the write-lock recheck creates the owned key. Key derivation remains outside the fleet lock; two racing misses may compute independently, but insert only once. The global capacity, FIFO eviction without hit promotion, clear behavior, localized LRUs, credential lifetime, message checks and public APIs are unchanged. The added tests check binary prefix/protocol distinction, FIFO, clamped capacity, clear, redacted Debug, caller-owned returned values, and simultaneous first use. They test behavior, not memory-erasure certification.

## Paired controls and results

[Six-pair job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52323860571/job/161825152543), [12-block follow-up](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52326741002/job/161835086806), [final targeted check](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52329646544/job/161845089120). All [816 fresh-process summaries](./stage-d3-key-cache.csv) are committed, including unfavorable observations. The three runner artifacts are [initial](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52323860571/artifacts/18062802789), [follow-up](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52326741002/artifacts/18065265293) and [targeted](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52329646544/artifacts/18065391275). Their SHA-256 digests are respectively `73b4f2d263218e62a4d134b675f4c133fb8e2512937a4b9047fab0ab7d3e0fef`, `dec5a7eda24ddb5d1c232ca136e1aa88cef0e9b0b8b8a559e9ec526ab68906e6` and `6fa127cf5a3bf6a75cd5f11cb39b1472fa6172bc6a6a13addde2c97f9284f7a1`. Scripts: [six pairs](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/be3cd63d08a8464a3ec968b639c8c5a7dc11eedd/.github/bench/d3), [follow-up](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/ab249c5e46862d1c20bf1452b6724bcfb4d211d9/.github/bench/d3), [targeted](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/28d6617c868985658610bffef69e00bb4c5e1d39/.github/bench/d3).

Every job built the same baseline and treatment on one runner, with Rust 1.101.0, locked release/all-feature builds, distinct build and target directories, Cargo artifact freshness/path checks and binary fingerprints. Each process was pinned to one CPU. Timing and allocation binaries were distinct; the counting binary calibrated a single 257-byte allocation. All panels used fixed, synthetic, known inputs; cache state was explicitly initialized. No key bytes or wire buffers were logged or uploaded. On each run the two builds passed 60 USM tests and 18 V3 manager tests apiece, and the same 80 deterministic GET/trap/inform/proxy messages matched byte-for-byte across revisions. Ordinary [net-snmp conformance](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52323870503/job/161825343345) also printed affirmative live authNoPriv/authPriv markers. External privacy coverage is AES; 3DES is internal compatibility coverage only.

The initial job checked 2,662,656 operations in 336 processes, including 1,381,968 verified loopback replies. Six pairs alternated AB/BA. Each plain process measured 20,000 valid operations (4,096 when populating a fresh cache), and each allocation process measured 512 or 96 respectively. For the slow cohorts 4,096 gives roughly 41 observations in the slowest percentile; D0's 128 operations were not used to estimate p99. In the table, counts and requested bytes are per completed operation (median per arm); timing columns are median candidate/baseline paired ratios. Rate is completed operations per summed measured interval, except the concurrent fleet control uses wall time. Peak RSS is whole-process KiB, not live key-cache memory. An unspecified kernel drop counter remains unknown.

`ku-hit/miss` is the first validated wrap in a newly created session with explicitly primed/empty fleet cache. `wrap` is the already-compiled same-session bypass control. `new-both/engine/ku/empty` measure a real loopback connect plus first GET with both caches primed, only engine cache primed, only Ku primed, or neither primed; replies, values, cache cardinalities and fixed engine ID were checked. `request-get` is an established sequential GET; `fleet-same` is two established AES sessions sharing an endpoint with up to 16 in flight (width here means concurrency, not varbinds). These panels do not measure password strength or claim a result about real-device WAN latency.

| Panel / mode / width | Allocations A → B | Requested B/op A → B | Rate B/A | p95 B/A | p99 B/A | RSS B/A | p99 >1.10 |
|---|---:|---:|---:|---:|---:|---:|---:|
| ku-hit / auth / 1 | 13 → 12 | 1949 → 1928 | 1.0468 | 0.9613 | 0.9728 | 1.0046 | 1/6 |
| ku-hit / auth / 16 | 13 → 12 | 2582 → 2561 | 1.0273 | 0.9778 | 1.0386 | 1.0075 | 2/6 |
| ku-hit / aes / 1 | 22 → 20 | 2462 → 2420 | 1.0138 | 0.9857 | 0.9583 | 1.0030 | 1/6 |
| ku-hit / aes / 16 | 22 → 20 | 3095 → 3053 | 1.0036 | 0.9981 | 0.9913 | 1.0062 | 1/6 |
| ku-miss / auth / 1 | 17 → 17 | 2374 → 2374 | 1.0009 | 0.9991 | 0.9967 | 1.0150 | 0/6 |
| ku-miss / aes / 1 | 28 → 28 | 2940 → 2940 | 1.0005 | 0.9995 | 0.9940 | 1.0051 | 0/6 |
| wrap / auth / 1 | 2 → 2 | 234 → 234 | 0.9784 | 1.0212 | 1.0206 | 0.9961 | 2/6 |
| wrap / aes / 1 | 2 → 2 | 246 → 246 | 1.0037 | 1.0000 | 1.0035 | 1.0091 | 0/6 |
| new-both / auth / 1 | 52.002 → 51.002 | 71186.521 → 71165.542 | 0.9971 | 1.0089 | 0.9967 | 0.9829 | 1/6 |
| new-engine / auth / 1 | 54.010 → 54.010 | 71255 → 71254.964 | 0.9998 | 1.0005 | 0.9915 | 1.0036 | 0/6 |
| new-ku / auth / 1 | 75.002 → 74.002 | 73302.050 → 73281.043 | 1.0011 | 1.0060 | 1.0506 | 0.9949 | 3/6 |
| new-empty / auth / 1 | 77.010 → 77.010 | 73368.964 → 73369 | 1.0002 | 1.0008 | 1.0006 | 1.0076 | 1/6 |
| request-get / auth / 1 | 26.002 → 26.002 | 1899.830 → 1899.830 | 1.0018 | 0.9987 | 0.9998 | 0.9926 | 0/6 |
| fleet-same / aes / 16 | 37.084 → 37.084 | 4311.410 → 4311.410 | 0.9981 | 1.0014 | 0.9994 | 1.0110 | 0/6 |

The distinct fixture passphrases each have a 21-byte encoded lookup key. In all six pairs of isolated hit panels, removing one or two temporary owners saved exactly 21 or 42 requested bytes, respectively. Both one- and sixteen-varbind panels showed those allocation reductions. New engine-cold or cached connects with Ku primed saved one call and about 21 requested bytes per checked operation at the two-endpoint process level; with Ku cold the call count stayed flat. No per-GET saving was measured on the established controls.

## Why two tail checks were needed

The first series had a cold-engine/Ku-hit reconnect p99 above 1.10× in three of six pairs, and scattered excursions in other panels. Rather than average those away, the second job repeated **every** panel with any first-run threshold excursion. It alternated 12 ABBA/BAAB blocks with two fresh processes per arm per block, and compared within-block arm medians. Each process had 30,000 observations (4,096 for new-empty). All 10,276,608 operations and 4,713,504 expected loopback replies were checked. Thresholds for investigation were >5% rate loss or p95 increase, or >10% p99/RSS increase.

| Panel / mode / width | Rate B/A | p95 B/A | p99 B/A | RSS B/A | Block p99 range | p99 >1.10 |
|---|---:|---:|---:|---:|---:|---:|
| ku-hit / auth / 1 | 1.0444 | 0.9640 | 0.9837 | 0.9989 | 0.9134–1.1827 | 1/12 |
| ku-hit / auth / 16 | 1.0194 | 0.9848 | 1.0111 | 1.0006 | 0.8073–1.6174 | 4/12 |
| ku-hit / aes / 1 | 1.0094 | 0.9893 | 1.0156 | 1.0076 | 0.8580–1.2449 | 2/12 |
| ku-hit / aes / 16 | 1.0064 | 0.9933 | 1.0081 | 1.0191 | 0.8917–1.1383 | 2/12 |
| wrap / auth / 1 | 0.9808 | 1.0206 | 1.0208 | 0.9922 | 0.8279–1.1110 | 1/12 |
| new-both / auth / 1 | 1.0025 | 0.9992 | 0.9752 | 1.0003 | 0.7732–1.2797 | 1/12 |
| new-ku / auth / 1 | 0.9967 | 0.9999 | 1.0101 | 0.9977 | 0.9634–1.1162 | 1/12 |
| new-empty / auth / 1 | 0.9998 | 1.0008 | 1.0018 | 1.0024 | 0.9889–1.0123 | 0/12 |

In particular the cold-engine/Ku-hit reconnect p99 ratio was 1.0101× in the second set, with one of 12 blocks >1.10. For **authNoPriv, 16-varbind new-session hit**, the first set had two of six p99 ratios above 1.10, then the second had **four of 12** (max 1.6174×) despite a 1.0111× median. This was not enough evidence to dismiss the tail.

The final single-cohort check used the same revisions, validated user/PDU and timed operation, with 2,048 explicitly unmeasured fixture warmups and 120,000 checked measurements per process. It used 24 balanced ABBA/BAAB blocks, 96 processes and 11,520,000 measured wraps. The predeclared check used the 7th and 18th ordered within-block ratios: approximately 97.73% nominal coverage for a common median *if blocks are independent*; this single-runner interval is not a multi-host guarantee. Rate lower bound had to be ≥0.95; p95, p99 and RSS upper bounds had to stay ≤1.05, 1.10 and 1.10, respectively. Result (lower / median / upper): rate **1.0156 / 1.0260 / 1.0385**, p95 **0.9576 / 0.9692 / 0.9807**, p99 **0.9327 / 0.9685 / 0.9915**, RSS **1.0045 / 1.0121 / 1.0223**. Three of 24 individual p99 block ratios still exceeded 1.10 (max 1.1266×). The targeted check did not show a reproducible material regression by that criterion. These noisy process tails are not an equivalence claim or a blanket latency/speedup claim.
