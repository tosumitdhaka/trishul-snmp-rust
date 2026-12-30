# D1 isolated research results — 2026-12-30

**Experimental only, unmerged.** D1 reuses borrowed discovery decoders but retains all validation, authoritative identity ownership, state and cache behavior. No D2–D4 treatment is included. The frozen comparison ran once. It is not part of conservative v0.2.5 PR #44.

## Provenance and raw data

- Conservative source: `9a6a9eea29a91f447006821fc173e06c7259b146`.
- Test-first immutable control A: [`a231b29864409f54e9d66536879140e763fc143b`](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/a231b29864409f54e9d66536879140e763fc143b).
- Treatment B: [`99b851a22a2d158eebb238d5ecc543a72c962e09`](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/99b851a22a2d158eebb238d5ecc543a72c962e09), changes only `src/security/usm/mod.rs`.
- Instrumentation: [`da0ef4df0ffba5927c1bea67f31a57675042bc95`](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/da0ef4df0ffba5927c1bea67f31a57675042bc95/.github/research/d1), branch-scoped single Linux runner, fixed affinity, identical Rust 1.101.0, features, locked dependencies and fixture across arms. Separate release executables for allocation counting and timing; distinct build/target directories and artifact identities.
- [Predeclared protocol](d1-dec30-protocol.md), [completed evidence job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664804681/job/162981668669), [official raw artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664804681/artifacts/18205542050). Archive digest reported by GitHub: `sha256:d6f3781494b0515e6791686ab70af33c4d2b644d3a3859a145a062c96e3eb541`; official archive expires 2027-02-28. Archive contents were not separately unpacked.
- [Process records](d1-process-rows.jsonl) and [summaries](d1-summary-rows.jsonl) are durable copies of *all* structured JSON measurement payloads emitted by the immutable job, stripped only of timestamps/prefixes. They retain exact logged numeric representations and order. [SHA-256 checksums](d1-results.sha256) for these text files, distinct from the GitHub archive digest, can be checked from this directory with `sha256sum -c d1-results.sha256`. No packet bytes or credential contents are retained.
- 496 timing processes, 84 calibrated counting processes, 35,520,000 timed operations, 86,016 counted operations and 647,168 validated warmups. All 42 timing summaries were independently recalculated from the logged process records with no discrepancies. The job's 57 summary records include 42 timing, 14 allocation and one final disposition.

## Results

All 38 preregistered gate decisions were safe on this runner. Ratios below are median duplicate-balanced B/A block ratios with protocol-specified order-statistic bounds. For p99, the last column preserves all block excursions above +10%, even when the overall interval is inside the gate. Requested bytes are not live heap bytes. Throughput is validated operations divided by whole measured fixture wall time.

| Workload | Rust allocations/op A → B | Δ requested bytes/op | Wall-rate ratio [bounds] | p99 ratio [bounds] | p99 blocks >1.10 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cold configured cache | 38.001 → 36.001 | -44.88 | 0.998 [0.991, 1.010] | 0.976 [0.912, 1.052] | 1/12 |
| Cold, no fleet cache | 35.001 → 32.001 | -52.88 | 0.997 [0.989, 1.009] | 0.984 [0.952, 1.021] | 0/12 |
| Explicit rediscovery | 25.001 → 23.001 | -45.82 | 1.000 [0.988, 1.010] | 0.998 [0.979, 1.012] | 0/12 |
| Cached connect | 12.000 → 12.000 | 0.00 | 1.000 [0.991, 1.020] | 1.000 [0.972, 1.051] | 1/12 |
| Established authenticated GET | 27.001 → 27.001 | 0.00 | 1.007 [0.995, 1.012] | 0.996 [0.988, 1.006] | 0/12 |
| Warm wrap, 16 varbinds, noAuth | 3.000 → 3.000 | 0.00 | 0.959 [0.955, 0.976] | 1.029 [1.014, 1.042] | 6/32 |
| Warm wrap, 16 varbinds, auth | 3.000 → 3.000 | 0.00 | 0.975 [0.971, 0.986] | 1.015 [0.992, 1.045] | 9/32 |

The result is an allocation reduction on cold discovery/rediscovery, not a general speedup. The two warm 16-varbind controls perform no discovery; their whole-fixture throughput nevertheless moved lower (about 4.14% for noAuth and 2.46% for auth). The noAuth lower bound of 0.95455 only narrowly clears the predeclared 0.95 floor. Six noAuth wall-rate blocks fell below 0.95, five auth blocks did; the worst ratios were respectively 0.9138 and 0.7630. The worst warm p99 ratios were 1.2802 and 1.2079. Individual excursions and same-arm duplicate variation remain, rather than being filtered. One runner and descriptive per-panel intervals do not establish equivalence or absence of tails on all hardware. This D1 study does not resolve D1–D3 interaction risk.

## Functional and CI evidence

- Both A and B passed all 6 targeted V3 codec, 63 USM and 19 V3 manager tests (one existing manager test ignored). The new tests cover authoritative vs scoped engine IDs at both limits, state ownership after response overwrite, explicit rediscovery failure, and simultaneous independent cold sessions sharing a peer.
- The immutable job also confirmed 80 deterministic synthetic wire frames match. Same-peer and distinct-peer loopback fleet controls each validated 256 application GETs and 260 successful replies per arm, with no shared dispatcher drops.
- [Control ordinary CI](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664196431) returned all 13 jobs/checks successful. [Candidate ordinary CI](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664804628) returned 12 successful and one Ubuntu failure. [Actual live net-snmp conformance](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664804628/job/162981669418) passed both affirmative authenticated modes, seven tests.
- [Candidate Ubuntu failure](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52664804628/job/162981669352) occurred in unchanged CLI credential test: `TSNMP_AUTH` not set. The positive and negative fixtures each used a separate function-local mutex while setting/removing the same process-global variable. This is source evidence for interference, not an observed interleaving. All 113 Rust source blobs on the frozen experimental tree were searched for direct environment mutation and relevant credential variables. Only these two tests changed the process environment; the remaining CLI end-to-end tests set variables on child commands. Both new D1 unit regressions passed even in the failing Ubuntu job.
- Separate test-only hardening commit [`420c755806bb396de6c5c0366a891fa724883261`](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/420c755806bb396de6c5c0366a891fa724883261) executes the original assertions in isolated test child processes with per-child fixtures. The measured arms remain unchanged and the expensive benchmark is not rerun. New ordinary CI for that hardening must be evaluated independently of the historical benchmark.

No merge, release, tag, or issue closure is authorized by this experimental result.
