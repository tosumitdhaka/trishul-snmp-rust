# Stage D: SNMPv3 allocation evidence

**D0 is a fixture repair, not a speedup.** Post-C production source is [8c671e3](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/8c671e3ba2c4cf88f4e7fa454c52f89b9007861b). The [original optimized bench](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52288637433/job/161706368036) exited 101 in setup: it supplied a trap-only local engine for a manager GET. No Criterion sample was produced. This does not invalidate published historical results from other harnesses; they are not a current baseline.

The corrected direct fixture explicitly adopts a synthetic peer. Its isolated fixture clock prevents a pre-generated packet from aging out; the production RNG and all security checks remain active. Each decoded GET must be the original PDU (including request ID 7, OIDs, null values, status and index). The separate loopback GET and 200-row walk use ordinary clocks and ordinary randomness and check the returned values and row order in release mode.

The candidate retains this repair and compatible tests, not the D1–D4 runtime changes. See [the Stage D decision and combined measurements](stage-d-disposition.md).

## Controls and interpretation

- **Discovery:** time fresh manager connects with an empty or populated shared engine cache, or explicit rediscovery of one established peer. Fleet Ku is primed. After each operation check a real loopback GET with no retries, cache engine ID/boots and total successful responder replies (cold/rediscovery: two including verification GET; hit: one). This is not a claim about background packet drops. A separate warm GET row times actual request/response latency.
- **Outbound snapshot and wrapping:** time one already-warm outbound GET with 1 or 16 varbinds. Decode and check every output outside the measurement interval. Split noAuthNoPriv, SHA-256/authNoPriv, SHA-256/AES-128 and SHA-1/3DES. AES and 3DES are controls for later plaintext work; the 3DES case is compatibility coverage, not a recommendation.
- **Fleet Ku:** the first wrap of a newly created session with a primed shared cache versus an empty shared cache; verify entry count and accepted PDU. The separately timed warm authNoPriv wrap of the same session should not reach the fleet lookup. Do not interpret first-wrap numbers as direct KDF timings.
- **Measurement:** use the [frozen D0 harness](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/da3f8228b6018bc5da8854b3e10ff430db000670/.github/bench/stage-d) at `da3f8228b6018bc5da8854b3e10ff430db000670`, then run `bash .github/bench/stage-d/run.sh` from that checkout on a dedicated Linux runner with GNU time, git, Rust 1.101.0, Python 3 and `RUNNER_TEMP` set. Locks and release flags are identical. Fresh processes, one cohort per process. Allocation-only and plain executables have separate targets; calibrate 1 allocation/257 requested bytes before counting. Count Rust alloc/zeroed/realloc requests, not frees/live memory; loopback counts both ends on a single-thread Tokio runtime. Peak RSS is the whole process (KiB), not the sum of requested bytes. Per-operation times exclude input construction and validation; reported operation rate is N/sum(measured intervals), not whole-run throughput. Only the loopback GET measures request latency. Omit p99 below 1,000 samples. No device or remote SNMP endpoint is used.
- **Subsequent gates:** six balanced fresh-process AB/BA pairs per treatment on the same runner, with the identical harness/input/revision-independent build and validation. Store toolkit/CPU/affinity, Cargo lock, target/binary hashes, samples, accepted counts/any errors, allocation calls/bytes, tails and RSS. Retain only separately justified treatments; investigate reproducible >5% throughput or p95 regression, >10% p99 or RSS, any security/correctness mismatch. This D0 run is baseline only, not six treatment comparisons. Stock, raw D0 and subsequent evidence are distinct. Do not interpret green compile-only CI as a benchmark.

## Observed post-C baseline (D0)

[Release measurements and smoke-test log](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52289201015/job/161708260415), measured fixture [`da3f8228`](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/da3f8228b6018bc5da8854b3e10ff430db000670). [Raw JSONL](./stage-d-baseline.jsonl) records all 30 process summaries, including the denominator of each allocation measurement. The [runner artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52289201015/artifacts/18046834552) also contains CPU/affinity, toolchain and binary fingerprints; artifact digest `sha256:78893188a50305b010ac5391355aacdad8405f8e921882d1cedb7c83b0e0d863`. Linux x86_64, Rust 1.101.0, optimized locked all-features build, affinity 0–3 (not pinned to one CPU). One baseline run, **no A/B delta or production capacity claim**. Each network fixture’s responder reply total matched its expected count with zero retries and validated results; unexposed kernel/drop counters remain unknown.

| Operation | Security | VBs | N | p50 / p95 / p99 (µs) | Rust calls / requested B per op | Whole-process peak KiB (plain) |
|---|---|---:|---:|---:|---:|---:|
| connect-cold | auth | 1 | 1024 | 20.164 / 23.398 / 32.228 | 38.004 / 69476.648 | 3780 |
| connect-hit | auth | 1 | 1024 | 5.604 / 8.485 / 17.054 | 12 / 1775 | 3872 |
| rediscover | auth | 1 | 1024 | 11.632 / 12.089 / 19.991 | 25.004 / 2098.941 | 3668 |
| request-get | auth | 1 | 10000 | 13.078 / 13.413 / 21.664 | 27.004 / 1910.66 | 3636 |
| ku-hit | auth | 1 | 10000 | 0.967 / 1.038 / 1.12 | 14 / 1957 | 3384 |
| ku-miss | auth | 1 | 128 | 2830.907 / 2884.561 / n/a | 18 / 2382 | 3252 |
| wrap | none | 1 | 10000 | 0.27 / 0.307 / 0.345 | 3 / 218 | 3420 |
| wrap | none | 16 | 10000 | 0.594 / 0.637 / 0.692 | 3 / 851 | 3480 |
| wrap | auth | 1 | 10000 | 0.547 / 0.589 / 0.634 | 3 / 242 | 3492 |
| wrap | auth | 16 | 10000 | 1.075 / 1.105 / 1.185 | 3 / 875 | 3112 |
| wrap | aes | 1 | 10000 | 1.128 / 1.19 / 1.373 | 3 / 254 | 3392 |
| wrap | aes | 16 | 10000 | 1.72 / 1.778 / 1.914 | 3 / 887 | 3372 |
| wrap | des3 | 1 | 10000 | 5.971 / 6.076 / 7.505 | 5 / 345 | 3580 |
| wrap | des3 | 16 | 10000 | 27.81 / 28.532 / 35.299 | 5 / 1389 | 3360 |
| unwrap | aes | 1 | 10000 | 0.769 / 0.829 / 0.912 | 2 / 137 | 3368 |

Mode keys: `none` = noAuthNoPriv, `auth` = SHA-256/authNoPriv, `aes` = SHA-256/AES-128, `des3` = SHA-1/3DES. Cold connect/rediscover times are completion samples, not independent warm-request tails; 1,024 samples put only ~10 observations in their last percentile. Isolated operation rates are not wire throughput. Release-PDU and 200-row checks on the stock-named Criterion smokes include validation work; the isolated operation timings above exclude it.

Across the 15 cohorts, the plain processes validated 113,200 operations; separately calibrated counting processes validated 3,712. Optimized Criterion test mode actually executed both original USM names and both real-clock authPriv loopback names. The 200-row walk checked the typed value and OID order for every row. Release tests passed 18/18 `v3_manager` and 56/56 selected USM unit tests. The in-process protocol/cipher matrix includes MD5/SHA-1/SHA-224/256/384/512 authentication, SHA-256/AES-128/192/256 and SHA-1/3DES; this is loopback fixture coverage, not third-party 3DES interoperability or certification. Source for [the matrix](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/8c671e3ba2c4cf88f4e7fa454c52f89b9007861b/tests/v3_manager.rs#L148-L219). Independent daemon checks are separate.
