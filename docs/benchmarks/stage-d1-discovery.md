# Stage D1: borrowing the discovery REPORT buffer

> **Experimental result, not in the v0.2.5 candidate.** The measurements below describe the pinned treatment, not the shipping runtime. See the [final Stage D disposition](stage-d-disposition.md).

**Scope:** SNMPv3 *cold discovery*, not ordinary authenticated traffic. The discovery handler uses the same envelope and ScopedPDU decoders as the owning wrappers but no longer copies their temporary byte fields. The decoded PDU still owns its values. The model takes its own engine-ID copy after validation; a configured fleet cache takes a second independent copy. The public codec API, outbound message encoding, and authentication and recovery rules do not change.

## Allocations per completed operation

Six same-host AB/BA pairs gave the following median requests to the Rust allocator. Bytes are requested bytes, **not** peak heap or RSS. The control and treatment used identical locked release builds, known SHA-256-authenticated GETs on loopback, and a calibrated allocation-only binary separate from the timing binary.

| Operation | Calls: before → after | Bytes: before → after |
| --- | ---: | ---: |
| Connect, engine cache configured but empty | 38.002 → 36.002 | 69,473.82 → 69,429.07 |
| Connect, no engine cache configured | 35.002 → 32.002 | 69,446.82 → 69,394.07 |
| Explicit rediscovery | 25.002 → 23.002 | 2,097.47 → 2,051.84 |
| Connect, engine cache hit | 12 → 12 | 1,775 → 1,775 |
| Established-session GET | 27.002 → 27.002 | 1,907.83 → 1,907.83 |

The cold paths saved two allocations with a fleet cache and three without one. A cache hit bypasses discovery; as expected it did not save allocations. The counts include the measured operation on both sides of the local fixture in one process. This is **not** an across-the-board latency or throughput improvement.

## Timing, variability, and control results

The first comparison rotated five cohorts over six balanced pairs; each timing process validated 10,000 operations, and each allocation process validated 512. All 120 observations are retained. The cached-connect p99 candidate/baseline ratio was **1.0972**: all six ratios were above one and three exceeded 1.10. Individual cold-connect and established-GET p99 ratios reached **1.5801** and **1.8575**. Median throughput ratios were 1.0023 (cold, cache configured), 1.0110 (cold, no cache), 0.9980 (rediscover), 0.9803 (cached connect) and 0.9945 (established GET).

A separate CI job repeated the **same two revisions** for the noisy cohorts. Each of 12 balanced ABBA/BAAB blocks ran four fresh timing processes per cohort, each validating 30,000 operations. The table compares the geometric mean of the two candidate measurements against the two baseline measurements in each block, then takes the median across blocks. p95/p99 are percentiles of individual operation times within each process, not percentiles of batch means. The operation rate is completed operations divided by the sum of measured operation times; it excludes out-of-band fixture validation and is not fleet requests per wall-clock second.

| Candidate / baseline | Rate | p95 | p99 | p99 range (12 blocks) | Peak process RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cached connect | 1.0051 | 0.9995 | 0.9959 | 0.9093–1.0923 | 1.0003 |
| Cold connect, cache configured | 1.0026 | 0.9939 | 0.9915 | 0.9424–1.1061 | 1.0052 |
| Established GET | 1.0038 | 0.9845 | 0.9961 | 0.9683–1.1207 | 1.0022 |

The original cached-connect p99 effect was **not reproduced**. One cold block and one established-GET block each exceeded 1.10 at p99. One warm GET p95 reached 1.1099, and one cached-connect p95 reached 1.0575. No cohort median crossed the agreed regression thresholds (5% for rate/p95; 10% for p99/process RSS) in either study. Individual tail excursions did occur in both; the raw observations are retained. This does not establish latency equivalence, exclusive heap usage, absence of kernel drops, or behavior on real devices. RSS is the whole fresh process in KiB; there was no kernel-drop counter.

## Provenance and correctness

* [Control commit](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/2e1a9f53c5a2db507c830119e661433869ffc13a) uses post-C production source with D0 fixtures, identical D1 tests and measurement controls. [Treatment](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/eeee5b428b24ab9cc4600549ca6fc2f62a11c751) changes only the discovery module. Cargo.lock and the probe were matched; Rust 1.101.0, all features, release, one pinned CPU, fresh processes and separate build/target directories. Source paths, Cargo executable identity, and binary digests were checked before measurement.
* [First job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52293878442/job/161723808071): 600,000 timed and 30,720 allocation-only operations; 1,009,392 expected successful loopback replies checked against the responder count. [Artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52293878442/artifacts/18047624789) SHA-256: `f5b33a2aaa7b1267023d0ec8629285873decbc1d52bb60d0b9160cd15539697a`. An earlier workflow failed validation before scheduling a job and contributed no data.
* [Tail sensitivity job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52294955635/job/161727406990): 4,320,000 timed operations; 5,760,288 expected successful loopback replies checked. [Artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52294955635/artifacts/18050261508) SHA-256: `3131342429111d93a7706d7bdd2587689b8328ba8036b3f1ca86bce577ef8b5c`.
* [All 264 process-level observations](stage-d1-discovery.csv) preserve initial and supplemental results, including unfavorable runs. A blank kernel-drop field means unobserved. The original [measurement scripts](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/f2a98f93180141811d20ccfdcc87ca6c450b8791/.github/bench/d1) remain available at the measured orchestration revision; they are not required in normal CI.
* The two measured arms each passed the same 38 selected release USM tests and 18 release V3-manager tests. The added regression overwrites the accepted packet buffer, then verifies both owned state copies and their time anchor survive rejected inputs. Existing same-peer concurrent GETs check payload identity and delivery; those functional tests are not a concurrent speed benchmark. The [external conformance job](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52293887229/job/161723991184) separately confirmed live snmpd authNoPriv and authPriv exchanges (AES; 3DES remains an internal fixture).
