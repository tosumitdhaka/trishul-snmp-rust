# Stage D decision: keep the benchmark repair, not the runtime experiments

The conservative v0.2.5 candidate keeps the production SNMPv3 implementation from [post-Stage-C main](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/8c671e3ba2c4cf88f4e7fa454c52f89b9007861b). It includes the [D0 benchmark repair](stage-d-usm.md) and compatible regression tests. None of the D1–D4 application code is included. The decision does not require changing authentication, privacy, public APIs or cache behavior. [Issue #36](https://github.com/tosumitdhaka/trishul-snmp-rust/issues/36) remains open.

| Experiment | Measured effect on the experimental build | Disposition |
| --- | --- | --- |
| [D1: discovery decoding](stage-d1-discovery.md) | Two to three fewer allocation requests in measured cold discovery/rediscovery cases; cached connect and warm GET unchanged. | Not included in the combined candidate. |
| [D2: peer ID snapshot](stage-d2-peer-snapshot.md) | One fewer allocation (8 requested bytes for the 8-byte fixture ID) per warm wrap. Oversized direct-adoption control remained unchanged. | Not included in the combined candidate. |
| [D3: fleet key-cache lookup](stage-d3-key-cache.md) | Initial wrap with primed cache saved one allocation for authNoPriv or two for distinct auth and privacy fixture phrases. No same-session cache-hit benefit. | Not included in the combined candidate. |
| [D4: plaintext writer fusion](stage-d4-plaintext.md) | Fewer allocations, but single-varbind noAuthNoPriv wrap throughput fell by more than 5% in **all six** paired runs. | Rejected before combined evaluation; wire oracle retained. |

These are controlled measurements of separate, unshipped changes. They must not be added together or reported as v0.2.5 performance.

## Why exclude D1–D3 together?

After removing D4, we compared [D0](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/78f99d54217e376fb7842084e73c8ec52754b2bb) with the [D1–D3 runtime](https://github.com/tosumitdhaka/trishul-snmp-rust/commit/ecc2d845edc726485ad6cb378a7eed204cfadd15). Six alternating AB/BA pairs across 23 workloads yielded 552 process records, 6,273,792 validated observations and 2,808,720 validated network replies. The builds agreed on all 80 deterministic test messages and passed the same USM and manager tests. A wire match is not a timing result.

* In the standalone unauthenticated 16-varbind wrap, candidate/control throughput was **0.94522×** at the paired median (range 0.92992–0.96749×); five of six pairs missed the 0.95 floor. Median p95 latency was 1.04933×; two pairs exceeded the 1.05 ceiling. This is a warm encoder operation, not an end-to-end GET.
* Two other workloads recorded isolated p99 excursions: cached connect (1.22623×, one of six) and first AES wrap with a primed cache and 16 varbinds (1.12701×, one of six). Lower allocator counts did not override the failing throughput gate.

[Combined measurement log](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52345156848/job/161898252627) · [frozen harness](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/62da70bcbada583bec6843ffd86b4d11e0e5aae8/.github/bench/d-combined) · [552 process records](stage-d-combined-raw.jsonl) · [161 metric summaries](stage-d-combined-summaries.jsonl) · [runner artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52345156848/artifacts/18072396069), SHA-256 `4fb5e2edb1a717624d8249c05c9fe8ebd0c20bd9e4d09f8c8a639cb35daee89c`.

## What the attribution run did and did not establish

One follow-up run used four separately built, source-verified revisions: A = D0, B = D1, C = D2, D = D3. Each of four wrap workloads ran in 24 balanced blocks with two observations per arm. Each fresh process performed 2,048 checked warmups and 120,000 measured wraps: 768 fresh processes, 92,160,000 measured wraps and 1,572,864 warmups. Eighty deterministic wires matched. The predeclared bounds use the 7th and 18th ordered paired block ratios; these are single-runner results, not portable bounds.

The original noAuthNoPriv throughput failure **did not reproduce**. For 16 varbinds, D/A throughput was 0.98195× median (bounds 0.97929–0.98880×); none of 24 blocks fell below 0.95. But five of the 64 gated comparisons still could not exclude a p99 increase beyond 10%. Fifty-nine were on the safe side of their limits; none was wholly on the harmful side. D1–D3 were **not** each proved harmful, and the data do not identify a single change to revert.

| Mode, 16 varbinds | p99 comparison | Lower / median / upper ratio |
| --- | --- | --- |
| noAuthNoPriv | B/A | 0.94096 / 1.02902 / 1.21886 |
| authNoPriv | B/A | 0.89179 / 0.99081 / 1.13682 |
| authNoPriv | C/B | 0.92042 / 0.99473 / 1.10422 |
| authNoPriv | D/C | 0.93045 / 1.01404 / 1.13921 |
| authNoPriv | D/A | 0.90605 / 1.02199 / 1.12587 |

Eleven of 24 authenticated D/A p99 block ratios exceeded 1.10; same-arm duplicates were also noisy. That uncertainty is not evidence of a security or correctness failure, nor does it clear the tail-latency gate. We retained the tests and evidence rather than shipping an unqualified runtime change or repeating the experiment until it passed.

[Attribution log](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52355600823/job/161934132195) · [frozen harness](https://github.com/tosumitdhaka/trishul-snmp-rust/tree/b717cbfee4f4c97dc19be6aa62e309f06d559683/.github/bench/d-attribution) · [768 process records](stage-d-attribution-raw.jsonl) · [80 metric summaries](stage-d-attribution-summaries.jsonl) · [runner artifact](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/runs/52355600823/artifacts/18073484906), SHA-256 `46c1835f789d253e56a772e9f010bdcd6b21069a58848fb690d3ccd74716f3ee`.

The JSONL files retain every process or metric-summary record emitted by those two jobs. A null or missing counter is not a measured zero. The expensive evidence workflows are preserved in the linked revisions and are not run in routine CI.
