# Benchmarks (`trishul-snmp v0.2.x`)

This document records reproducible performance benchmarks for `trishul-snmp-rust`:

1. **5-Way Apples-to-Apples (`pysnmp 7.1.32 = 1.00×` Baseline)** — `pysnmp 7.1.32`, pure-Python `trishul-snmp v0.7.2`, `trishul-snmp-rust v0.1.1`, `trishul-snmp-rust v0.2.0` (Native), and `trishul-snmp-rust v0.2.0` (PyO3 `trishul-snmp-rust`).
2. **`v0.2.0` vs `v0.1.1`** (previous Rust release) — struct memory footprint, microbenchmark latency & heap allocations, and UDP loopback throughput.
3. **`trishul-snmp-rust v0.2.0` vs `trishul-snmp` (Python `v0.7.2`) vs `pysnmp 7.1.32`** — microbenchmarks, walk/bulkwalk/responder/fleet/5k-MIB workloads, end-to-end UDP loopback throughput, and cold startup latency.
4. **PyO3 Python Bindings (`trishul-snmp-rust`)** — calling `trishul-snmp-rust v0.2.0` directly from Python across real FFI (with GIL release during Tokio I/O and full Python object marshaling).
5. **`v0.2.3` Hot-Path Optimization Delta** — measured loopback throughput and latency gains from Phase 2 Waves 1–3 optimizations over the `v0.2.2` baseline.

## Running the Criterion Suite

Run all Criterion benchmarks locally with:

```bash
cargo bench --all-features
```

You can also target an individual suite:

```bash
cargo bench --all-features --bench codec
```

| Benchmark file | Coverage |
|---|---|
| `benches/codec.rs` | BER v2c 1-VB `GetRequest` & 25-VB `Response` encode/decode |
| `benches/oid.rs` | `Oid::parse`, `Oid::display`, `Oid::clone`, and prefix matching |
| `benches/usm.rs` | `password_to_ku`, `stamp_auth`, `verify_auth`, and warm v3 `authPriv` wrap/unwrap |
| `benches/mib.rs` | Fixture bundle `enrich_varbinds` and 5,000-object MIB `lookup_exact` / `lookup_prefix` |
| `benches/responder.rs` | 1,500-OID bulk load, `lookup_exact`, `lookup_next_many(25)`, and loopback GET / GETBULK |
| `benches/client_loopback.rs` | Sequential & concurrent (16/32-task) v2c GET, 16-target shared-socket fleet polling, 200-OID `walk` & `bulkwalk`, and v3 `authPriv` GET / `bulkwalk` |

---

## 1. 5-Way Apples-to-Apples (`pysnmp 7.1.32 = 1.00×` Baseline)

All five implementations were measured on the same Linux `x86_64` 2-vCPU host (`CPython 3.11.2`, `rustc 1.100.1`) over `127.0.0.1` UDP loopback against a 301-OID `SnmpResponder` (`sysDescr.0` + 200-OID walk table `1.3.6.1.2.1.2.2.1.10.1..=200` + 100 trailing OIDs `1.3.6.1.2.1.2.2.1.11.1..=100`). Figures are medians across 5–7 rounds (15 subprocess runs for cold startup).

| Workload | `pysnmp 7.1.32` (1.00×) | `trishul-snmp` Py `v0.7.2` | `trishul-snmp-rust` `v0.1.1` | **`trishul-snmp-rust` `v0.2.0` (Native)** | **`trishul-snmp-rust` `v0.2.0` (PyO3)** |
|---|---:|---:|---:|---:|---:|
| **500 seq v2c `GET`** | 2,212 req/s (p50 449.6 µs, **1.00×**) | 12,817 req/s (p50 74.0 µs, **5.79×**) | 29,104 req/s (p50 33.4 µs, **13.16×**) | **42,447 req/s** (p50 23.0 µs, **19.19×**) | 29,250 req/s\* (p50 33.0 µs, **13.22×**) |
| **32 × 20 conc v2c `GET`** (640 total) | 2,272 req/s (p50 14,049.4 µs, **1.00×**) | 14,398 req/s (p50 2,202.7 µs, **6.34×**) | 79,655 req/s (p50 374.9 µs, **35.06×**) | **157,559 req/s** (p50 185.8 µs, **69.35×**) | 89,390 req/s\* (p50 354.3 µs, **39.34×**) |
| **200-OID v2c `walk`** (`GetNext`) | 153.92 ms (**1.00×**) | 34.00 ms (**4.53×**) | 7.58 ms (**20.32×**) | **5.37 ms** (**28.69×**) | 5.97 ms (**25.80×**) |
| **200-OID v2c `bulkwalk`** (`-Cr25`) | 20.78 ms (**1.00×**) | 3.26 ms (**6.37×**) | 530.7 µs (**39.15×**) | **270.5 µs** (**76.81×**) | 423.4 µs (**49.07×**) |
| **Cold startup / import** | 104.06 ms (**1.00×**) | 18.31 ms lazy (**5.68×**) / 84.78 ms `V2cManager` (**1.23×**) | 1.08 ms `version` (**96.35×**) / 1.16 ms `--help` (**89.71×**) | **0.99 ms** `version` (**105.11×**) / **1.01 ms** `--help` (**103.03×**) | 11.26 ms `import trishul_snmp_rust` (**9.24×**) |

*\*Cross-process against the same external `SnmpResponder`. Against an in-process responder (see Section 4), PyO3 reaches **37,722 req/s** (p50 `25.5 µs`, **17.05×**) sequential and **98,134 req/s** (p50 `298.5 µs`, **43.19×**) concurrent.*

---

## 1a. `v0.2.3` Hot-Path Optimization Gains (vs `v0.2.2` Baseline)

`v0.2.3` introduces 15 zero-regression optimizations across the BER/USM codec, `RequestDispatcher` (atomic request-ID allocation, direct waiter routing), `SharedUdpTransport` fan-out, `WalkStream`, `SnmpResponder`, and PyO3 marshaling. Same-host UDP loopback measurements (`v0.2.3` vs `v0.2.2`):

| Workload | `v0.2.3` Measured | Gain vs `v0.2.2` |
|---|---:|---:|
| **Sequential v2c `GET`** | **37,442 req/s** | **+9.4%** |
| **32 × 20 concurrent v2c `GET`** | **159,766 req/s** | **+14.1%** |
| **Shared 1-socket multi-target fleet** | **147,176 req/s** | **+20.7%** |
| **200-OID v2c `walk`** (`GetNext`) | **5.3 ms** | **+6.2%** |
| **200-OID v2c `bulkwalk`** (`-Cr25`) | **262.5 µs** | **+15.1%** |
| **Sequential v3 `authPriv` `GET`** | **30,967 req/s** | **+3.6%** |

---

## 2. `v0.2.0` vs `v0.1.1` (Previous Rust Release)

### Struct Memory Footprint (`std::mem::size_of`)

| Type | `v0.1.1` | `v0.2.0` | Delta |
|---|---:|---:|---:|
| `Oid` | 24 B | 56 B | +32 B (+133.3%) |
| `SnmpValue` | 32 B | 32 B | +0 B (+0.0%) |
| `VarBind` | 344 B | 96 B | **-248 B (-72.1%)** |
| `Pdu` | 80 B | 96 B | +16 B (+20.0%) |

*`Oid` stores up to 12 arcs inline (eliminating heap allocations for typical OIDs), while `VarBind` shrank by 72.1% (`344 B` → `96 B`) by boxing optional MIB enrichment metadata.*

### Microbenchmarks (Latency & Heap Allocations)

| Benchmark | `v0.1.1` Median | `v0.2.0` Median | Speedup | `v0.1.1` Allocs/op | `v0.2.0` Allocs/op | Alloc Delta | `v0.1.1` Bytes/op | `v0.2.0` Bytes/op |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| v2c 1-VB `GetRequest` encode | 796.4 ns | 97.5 ns | **8.17×** | 35 | 1 | -97.1% | 451 B | 102 B |
| v2c 1-VB `GetRequest` decode | 374.0 ns | 146.3 ns | **2.56×** | 13 | 2 | -84.6% | 750 B | 102 B |
| v2c 25-VB `Response` encode | 12.16 µs | 2.35 µs | **5.17×** | 633 | 1 | -99.8% | 11,172 B | 870 B |
| v2c 25-VB `Response` decode | 5.63 µs | 1.46 µs | **3.87×** | 224 | 7 | -96.9% | 17,031 B | 3,267 B |
| v3 `authPriv` (SHA-256 + AES-128) warm wrap | 4.56 µs | 809.4 ns | **5.64×** | 136 | 4 | -97.1% | 2,543 B | 317 B |
| v3 `authPriv` (SHA-256 + AES-128) warm unwrap | 1.40 µs | 678.0 ns | **2.07×** | 32 | 8 | -75.0% | 1,427 B | 253 B |
| `Oid::parse` (11 arcs, inline) | 115.5 ns | 61.0 ns | **1.89×** | 4 | 0 | -100.0% | 156 B | 0 B |
| `Oid::display` (11 arcs) | 221.0 ns | 161.9 ns | **1.36×** | 13 | 1 | -92.3% | 298 B | 33 B |
| `Oid::clone` (11 arcs) | 9.1 ns | 6.1 ns | **1.51×** | 1 | 0 | -100.0% | 44 B | 0 B |
| USM `password_to_ku` (SHA-256) | 2.16 ms | 2.10 ms | **1.03×** | 3 | 1 | -66.7% | 1,048,640 B | 32 B |
| USM `stamp_auth` (HMAC-SHA-256, 131 B) | 385.4 ns | 372.8 ns | **1.03×** | 5 | 1 | -80.0% | 476 B | 131 B |
| USM `verify_auth` (HMAC-SHA-256, 131 B) | 325.6 ns | 346.4 ns | **0.94×** | 3 | 0 | -100.0% | 187 B | 0 B |
| MIB `enrich_varbinds` (25 VBs, fixture bundle) | 32.76 µs | 14.41 µs | **2.27×** | 957 | 237 | -75.2% | 35,466 B | 15,616 B |

### End-to-End UDP Loopback Throughput (`127.0.0.1`)

| Workload | `v0.1.1` Total | `v0.2.0` Total | `v0.1.1` Throughput | `v0.2.0` Throughput | Speedup | `v0.1.1` p50 | `v0.2.0` p50 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 500 sequential v2c GET | 17.18 ms | 11.78 ms | 29,104 req/s | 42,447 req/s | **1.46×** | 33.4 µs | 23.0 µs |
| 32 concurrent tasks × 20 v2c GET (640 total, shared `Manager`) | 8.03 ms | 4.06 ms | 79,655 req/s | 157,559 req/s | **1.98×** | 374.9 µs | 185.8 µs |

---

## 3. `trishul-snmp-rust v0.2.0` vs `trishul-snmp` (Python `v0.7.2`) vs `pysnmp 7.1.32`

### Microbenchmarks (Median Latency)

| Benchmark | `trishul-snmp` Python `v0.7.2` | `trishul-snmp-rust v0.2.0` | Rust Speedup |
|---|---:|---:|---:|
| v2c 1-VB `GetRequest` encode | 2.74 µs | 97.5 ns | **28.08×** |
| v2c 1-VB `GetRequest` decode | 5.25 µs | 146.3 ns | **35.91×** |
| v2c 25-VB `Response` encode | 30.22 µs | 2.35 µs | **12.85×** |
| v2c 25-VB `Response` decode | 47.76 µs | 1.46 µs | **32.79×** |
| v3 `authPriv` (SHA-256 + AES-128) warm wrap | 23.40 µs | 809.4 ns | **28.90×** |
| v3 `authPriv` (SHA-256 + AES-128) warm unwrap | 25.01 µs | 678.0 ns | **36.89×** |
| `Oid::parse` / `parse_oid` (11 arcs) | 1.38 µs | 61.0 ns | **22.66×** |
| `Oid::display` / `'.'.join` (11 arcs) | 538.1 ns | 161.9 ns | **3.32×** |
| USM `password_to_ku` (SHA-256, 1 MiB KDF) | 538.55 µs | 2.10 ms | **0.26×** |
| MIB `enrich_varbinds` (25 VBs, fixture bundle) | 103.12 µs | 14.41 µs | **7.15×** |

### Walk, Bulkwalk, Responder, Fleet Polling & 5,000-Object MIB Workloads

| Workload | `trishul-snmp` Python `v0.7.2` | `trishul-snmp-rust v0.2.0` | Rust Speedup |
|---|---:|---:|---:|
| v2c `walk` 200 OIDs (GetNext) | 34.00 ms | 6.49 ms | **5.24×** |
| v2c `bulkwalk` 200 OIDs (`-Cr25`) | 3.26 ms | 372.8 µs | **8.76×** |
| v2c 16 concurrent GET (shared manager) | 2.32 ms (6,885 req/s) | 244.0 µs (65,585 req/s) | **9.53×** |
| v2c 16-target fleet (1 shared UDP socket) | 2.14 ms (7,483 req/s) | 271.6 µs (58,919 req/s) | **7.87×** |
| Responder bulk load (1,500 OIDs) | 1.60 ms | 378.5 µs | **4.22×** |
| Responder `lookup_exact` (1,500 OIDs) | 103.0 ns | 68.4 ns | **1.51×** |
| Responder v2c GET 1 VB (loopback) | 170.3 µs | 31.53 µs | **5.40×** |
| Responder v2c GETBULK `-Cr25` (loopback) | 297.8 µs | 39.53 µs | **7.53×** |
| 5,000-object MIB `lookup_exact` | 2.05 µs | 285.0 ns | **7.18×** |
| 5,000-object MIB `lookup_prefix` | 2.88 µs | 610.2 ns | **4.71×** |

Additional Rust Criterion baselines (`v0.2.0`):

| Criterion Benchmark | Measured Latency / Throughput |
|---|---|
| `v2c_concurrent_32_get` | 380.6 µs (84,080 req/s) |
| `v3_authpriv_get` | 37.98 µs |
| `v3_authpriv_bulkwalk_200` | 443.2 µs |
| `responder/lookup_next_many_25` | 654.8 ns |

### End-to-End Loopback & Cold Startup

See [Section 1](#1-5-way-apples-to-apples-pysnmp-7132--100-baseline) for the full 5-way end-to-end throughput (`42,447 req/s` seq / `157,559 req/s` concurrent — **3.31×** / **10.94×** vs pure Python `trishul-snmp` and **19.19×** / **69.35×** vs `pysnmp`) and cold startup comparison (`0.99 ms` `tsnmp version`, `9.33 ms` empty Python, `11.26 ms` `import trishul_snmp_rust` = `+1.93 ms` overhead, `18.31 ms` lazy `trishul_snmp`, `84.78 ms` `V2cManager`, `104.06 ms` `pysnmp`).

---

## 4. PyO3 Python Bindings (`trishul-snmp-rust`) vs Native Rust & Pure Python

Measured using the release-mode PyO3 `cdylib` (`abi3-py310`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `1.4 MiB`) on the same Linux `x86_64` 2-vCPU host (CPython `3.11.2`). Every measurement crosses the real Python ↔ Rust FFI boundary, releases the GIL (`py.allow_threads`) during Tokio UDP I/O, and returns native Python `list`/`tuple`/`bytes`/`int`/`str` objects.

### Codec, USM v3 & OID Microbenchmarks (Median Latency)

| Workload | Native Rust `v0.2.0` | PyO3 (`trishul-snmp-rust`) | Pure Python `v0.7.2` | PyO3 vs Pure Python | FFI Overhead vs Rust |
|---|---:|---:|---:|---:|---:|
| v2c 1-VB `GetRequest` encode | 97.5 ns | **322.0 ns** | 2,737.4 ns | **8.5×** | 3.3× (+224 ns) |
| v2c 1-VB `GetRequest` decode | 146.3 ns | **546.6 ns** | 5,253.6 ns | **9.6×** | 3.7× (+400 ns) |
| v2c 25-VB `Response` encode | 2.35 µs | **6.00 µs** | 30.22 µs | **5.0×** | 2.6× (+3.65 µs) |
| v2c 25-VB `Response` decode | 1.46 µs | **9.53 µs** | 47.76 µs | **5.0×** | 6.5× (+8.07 µs) |
| v3 `authPriv` (SHA-256 + AES-128) warm wrap | 809.4 ns | **1.32 µs** | 23.40 µs | **17.7×** | 1.6× (+513 ns) |
| v3 `authPriv` (SHA-256 + AES-128) warm unwrap | 678.0 ns | **1.37 µs** | 25.01 µs | **18.2×** | 2.0× (+695 ns) |
| `Oid::parse` (11 arcs) | 61.0 ns | **169.7 ns** | 1,382.2 ns | **8.1×** | 2.8× (+109 ns) |
| `Oid::display` (11 arcs) | 161.9 ns | **276.8 ns** | 538.1 ns | **1.9×** | 1.7× (+115 ns) |

### End-to-End UDP Loopback, Walks & Cold Import (`127.0.0.1`, In-Process Responder)

| Workload | Native Rust `v0.2.0` | PyO3 (`trishul-snmp-rust`) | Pure Python `v0.7.2` | `pysnmp 7.1.32` | PyO3 vs Pure Python | PyO3 vs `pysnmp` |
|---|---:|---:|---:|---:|---:|---:|
| 500 seq v2c GET | 42,447 req/s (11.78 ms, p50 23.0 µs) | **37,722 req/s** (13.26 ms, p50 25.5 µs) | 12,817 req/s (39.01 ms, p50 74.0 µs) | 2,212 req/s (226.0 ms, p50 449.6 µs) | **2.9×** | **17.05×** |
| 200-OID v2c `walk` | 5.37 ms | **5.97 ms** (4.85 ms in-proc) | 34.00 ms | 153.92 ms | **5.7×** (7.0× in-proc) | **25.80×** |
| 200-OID v2c `bulkwalk` (`-Cr25`) | 270.5 µs | **423.4 µs** (353.4 µs in-proc) | 3.26 ms | 20.78 ms | **7.7×** (9.2× in-proc) | **49.07×** |
| 16 concurrent v2c GET (Batch FFI / Tokio fan-out) | 244.0 µs (65,585 req/s) | **249.5 µs (64,118 req/s)** | 2.32 ms (6,885 req/s) | — | **9.3×** | — |
| 16 concurrent v2c GET (Per-call `ThreadPoolExecutor`) | 244.0 µs (65,585 req/s) | 0.63–0.96 ms (16.7k–25.4k req/s) | 2.32 ms (6,885 req/s) | — | **2.4–3.7×** | — |
| 32 × 20 concurrent v2c GET (640 total, Batch FFI) | 157,559 req/s (4.06 ms, p50 185.8 µs) | **98,134 req/s** (6.52 ms, p50 298.5 µs) | 14,398 req/s (44.45 ms, p50 2,202.7 µs) | 2,272 req/s (281.65 ms, p50 14,049.4 µs) | **6.8×** | **43.19×** |
| Cold import (`import trishul_snmp_rust`) | 1.01 ms (`tsnmp`) | **11.26 ms** | 84.78 ms (`V2cManager`) | 104.06 ms | **7.5×** | **9.24×** |

### Architectural Takeaways

- **Coarse-grained operations (`walk`, `bulkwalk`, `get_many`, `SharedPoller`, USM v3 `authPriv`) achieve near-native Rust throughput (6.8×–18.2× over pure Python):** The entire multi-PDU round-trip loop or Tokio task fan-out executes in Rust with the GIL released, crossing FFI only once to materialize the final Python result list.
- **Fine-grained per-item marshaling eats into gains:** Decoding a 25-VB `Response` spends ~84% of its `9.53 µs` allocating 25 Python tuples, strings, and values under the GIL (`6.5×` slower than native Rust, though still `5.0×` faster than pure Python).
- **Tokio batch fan-out (`get_many` / `SharedPoller.poll_v2c`) outperforms Python `ThreadPoolExecutor` by 2.5×–3.8×** by avoiding per-call GIL contention and repeated `block_on` entries.

---

## Methodology & Notes

- **Environment:** All comparisons ran on the same Linux `x86_64` 2-vCPU host using `rustc 1.100.1` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "unwind"`, features `v3,mib`), CPython `3.11.2` with `cryptography` for `trishul-snmp v0.7.2`, and `pysnmp 7.1.32` with `lookupMib=False` and reused `SnmpEngine` / `CommunityData` / `UdpTransportTarget`.
- **Allocation counting:** Heap allocations and bytes/op in Section 2 were measured in a dedicated pass using a counting `#[global_allocator]` wrapper around `std::alloc::System`.
- **`password_to_ku` (SHA-256, 1 MiB RFC 3414 KDF):** Python's `hashlib.sha256` delegates to OpenSSL's hand-tuned x86-64/SHA-NI assembly (`0.54 ms`), whereas Rust's pure-Rust `sha2` crate compiled for generic `x86-64` runs in `2.10 ms` (`0.26×`) while reducing heap usage from `1,048,640 B` to `32 B` (-99.997%). Because `Ku` is cached per passphrase across sessions and fleet-wide via `UsmKeyCache`, this ~1.5 ms difference is a one-time cold setup cost, while warm per-packet `authPriv` wrap/unwrap is **28.9×–36.9× faster** in Rust.
- **Standalone `verify_auth` zero-allocation trade-off:** The standalone `verify_auth` helper drops heap allocations from 3 (`187 B`) to 0 (`0 B`) via streaming 3-slice HMAC verification (`346.4 ns` vs `325.6 ns`, `0.94×`), bound by one-shot HMAC key-schedule setup. Inside `UsmModel::unwrap_message` (measured by `v3 authPriv warm unwrap`), the cached pre-keyed `CompiledAuthKey` template eliminates key-schedule setup and delivers a **2.07×** end-to-end speedup over `v0.1.1`.
