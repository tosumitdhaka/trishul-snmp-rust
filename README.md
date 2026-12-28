<div align="center">

# trishul-snmp-rust

**Pure-Rust, zero-unsafe SNMPv1/v2c/v3 async toolkit, `tsnmp` CLI, and PyO3 Python bindings.**

[![crates.io trishul-snmp](https://img.shields.io/crates/v/trishul-snmp?style=flat&label=crates.io%20trishul-snmp&color=E8792A)](https://crates.io/crates/trishul-snmp)
[![crates.io tsnmp](https://img.shields.io/crates/v/tsnmp?style=flat&label=crates.io%20tsnmp&color=E8792A)](https://crates.io/crates/tsnmp)
[![PyPI (PyO3)](https://img.shields.io/pypi/v/trishul-snmp-rust?style=flat&label=PyPI%20%28PyO3%29&color=2563EB)](https://pypi.org/project/trishul-snmp-rust/)
[![docs.rs](https://img.shields.io/docsrs/trishul-snmp?style=flat&color=2563EB)](https://docs.rs/trishul-snmp)
[![CI](https://img.shields.io/github/actions/workflow/status/tosumitdhaka/trishul-snmp-rust/ci.yml?branch=main&style=flat&label=CI)](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/workflows/ci.yml)
[![MSRV 1.88](https://img.shields.io/badge/MSRV-1.88-EA580C?style=flat&logo=rust&logoColor=white)](Cargo.toml)
[![License: MIT](https://img.shields.io/github/license/tosumitdhaka/trishul-snmp-rust?style=flat&color=16A34A)](LICENSE)
<br>
[![crates.io downloads](https://img.shields.io/crates/d/trishul-snmp?style=flat&label=crates%20downloads&color=0EA5E9)](https://crates.io/crates/trishul-snmp)
[![PyPI Monthly Downloads](https://img.shields.io/pypi/dm/trishul-snmp-rust?style=flat&label=PyPI%20monthly&color=0EA5E9)](https://pypistats.org/packages/trishul-snmp-rust)
[![GitHub Stars](https://img.shields.io/github/stars/tosumitdhaka/trishul-snmp-rust?style=flat&logo=github&color=F59E0B)](https://github.com/tosumitdhaka/trishul-snmp-rust/stargazers)
[![XERJ Corpus Hub contributor](https://hub.xerj.org/contributors/tosumitdhaka/badge.svg)](https://hub.xerj.org/contributors/tosumitdhaka)

**`#![forbid(unsafe_code)]`** · **2.4× faster** than `snmp2` (**144k req/s** conc) · **2.5×–2.8× faster** CLI than Net-SNMP · **13×–39×** PyO3 vs `pysnmp`

[Architecture](#architecture) · [Benchmarks](#benchmarks) · [Quickstart](#quickstart) · [Feature Flags](#feature-flags) · [Capabilities](#feature-surface--non-goals) · [Docs](#documentation)

<sub>Part of the <a href="https://www.trishul-dev.com">Trishul Ecosystem</a> · Live stats: <a href="https://crates.io/crates/trishul-snmp">crates.io</a> · <a href="https://docs.rs/trishul-snmp">docs.rs</a> · <a href="https://pypistats.org/packages/trishul-snmp-rust">PyPI Stats</a></sub>

</div>

![The tsnmp CLI compares four simulated switch ports and finds uplink-b enabled but down](./.github/media/trishul-snmp-rust-port-status.gif)

[Download the full walkthrough (MP4, 59 seconds)](./.github/media/trishul-snmp-rust-link-check.mp4?raw=true)

A high-performance, pure-Rust SNMPv1, SNMPv2c, and SNMPv3 (USM) toolkit — async manager, notifier, unified notification listener, read-only responder, standalone `tsnmp` CLI, and GIL-releasing `trishul-snmp-rust` PyO3 Python bindings.

- **Zero `unsafe` in production**: `#![forbid(unsafe_code)]` across library, CLI, and PyO3 bindings, with strict bounded BER decoding and `Zeroizing` key material.
- **Full SNMPv1 / v2c / v3 (USM)**: MD5, SHA-1, and SHA-2 (SHA-224/256/384/512) auth; AES-128/192/256-CFB and 3DES-EDE privacy; RFC 3413 proxy polling (`-E` / `context_engine_id`); automatic engine discovery, `Manager::rediscover_engine()`, and bounded shared `UsmKeyCache` + `EngineCache`.
- **Zero-copy BER & inline OIDs**: Forward-writing `BerWriter` with nested-length backfill, slice-borrowing `BerReader`, 12-arc stack-inline `Oid` (56 B) + `oid!` macro, and lazily boxed MIB enrichment (`VarBind` = 96 B).
- **Async Tokio multiplexing & resilience**: Concurrent lock-free `RequestDispatcher`, single-socket multi-target `SharedUdpTransport` (`Manager::connect_*_shared`), prebound `UdpClient::from_socket`, configurable `RetryPolicy`, automatic `tooBig` batch splitting, and cycle-protected `WalkOptions::allow_non_increasing`.
- **MIB enrichment, CLI & Python**: Compiled-JSON MIB resolution (`trishul-smi` / `tsmi`) with enums, `BITS`, `UNITS`, and RFC 2579 `DISPLAY-HINT` rendering; ~1 ms standalone `tsnmp` CLI; prebuilt `abi3-py310` Python wheels.

## Architecture

```mermaid
flowchart LR
    subgraph Interfaces["Interfaces"]
        RS["Rust Library (trishul-snmp)"]
        CLI["CLI Binary (tsnmp)"]
        PY["Python Bindings (PyO3 abi3)"]
    end

    subgraph Engine["Async Tokio Engine"]
        MGR["Manager & WalkStream"]
        NTF["Notifier & Listener"]
        RSP["SnmpResponder (Read-Only)"]
    end

    subgraph Pipeline["Protocol & Enrichment"]
        SEC["SecurityModel (Community / USM v3)"]
        BER["Zero-Copy BER & Inline Oid"]
        MIB["MibBundle (trishul-smi JSON)"]
    end

    subgraph Transport["Multiplexed UDP"]
        DSP["RequestDispatcher (Dual-Key Demux)"]
        UDP["UdpClient / SharedUdpTransport"]
    end

    RS --> Engine
    CLI --> Engine
    PY -->|"GIL-released FFI"| Engine
    Engine --> SEC
    Engine --> MIB
    SEC --> BER
    BER --> DSP
    DSP --> UDP
```

See [`docs/architecture.md`](docs/architecture.md) for the full module dependency DAG, USM key/engine cache design, replay guard, and deterministic test seams.

## Benchmarks

[**v0.2.4 → v0.2.5 candidate: paired Rust and Python measurements**](docs/benchmarks/release-v0.2.4-v0.2.5.md) · On a 5,000-object fixture, 128-arc MIB misses gained 40.8% in throughput and fell from 117 to 2 allocations. Fleet throughput moved little. See the per-workload results, including the Python p99 outliers; the candidate is not published.

Every table below compares **same-ecosystem alternatives** apples-to-apples on the same idle Linux `x86_64` host (2-vCPU Intel Xeon 6985P-C, `rustc 1.100.1` `--release` with `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `CPython 3.11.2`, Net-SNMP `5.9.3`) over `127.0.0.1` UDP loopback against the same external 301-OID `SnmpResponder`. Rust library and CLI tables compare the pre-sprint `v0.1.1` release (`2026-10-06`) against the measured `v0.2.3` release and the ecosystem flagbearer. These figures measure local protocol processing and loopback UDP, not WAN/device latency.

### 1. Native Rust Library: `trishul-snmp` vs. `snmp2` (Rust Ecosystem Flagbearer)

Compared against [`snmp2 v0.5.3`](https://crates.io/crates/snmp2) (`AsyncSession` on Tokio; 1.54M+ crates.io downloads) and pre-sprint `trishul-snmp v0.1.1` (medians across 7 rounds):

| Workload | `snmp2 v0.5.3` | `trishul-snmp v0.1.1` | **`trishul-snmp v0.2.3`** | `v0.2.3` vs `v0.1.1` | `v0.2.3` vs `snmp2` |
|---|---:|---:|---:|---:|---:|
| **500 seq v2c GET** | 15,860 req/s | 14,777 req/s | **38,419 req/s** | **2.60×** | **2.42×** |
| **32 × 20 conc v2c GET** (640 total) | 98,966 req/s\* | 22,392 req/s | **144,171 req/s** | **6.44×** | **1.46×** |
| **200-OID v2c walk** (GetNext) | 7.15 ms | 10.50 ms | **9.38 ms** | **1.12×** | 0.76× |
| **200-OID v2c bulkwalk** (-Cr25) | 307.3 µs | 564.5 µs | **447.6 µs** | **1.26×** | 0.69× |

*\*`trishul-snmp` multiplexes all 32 concurrent tasks over a single shared `Manager`/UDP socket; `snmp2::AsyncSession` requires `&mut self`, so its concurrent run used 32 separate sessions/sockets. Sequential/concurrent p50 latencies: `v0.2.3` 25.8 µs / 187.9 µs, `v0.1.1` 66.7 µs / 1,391.5 µs, `snmp2` 72.5 µs / 271.4 µs. In-process Criterion `v0.2.3` walk / bulkwalk: 5.12 ms / 249.8 µs.*

### 2. Standalone CLI: `tsnmp` vs. Net-SNMP `5.9.3` (C CLI Flagbearer)

Full-process wall time (medians across 15 runs; numeric mode `-m "" -On` for Net-SNMP and `--numeric` for `tsnmp` so neither parses MIB files):

| CLI Command | Net-SNMP 5.9.3 | `tsnmp v0.1.1` | **`tsnmp v0.2.3`** | `v0.2.3` vs Net-SNMP |
|---|---:|---:|---:|---:|
| **Cold `--version` / `version`** | 1.85 ms | 0.95 ms | **0.97 ms** | **1.91×** |
| **Single v2c GET** (`sysDescr.0`) | 3.70 ms | 1.30 ms | **1.33 ms** | **2.78×** |
| **200-OID v2c bulkwalk** (-Cr25) | 4.17 ms | 1.82 ms | **1.68 ms** | **2.48×** |
| **200-OID v2c walk**\* | 9.18 ms | 2.16 ms | **1.98 ms** | **4.64×** |

*\*`tsnmp walk` uses `GETBULK` by default on v2c; `snmpwalk` uses `GetNext`.*

### 3. Python Ecosystem: Pure-Python `trishul-snmp` & PyO3 `trishul-snmp-rust` vs. `pysnmp`

Apples-to-apples within the Python ecosystem (`CPython 3.11.2`, medians across 5–7 rounds; 15 runs for cold import). Pure-Python [`trishul-snmp`](https://github.com/tosumitdhaka/trishul-snmp) (`v0.7.2`) already outperforms `pysnmp 7.1.32` by **5.3×–11.2×** across polling and walks, and the `trishul-snmp-rust` PyO3 wheel (`v0.2.1`) accelerates those same Python workloads a further **2.6×–8.8×** (**13.8×–39.3×** vs. `pysnmp`):

| Python Workload | `pysnmp 7.1.32` | [`trishul-snmp`](https://github.com/tosumitdhaka/trishul-snmp) `v0.7.2` (Pure Py) | `trishul-snmp-rust` PyO3 (`v0.2.1`) | PyO3 vs `pysnmp` | PyO3 vs Pure Py |
|---|---:|---:|---:|---:|---:|
| **500 seq v2c GET** | 2,129 req/s | 11,288 req/s | **29,441 req/s** | **13.8×** | **2.6×** |
| **32 × 20 conc v2c GET** (640 total) | 2,243 req/s | 14,366 req/s | **73,157 req/s**\* | **32.6×** | **5.1×** |
| **200-OID v2c walk** (GetNext) | 120.08 ms | 19.90 ms | **7.50 ms** | **16.0×** | **2.7×** |
| **200-OID v2c bulkwalk** (-Cr25) | 16.64 ms | 1.48 ms | **423.6 µs** | **39.3×** | **3.5×** |
| **Cold module import** | 163.16 ms | 81.96 ms | **9.34 ms** | **17.5×** | **8.8×** |

*\*PyO3 concurrent throughput measured via batched `V2cClient.get_many` (32 OIDs × 20 batches = 640 GETs) releasing the GIL during Tokio fan-out; sequential p50 latencies: 467.1 µs (`pysnmp`), 85.9 µs (`trishul-snmp`), 33.3 µs (PyO3).*

The [Stage D experiment report](docs/benchmarks/stage-d-disposition.md) explains why the v0.2.5 candidate retains the existing USM runtime. The tables on this page refer to the versions shown.

### 4. Native Rust `v0.2.3` In-Process & Criterion Microbenchmarks

| Benchmark | `v0.2.3` Measured | Notes |
|---|---:|---|
| **16-target `SharedUdpTransport` fleet** (32 × 20 GET, 1 socket) | **153,975 req/s** | Single UDP socket fanning out across 16 responders |
| **32 × 20 concurrent v2c GET** (in-proc loopback) | **151,848 req/s** | p50 203.1 µs, shared `Manager` |
| **200 seq v3 `authPriv` GET** (SHA-256 + AES-128) | **34,781 req/s** | p50 28.0 µs (warm USM key/engine cache) |
| **200-OID v2c / v3 `authPriv` bulkwalk** (-Cr25) | **249.8 µs** / **471.8 µs** | Criterion `client_loopback` |
| **BER v2c 1-VB `GetRequest` encode / decode** | **62.4 ns** / **136.9 ns** | Zero-copy `BerWriter` / `BerReader` |
| **`Oid::parse` / `Oid::display`** (11 arcs, inline) | **58.8 ns** / **159.8 ns** | Stack-inline (56 B), zero heap alloc on parse |
| **5,000-object MIB `lookup_exact` / `lookup_prefix`** | **211.9 ns** / **509.5 ns** | `mib/resolve`: 8.8 ns |
| **1,500-OID `SnmpResponder` `lookup_exact` / `next_many(25)`** | **51.8 ns** / **521.9 ns** | Bulk load 1,500 OIDs: 227.3 µs |

Core struct sizes (`std::mem::size_of`): `Oid` = 56 B, `SnmpValue` = 32 B, `VarBind` = 96 B, `Pdu` = 96 B. Reproduce locally with `cargo bench --all-features`; see [`docs/benchmarks.md`](docs/benchmarks.md) for full Criterion details.

## Quickstart

### Rust Library (`trishul-snmp`)

Add `trishul-snmp` to `Cargo.toml` (Rust `1.88+`; disable default features if you don't need the CLI):

```toml
[dependencies]
trishul-snmp = { version = "0.2.4", default-features = false, features = ["v3", "mib"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

```rust
use std::time::Duration;
use trishul_snmp::{
    AuthKey, AuthProtocol, Manager, PrivKey, PrivProtocol, RetryPolicy, UsmUser, V2cConfig,
    V3Config, WalkOptions, oid,
};

#[tokio::main]
async fn main() -> Result<(), trishul_snmp::Error> {
    // SNMPv2c GET, single-varbind get_one, and bulkwalk
    let cfg = V2cConfig::new("10.0.0.10", "public")
        .with_port(161)
        .with_timeout(Duration::from_secs(2))
        .with_retry_policy(RetryPolicy::exponential(
            Duration::from_millis(100),
            Duration::from_secs(2),
        ));
    let mgr = Manager::connect_v2c(cfg).await?;

    let sys_descr = mgr.get_one(oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await?;
    println!("{} = {}", sys_descr.oid, sys_descr.value);

    let rows = mgr.bulkwalk(oid!(1, 3, 6, 1, 2, 1, 2, 2), WalkOptions::default()).await?;
    println!("walked {} varbinds", rows.len());

    // SNMPv3 USM (authPriv: SHA-256 + AES-128)
    let user = UsmUser::auth_priv(
        "monitor",
        AuthProtocol::Sha256,
        AuthKey::passphrase(b"authpassphrase"),
        PrivProtocol::Aes128,
        PrivKey::passphrase(b"privpassphrase"),
    )?;
    let v3 = Manager::connect_v3(V3Config::new("10.0.0.10", user)).await?;
    let uptime = v3.get_one(oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await?;
    println!("sysUpTime = {}", uptime.value);
    Ok(())
}
```

See [`docs/guide.md`](docs/guide.md) for fleet polling (`SharedUdpTransport`, `EngineCache`, `UsmKeyCache`), prebound sockets (`UdpClient::from_socket`), proxy polling, `DISPLAY-HINT`, and `tracing`, plus runnable examples under [`examples/`](examples/).

### CLI (`tsnmp`)

Install the standalone `tsnmp` binary from crates.io (Rust `1.88+`):

```bash
cargo install tsnmp --locked
```

```bash
# Polling (v1 / v2c / v3 + RFC 3413 proxy -E)
tsnmp get --host 10.0.0.10 1.3.6.1.2.1.1.3.0
tsnmp get --host 10.0.0.10 --bundle ./IF-MIB.json IF-MIB::ifDescr.1
tsnmp get --host 10.0.0.10 --snmp-version 3 --username monitor \
  --auth-protocol sha256 --auth-key-env TSNMP_AUTH -E 80001f8801020304 1.3.6.1.2.1.1.3.0
tsnmp bulkwalk --host 10.0.0.10 --max-repetitions 25 --allow-non-increasing 1.3.6.1.2.1.2.2

# Notifications (v1 / v2c / v3 trap & inform send, listener, offline decode)
tsnmp trap --host 10.0.0.20 1.3.6.1.6.3.1.1.5.3
tsnmp inform --host 10.0.0.20 1.3.6.1.6.3.1.1.5.3
tsnmp listen --host 127.0.0.1 --port 9162 --count 1
tsnmp decode-notification --hex 302602010104067075626c6963...
tsnmp translate --bundle ./IF-MIB.json IF-MIB::ifDescr.1
```

Passphrases via `--auth-key-env` / `--priv-key-env` are read from environment variables so secrets never appear in process arguments. Output defaults to `NAME = VALUE` (`--json` for structured JSON, `--numeric` for raw OIDs). Full reference: [`docs/cli.md`](docs/cli.md).

### Python Bindings (`trishul-snmp-rust`)

Install prebuilt ABI3 wheels (Python `3.10+`) from PyPI:

```bash
pip install trishul-snmp-rust
```

```python
from trishul_snmp_rust import V2cClient, V3Client

client = V2cClient("10.0.0.10", port=161, community="public", timeout=2.0, retries=2)
oid, sys_descr = client.get("1.3.6.1.2.1.1.1.0")
batch = client.get_many(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"])
rows = client.bulkwalk("1.3.6.1.2.1.2.2", max_repetitions=25)

v3 = V3Client(
    "10.0.0.10",
    port=161,
    username="monitor",
    auth_protocol="sha256",
    auth_key="authpassphrase",
    priv_protocol="aes128",
    priv_key="privpassphrase",
)
oid, uptime = v3.get("1.3.6.1.2.1.1.3.0")
```

> The [published v0.2.4 Python package](https://pypi.org/project/trishul-snmp-rust/0.2.4/) includes context managers, typed exception sentinels and `SharedPoller`. See the [binding guide](crates/trishul-snmp-py/README.md) for examples. For the pure-Python implementation, see [`trishul-snmp`](https://github.com/tosumitdhaka/trishul-snmp).

### Local Loopback Demo (No Hardware Required)

Try the responder and client on `127.0.0.1:1161` from a checkout of this repository:

```bash
# Terminal 1: start the built-in read-only example responder
cargo run --example responder

# Terminal 2: query it with tsnmp (or point the Rust/Python examples to 127.0.0.1:1161)
tsnmp get --host 127.0.0.1 --port 1161 1.3.6.1.2.1.1.1.0
# 1.3.6.1.2.1.1.1.0 = "trishul-snmp example responder"
```

## Feature Flags

| Feature | Default | Description |
|---|:-:|---|
| `default` | Yes | Enables `v3`, `mib`, and `cli`. Disable (`default-features = false`) for a minimal SNMPv1/v2c core with no crypto, JSON, or CLI dependencies. |
| `v3` | Yes | SNMPv3 USM authentication (MD5, SHA-1, SHA-224/256/384/512) and privacy (AES-128/192/256-CFB, 3DES-EDE), engine discovery, `UsmKeyCache`, and `EngineCache`. |
| `mib` | Yes | Compiled-JSON MIB bundle loader (`trishul-smi` schema ≤ 1.1), symbol/OID lookup, and enum/`BITS`/`UNITS`/`DISPLAY-HINT` enrichment. |
| `cli` | Yes | `clap`-based `tsnmp` binary target and JSON/text CLI formatters. |
| `serde` | No | `serde::Serialize` / `serde::Deserialize` derives on core SNMP types (`Oid`, `SnmpValue`, `VarBind`, `Pdu`, etc.). |
| `tracing` | No | Zero-cost-when-disabled structured `tracing` spans and diagnostic events on transport, USM, manager, listener, and responder paths. |

## Feature Surface & Non-Goals

| Area | Coverage |
|---|---|
| **Versions** | SNMPv1, v2c, v3-USM (auth: MD5, SHA-1, SHA-224/256/384/512; priv: AES-128/192/256-CFB, 3DES-EDE) |
| **Manager** | `get`, `get_one`, `get_next`, `get_bulk` (v1 transparent GETNEXT downgrade), automatic `tooBig` splitting, `walk`/`bulkwalk`/`walk_stream` (with opt-in `allow_non_increasing` cycle protection), `SharedUdpTransport` (`connect_*_shared`), `UdpClient::from_socket`, `RetryPolicy` |
| **SNMPv3** | Engine discovery, engine-time window adoption, `usmStatsNotInTimeWindows` recovery, `Manager::rediscover_engine()`, RFC 3413 `context_engine_id` (`-E`), bounded shared `UsmKeyCache` & `EngineCache` |
| **Notifications** | v1/v2c/v3 trap & inform send, unified `NotificationListener` with amortized-O(1) replay guard & 9-reason `DropCounts`, offline `decode_notification` |
| **Responder** | Read-only v1/v2c/v3 `SnmpResponder` (GET/GETNEXT/GETBULK, `noSuchObject`/`noSuchInstance`/`endOfMibView` synthesis, bounded GETBULK truncation, panic isolation) |
| **MIB** | Consumer of `trishul-smi` (`tsmi`) compiled-JSON bundles: symbol resolution, prefix/exact OID lookup, enums, `BITS`, `UNITS`, and RFC 2579 `DISPLAY-HINT` rendering |

**Non-goals (in `v0.2.x`)**: No SNMP `SET` manager operation (responder answers `readOnly` / `notWritable`), no DES-CBC privacy (fails fast on construction), no raw `.mib` parsing/compiling (owned by `trishul-smi`), no sync Rust API (async-only via Tokio), and no TLS/DTLS or FIPS mode. See [`docs/roadmap.md`](docs/roadmap.md) for planned `v0.3.0` work.

## Documentation

| Document | Contents |
|---|---|
| [`docs/guide.md`](docs/guide.md) | Practical Rust cookbook: `oid!`, fleet polling (`SharedUdpTransport`, `EngineCache`, `UsmKeyCache`), `UdpClient::from_socket`, `RetryPolicy`, `tooBig`, cycle-protected walks, proxy polling, `DISPLAY-HINT`, `tracing` |
| [`docs/cli.md`](docs/cli.md) | Complete `tsnmp` CLI reference (11 subcommands, flags including `-E` & `--allow-non-increasing`, exit codes, output modes) |
| [`docs/architecture.md`](docs/architecture.md) | `v0.2.x` workspace layout, BER/OID/USM internals, concurrent demuxer, error taxonomy, and test seams |
| [`docs/benchmarks.md`](docs/benchmarks.md) | Detailed Criterion suites, allocation analysis, PyO3 FFI overhead breakdown, and methodology |
| [`docs/roadmap.md`](docs/roadmap.md) | Planned `v0.3.0` roadmap (`SET`, production responder, table index codec, TCP, optional FIPS) |
| [`docs/releasing.md`](docs/releasing.md) | Synchronized crates.io + PyPI + GitHub Release runbook |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

## Trishul SNMP Stack

| Project | Role |
|---|---|
| [`trishul-smi`](https://github.com/tosumitdhaka/trishul-smi) (`tsmi`) | SMIv1/SMIv2 MIB parser and compiler producing language-agnostic compiled-JSON bundles |
| [`trishul-smi-rust`](https://github.com/tosumitdhaka/trishul-smi-rust) | Pure-Rust, `#![forbid(unsafe_code)]` MIB compiler with JSON IR v1.1 parity & PyO3 bindings |
| [`trishul-snmp`](https://github.com/tosumitdhaka/trishul-snmp) | Pure-Python async SNMPv1/v2c/v3 library and CLI reference implementation |
| [`trishul-snmp-rust`](https://github.com/tosumitdhaka/trishul-snmp-rust) (`tsnmp`) | This repository — native Rust SNMP library, `tsnmp` CLI, and `trishul-snmp-rust` PyO3 Python bindings |
| [`trishul-snmp-suite`](https://github.com/tosumitdhaka/trishul-snmp-suite) | Full-stack SNMP workbench and network operations suite built on the Trishul stack |

## Commercial Support & Consulting

Need custom SNMP/telemetry pipelines, high-throughput Rust network tooling, MIB integration, or enterprise support? Reach out via [trishul-dev.com/hire](https://www.trishul-dev.com/hire) or email [sumit.dhaka@trishul-dev.com](mailto:sumit.dhaka@trishul-dev.com).

## License

Licensed under the [MIT License](LICENSE).

<div align="center">
<sub>Built with care by <a href="https://www.trishul-dev.com">Trishul Developers</a> · Part of the <a href="https://www.trishul-dev.com">Trishul Open-Source Ecosystem</a></sub>
</div>
