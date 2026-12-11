# trishul-snmp (tsnmp)

[![CI](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/tosumitdhaka/trishul-snmp-rust/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/trishul-snmp.svg)](https://crates.io/crates/trishul-snmp)
[![docs.rs](https://docs.rs/trishul-snmp/badge.svg)](https://docs.rs/trishul-snmp)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A native Rust SNMP toolkit — async manager, notifier, notification listener, and read-only responder for SNMPv1, SNMPv2c, and SNMPv3 (USM), with optional compiled-JSON MIB enrichment.

- **Crate**: `trishul-snmp` · **Binary**: `tsnmp` · **License**: MIT · **MSRV**: 1.88
- Designed for parity with the Python `trishul-snmp` feature surface using an idiomatic, async-first Rust API and optional compiled-JSON MIB bundles produced by `trishul-smi` (`tsmi`).

## Performance

`v0.2.0` replaces the original BER/OID/USM internals with a single-buffer reverse `BerWriter`, zero-copy `BerReader`, inline 12-arc `Oid`, boxed `VarBindEnrichment` (`VarBind`: `344 B` → `96 B`, **-72.1%**), pre-keyed USM HMAC templates + `UsmKeyCache`, and shared-socket `TransportPool`:

- **Up to 8.17× faster codec & 99.8% fewer allocations** vs `v0.1.1` (25-VB response encode: `633` → `1` heap alloc; 1-VB GET encode: `796 ns` → `97.5 ns`).
- **5.64× faster warm v3 `authPriv` wrap** (`4.56 µs` → `809 ns`, -97.1% allocs) and **1.98× higher concurrent UDP throughput** (`79.7k` → `157.6k req/s`).
- **12×–37× faster hot-path codec/crypto**, **8.76× faster 200-OID `bulkwalk`**, **10.94× higher concurrent throughput**, and **~84×–103× faster cold startup** (`1.01 ms`) compared to Python SNMP libraries on the same Linux `x86_64` host.

| Workload | `v0.1.1` (Rust) | **`v0.2.0` (Rust)** | **PyO3 (`trishul-snmp-rs`)** | `trishul-snmp` (Py `v0.7.2`) | `pysnmp 7.1.32` |
|---|---:|---:|---:|---:|---:|
| v2c 1-VB `GetRequest` encode | 796.4 ns | **97.5 ns** | **322.0 ns** | 2.74 µs | — |
| v2c 25-VB `Response` decode | 5.63 µs | **1.46 µs** | **9.53 µs** | 47.76 µs | — |
| v3 `authPriv` warm wrap (SHA-256 + AES-128) | 4.56 µs | **809.4 ns** | **1.32 µs** | 23.40 µs | — |
| v2c `bulkwalk` 200 OIDs (`-Cr25`) | — | **372.8 µs** | **353.4 µs** | 3.26 ms | — |
| 500 sequential v2c GET (UDP loopback) | 29,104 req/s | **42,447 req/s** | **37,722 req/s** | 12,817 req/s | 2,212 req/s |
| 32 × 20 concurrent v2c GET (UDP loopback) | 79,655 req/s | **157,559 req/s** | **98,134 req/s** | 14,398 req/s | 2,272 req/s |
| Cold startup (`tsnmp --help` / import) | — | **1.01 ms** | **11.77 ms** (+0.32 ms) | 84.78 ms | 104.06 ms |

See [`docs/benchmarks.md`](docs/benchmarks.md) for full tables (including struct footprints, allocation counts, 16-target shared-socket fleet polling, responder/5k-MIB workloads, and methodology).

## Library quickstart

Add `trishul-snmp` to `Cargo.toml` (disable default features if you don't need the CLI binary):

```toml
[dependencies]
trishul-snmp = { version = "0.2.0", default-features = false, features = ["v3", "mib"] }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

### SNMPv2c GET & walk

```rust
use std::time::Duration;
use trishul_snmp::{Manager, V2cConfig, WalkOptions};

#[tokio::main]
async fn main() -> Result<(), trishul_snmp::Error> {
    let cfg = V2cConfig::new("127.0.0.1", "public")
        .with_port(161)
        .with_timeout(Duration::from_secs(2));
    let mgr = Manager::connect_v2c(cfg).await?;

    let resp = mgr.get(["1.3.6.1.2.1.1.1.0"]).await?;
    for vb in &resp.varbinds {
        println!("{} = {}", vb.oid, vb.value);
    }

    let rows = mgr.walk("1.3.6.1.2.1.1", WalkOptions::default()).await?;
    println!("walked {} varbinds", rows.len());
    Ok(())
}
```

### SNMPv3 USM (`authPriv`)

```rust
use trishul_snmp::{
    AuthKey, AuthProtocol, Manager, PrivKey, PrivProtocol, UsmUser, V3Config,
};

# async fn poll_v3() -> Result<(), trishul_snmp::Error> {
let user = UsmUser::new(
    "monitor".to_string(),
    AuthProtocol::Sha256,
    AuthKey::passphrase(b"authpassphrase".to_vec()),
    PrivProtocol::Aes128,
    PrivKey::passphrase(b"privpassphrase".to_vec()),
)?;
let mgr = Manager::connect_v3(V3Config::new("10.0.0.10", user)).await?;
let resp = mgr.get(["1.3.6.1.2.1.1.3.0"]).await?;
println!("sysUpTime = {}", resp.varbinds[0].value);
# Ok(())
# }
```

See [`examples/`](examples/) for runnable examples (`get.rs`, `walk.rs`, `listen.rs`, `v3_get.rs`, `mib_walk.rs`, `responder.rs`).

## Python Bindings (`trishul-snmp-rs`)

The `crates/trishul-snmp-py` PyO3 extension packages the `v0.2.0` Rust engine as `trishul-snmp-rs` (ABI3 wheels for Python 3.10+), releasing the GIL during Tokio UDP I/O and delivering **6.8×–18.2×** speedups over pure Python on walks, batch polling, and SNMPv3 `authPriv`:

```bash
pip install trishul-snmp-rs
```

```python
from trishul_snmp_rs import SharedPoller, V2cClient

client = V2cClient("10.0.0.10", port=161, community="public", timeout=2.0, retries=2)
oid, sys_descr = client.get("1.3.6.1.2.1.1.1.0")
rows = client.bulkwalk("1.3.6.1.2.1.2.2", max_repetitions=25)
batch = client.get_many(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"])

poller = SharedPoller(timeout=2.0, retries=2)
fleet = poller.poll_v2c([
    ("10.0.0.10", 161, "public", "1.3.6.1.2.1.1.5.0"),
    ("10.0.0.11", 161, "public", "1.3.6.1.2.1.1.5.0"),
])
```

## Feature surface

| Area | Coverage |
|---|---|
| Versions | SNMPv1, v2c, v3-USM (auth: MD5, SHA-1, SHA-224/256/384/512; priv: AES-128/192/256-CFB, 3DES-EDE) |
| Manager | GET, GETNEXT, GETBULK (v1: transparent GETNEXT downgrade), `walk`, `bulkwalk`, shared-socket `TransportPool` |
| v3 machinery | engine discovery, engine-time window adoption, single-retry recovery from `usmStatsNotInTimeWindows` |
| Notifications | v1/v2c/v3 trap send; inform send with retry; v1/v2c/v3 listeners with replay guard and drop taxonomy; offline decode |
| Responder | read-only v1/v2c/v3 responder/simulator (GET/GETNEXT/GETBULK, `noSuchObject`/`endOfMibView` synthesis, GETBULK truncation) |
| MIB | consumer of `tsmi` compiled-JSON bundles (schema ≤ 1.1): symbol resolution, OID lookup, enum/BITS/units enrichment |

## Non-goals

- No SET manager operation (responder answers `readOnly` / `notWritable`)
- No DES-CBC privacy (fails fast on construction)
- No MIB parsing/compiling — `tsmi` owns that; this crate consumes its JSON bundles
- No sync API (async-only via Tokio)
- No TLS/DTLS or FIPS mode

## Documentation

- [`docs/benchmarks.md`](docs/benchmarks.md) — `v0.2.0` vs `v0.1.1` and Rust vs Python (`trishul-snmp` & `pysnmp`) benchmarks and Criterion usage
- [`docs/architecture.md`](docs/architecture.md) — module tree, public API design, error taxonomy, and test seams
- [`docs/cli.md`](docs/cli.md) — CLI reference: every subcommand, flag, exit code, and output mode
- [`CHANGELOG.md`](CHANGELOG.md) — release notes

## CLI usage

The `tsnmp` binary covers SNMPv1, SNMPv2c, and SNMPv3 for polling, notification send/listen, and offline decode. Full option tables live in [`docs/cli.md`](docs/cli.md).

```bash
# Build
cargo build --release

# Version
tsnmp version

# Polling (v1/v2c/v3): get, getnext, getbulk, walk, bulkwalk
tsnmp get --host 10.0.0.10 1.3.6.1.2.1.1.3.0
tsnmp get --host 10.0.0.10 --bundle ./IF-MIB.json IF-MIB::ifDescr.1
tsnmp get --host 10.0.0.10 --snmp-version 3 --username monitor \
  --auth-protocol sha256 --auth-key-env TSNMP_AUTH 1.3.6.1.2.1.1.3.0
tsnmp walk --host 10.0.0.10 1.3.6.1.2.1.2.2
tsnmp bulkwalk --host 10.0.0.10 --max-repetitions 25 1.3.6.1.2.1.2.2

# Notifications
tsnmp trap --host 10.0.0.20 1.3.6.1.6.3.1.1.5.3
tsnmp trap --host 10.0.0.20 --snmp-version 3 --username notify \
  --local-engine-id 8000010203 --local-engine-boots 7 --local-engine-time 99 \
  1.3.6.1.6.3.1.1.5.3
tsnmp inform --host 10.0.0.20 1.3.6.1.6.3.1.1.5.3
tsnmp listen --host 127.0.0.1 --port 9162 --count 1
tsnmp listen --snmp-version 3 --username notify \
  --local-engine-id 8000010203 --local-engine-boots 7 --local-engine-time 99

# Offline decode and translation
tsnmp decode-notification --hex 302602010104067075626c6963...
tsnmp translate --bundle ./IF-MIB.json IF-MIB::ifDescr.1
```

Secrets: `--auth-key-env TSNMP_AUTH` names an environment variable whose value is the passphrase — the secret never appears on the command line.

Output defaults to line-oriented text (`NAME = VALUE`); `--json` switches to machine-readable JSON, and `--numeric` forces numeric OIDs even when a bundle is loaded.

Exit codes: `0` success, `1` runtime/translation/protocol failure or non-zero SNMP error status, `2` invalid CLI usage.

## Ecosystem position

```text
trishul-smi (tsmi)          trishul-snmp (tsnmp)           trishul-snmp (Python)
MIB compiler ──JSON────▶  Rust SNMP runtime   ◄──feature parity──  reference implementation
```

The compiled-JSON bundle format is a language-agnostic contract: the same fixture bundles validate both implementations.
