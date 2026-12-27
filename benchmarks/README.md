# Benchmarks

Performance results and methodology live in [`docs/benchmarks.md`](../docs/benchmarks.md).

## 1. Native Rust Criterion Suites (`benches/`)

Run all 6 Criterion micro- and loopback-benchmark suites directly from the repository root:

```bash
cargo bench --all-features
```

Or run a single suite:

| Suite | Command | Coverage |
|---|---|---|
| `benches/codec.rs` | `cargo bench --all-features --bench codec` | BER v2c 1-VB `GetRequest` & 25-VB `Response` encode/decode |
| `benches/oid.rs` | `cargo bench --all-features --bench oid` | `Oid::parse`, `Oid::display`, `Oid::clone`, prefix matching |
| `benches/usm.rs` | `cargo bench --all-features --bench usm` | `password_to_ku`, `stamp_auth`, `verify_auth`, warm v3 `authPriv` wrap/unwrap |
| `benches/mib.rs` | `cargo bench --all-features --bench mib` | Fixture bundle `enrich_varbinds` & 5,000-object MIB lookup |
| `benches/responder.rs` | `cargo bench --all-features --bench responder` | 1,500-OID bulk load, `lookup_exact`, `lookup_next_many(25)`, loopback GET/GETBULK |
| `benches/client_loopback.rs` | `cargo bench --all-features --bench client_loopback` | Sequential/concurrent v2c GET, 16-target shared-socket fleet polling, 200-OID `walk`/`bulkwalk`, v3 `authPriv` GET/`bulkwalk` |

## 2. Cross-Language Harness (`benchmarks/`)

Scripts in this directory compare `trishul-snmp-rust` against the pure-Python `trishul-snmp` reference and `net-snmp` `snmpd`:

| Path | What it measures |
|---|---|
| `bench-snmpd.conf` | Minimal `snmpd` agent config (`127.0.0.1:1199`, community `public`) |
| `bench_cli.py` | CLI-level full-process wall time per subcommand (median of N, warmed) |
| `bench_py_lib.py` | Python reference in-process: 200 sequential GETs + `mib-2` walk |
| `tsnmp-bench/` | Workspace Rust crate measuring matching library-level workloads |
| `tsnmp-bench/src/bin/codec_bench.rs` | Rust BER decode microbench (50k decodes of a golden v2c GET) |
| `codec_bench_py.py` | Python reference BER decode microbench (same datagram, same count) |
| `agent_floor.py` | Agent floor: raw UDP exchange of a pre-encoded GET, no library code |

### Running the Cross-Language Harness

1. Start the `snmpd` agent:
   ```sh
   setsid snmpd -f -c benchmarks/bench-snmpd.conf -Lo /tmp/bench-snmpd.log \
       >/dev/null 2>&1 < /dev/null &
   ```
2. Library & codec benchmarks:
   ```sh
   python3 benchmarks/bench_py_lib.py
   cargo run --release -p tsnmp-bench
   python3 benchmarks/codec_bench_py.py
   cargo run --release -p tsnmp-bench --bin codec_bench
   python3 benchmarks/agent_floor.py
   ```
3. CLI benchmark (update binary paths at the top of `bench_cli.py` first):
   ```sh
   python3 benchmarks/bench_cli.py
   ```
