# trishul-snmp-rust

Native Rust SNMPv1, SNMPv2c, and SNMPv3 (USM) engine for Python, powered by [`trishul-snmp`](https://github.com/tosumitdhaka/trishul-snmp-rust) and PyO3 (`abi3-py310`).

- **Zero `unsafe` Rust** with a single shared Tokio multi-threaded runtime.
- **Releases the Python GIL** during network I/O and codec operations.
- **6.8×–18.2× faster than pure Python** on walks, bulkwalks, concurrent polling, and SNMPv3 `authPriv`, with **+0.32 ms** module import overhead.

## Installation

```bash
pip install trishul-snmp-rust
```

## Quickstart

```python
from trishul_snmp_rust import SharedPoller, V2cClient, V3Client

# SNMPv2c GET, parallel GET fan-out, walk, and bulkwalk
client = V2cClient("10.0.0.10", port=161, community="public", timeout=2.0, retries=2)
oid, sys_descr = client.get("1.3.6.1.2.1.1.1.0")
batch = client.get_many(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"])
rows = client.bulkwalk("1.3.6.1.2.1.2.2", max_repetitions=25)

# Multi-target fleet polling over a single shared UDP socket
poller = SharedPoller(timeout=2.0, retries=2)
fleet = poller.poll_v2c([
    ("10.0.0.10", 161, "public", "1.3.6.1.2.1.1.5.0"),
    ("10.0.0.11", 161, "public", "1.3.6.1.2.1.1.5.0"),
])

# SNMPv3 USM (authPriv)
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

## Documentation & Benchmarks

- Full toolkit documentation: [README.md](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/main/README.md)
- Detailed benchmarks (Native Rust, PyO3, pure Python `trishul-snmp`, `pysnmp`): [docs/benchmarks.md](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/main/docs/benchmarks.md)
