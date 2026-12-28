# trishul-snmp-rust

Native Rust SNMPv1, SNMPv2c, and SNMPv3 (USM) engine for Python, powered by [`trishul-snmp`](https://github.com/tosumitdhaka/trishul-snmp-rust) and PyO3 (`abi3-py310`).

- **Zero `unsafe` Rust** with a single shared Tokio multi-threaded runtime.
- **Releases the Python GIL** during network I/O and large BER codec operations.
- **6.8×–18.2× faster than pure Python** on walks, bulkwalks, concurrent polling, and SNMPv3 `authPriv`, with **+1.93 ms** module import overhead (11.26 ms vs 9.33 ms empty Python).

## Installation

```bash
pip install trishul-snmp-rust
```

## Quickstart

```python
from trishul_snmp_rust import (
    EndOfMibView,
    NoSuchInstance,
    NoSuchObject,
    SharedPoller,
    V2cClient,
    V3Client,
)

# SNMPv2c GET, multi-OID GET, walk, and bulkwalk (supports context manager)
with V2cClient("10.0.0.10", port=161, community="public", timeout=2.0, retries=2) as client:
    oid, sys_descr = client.get("1.3.6.1.2.1.1.1.0")
    batch = client.get_many(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"])
    rows = client.bulkwalk("1.3.6.1.2.1.2.2", max_repetitions=25)

    _, maybe_missing = client.get("1.3.6.1.2.1.1.99.0")
    if isinstance(maybe_missing, (NoSuchObject, NoSuchInstance)):
        print("OID not present on agent")

# Multi-target fleet polling over a single shared UDP socket
with SharedPoller(timeout=2.0, retries=2, bind_addr="0.0.0.0:0", max_concurrency=256) as poller:
    fleet = poller.poll_v2c([
        ("10.0.0.10", 161, "public", "1.3.6.1.2.1.1.5.0"),
        ("10.0.0.11", 161, "public", "1.3.6.1.2.1.1.5.0"),
    ])

# SNMPv3 USM (authPriv)
with V3Client(
    "10.0.0.10",
    port=161,
    username="monitor",
    auth_protocol="sha256",
    auth_key="authpassphrase",
    priv_protocol="aes128",
    priv_key="privpassphrase",
) as v3:
    oid, uptime = v3.get("1.3.6.1.2.1.1.3.0")
```

## API Reference

### Clients & Fleet Poller

All client classes support `close()` and Python context managers (`with ... as client:`).

| Class / Method | Signature & Behavior |
|---|---|
| `V2cClient` | `V2cClient(host, port=161, community="public", timeout=2.0, retries=2)` — methods: `get(oid)`, `get_many(oids)`, `walk(root_oid)`, `bulkwalk(root_oid, max_repetitions=25)`, `close()` |
| `V3Client` | `V3Client(host, port=161, username="", auth_protocol="none", auth_key=None, priv_protocol="none", priv_key=None, timeout=2.0, retries=2)` — same methods as `V2cClient`. Auth: `none`, `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`. Priv: `none`, `aes128`, `aes192`, `aes256`, `3des` |
| `SharedPoller` | `SharedPoller(timeout=2.0, retries=2, bind_addr="0.0.0.0:0", max_concurrency=256)` — `poll_v2c([(host, port, community, oid), ...])` caches up to 4,096 shared-socket sessions and polls concurrently with bounded semaphore fan-out; `close()` |

`get_many` tries one multi-OID GET. A decoded agent error or unexpected result count can trigger ordered single-OID fallback. A batch exception is raised without starting that fallback.

### Codec & OID Helpers

| Function | Description |
|---|---|
| `parse_oid(oid: str) -> list[int]` | Parses a dotted OID string into validated `u32` arcs |
| `format_oid(arcs: list[int]) -> str` | Formats validated `u32` arcs into a dotted OID string |
| `encode_v2c_get(community: bytes, request_id: int, oids: list[str]) -> bytes` | Encodes an SNMPv2c `GetRequest` datagram |
| `decode_v2c(data: bytes) -> dict` | Decodes an SNMPv1/v2c datagram into `{version, community, request_id, error_status, error_index, varbinds}` |

### Value Sentinels & Exceptions

- **SNMPv2 exception sentinels:** `NoSuchObject`, `NoSuchInstance`, and `EndOfMibView` are returned as typed singleton-like objects (supporting `==`, `repr()`, and `isinstance(...)`) rather than `None` (which is reserved for ASN.1 `NULL`).
- **Python exception mapping:**
  - `TimeoutError` — SNMP request or transport timeout (`Error::Timeout`, `TransportError::Timeout`)
  - `ValueError` — invalid arguments, OIDs, protocol names, or `bind_addr` (`Error::InvalidInput`, `Error::Translation`)
  - `RuntimeError` — protocol/BER errors, authentication failures, transport I/O errors, or SNMP walk aborts

## Documentation & Benchmarks

- Full toolkit documentation: [README.md](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/main/README.md)
- Detailed benchmarks (Native Rust, PyO3, pure Python `trishul-snmp`, `pysnmp`): [docs/benchmarks.md](https://github.com/tosumitdhaka/trishul-snmp-rust/blob/main/docs/benchmarks.md)
