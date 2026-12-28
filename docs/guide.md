# Rust Library Guide (`trishul-snmp`)

This guide covers practical, copy-pasteable patterns for `trishul-snmp` (`v0.2.x`) beyond the basic quickstart in [`README.md`](../README.md).

## 1. Ergonomic OID Construction (`oid!`) & Single-VarBind `get_one`

Use the crate-root [`oid!`] macro to build validated `Oid` values without string parsing, and `Manager::get_one` when polling a single scalar (it rejects non-zero SNMP `error_status`, empty responses, and multi-varbind responses with `Error::Protocol`):

```rust
use std::time::Duration;
use trishul_snmp::{Manager, V2cConfig, oid};

async fn fetch_sys_name(host: &str) -> Result<String, trishul_snmp::Error> {
    let mgr = Manager::connect_v2c(
        V2cConfig::new(host, "public")
            .with_port(161)
            .with_timeout(Duration::from_secs(2)),
    )
    .await?;

    let sys_name = oid!(1, 3, 6, 1, 2, 1, 1, 5, 0);
    let vb = mgr.get_one(sys_name).await?;
    Ok(vb.value.to_string())
}
```

## 2. Multi-Target Fleet Polling (`SharedUdpTransport` + `UsmKeyCache` + `EngineCache`)

When polling hundreds or thousands of devices, share a single bound UDP socket (`SharedUdpTransport`), a single RFC 3414 `Ku` key cache (`UsmKeyCache`), and a shared discovered engine cache (`EngineCache`):

```rust
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use trishul_snmp::{
    AuthKey, AuthProtocol, EngineCache, Manager, PrivKey, PrivProtocol, RetryPolicy,
    SharedUdpTransport, UsmKeyCache, UsmUser, V2cConfig, V3Config, oid,
};

async fn poll_fleet_v2c(hosts: &[&str]) -> Result<(), trishul_snmp::Error> {
    let bind: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let shared = SharedUdpTransport::bind(bind).await?;

    for host in hosts {
        let cfg = V2cConfig::new(*host, "public")
            .with_timeout(Duration::from_secs(2))
            .with_retries(2)
            .with_retry_policy(RetryPolicy::exponential(
                Duration::from_millis(100),
                Duration::from_secs(2),
            ));
        let mgr = Manager::connect_v2c_shared(cfg, &shared).await?;
        let vb = mgr.get_one(oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await?;
        println!("{host}: sysUpTime = {}", vb.value);
    }
    Ok(())
}

async fn poll_fleet_v3(hosts: &[&str]) -> Result<(), trishul_snmp::Error> {
    let shared = SharedUdpTransport::bind("0.0.0.0:0".parse().unwrap()).await?;
    let key_cache = Arc::new(UsmKeyCache::new());
    let engine_cache = Arc::new(EngineCache::new());

    let user = UsmUser::new(
        "monitor".to_string(),
        AuthProtocol::Sha256,
        AuthKey::passphrase(b"authpassphrase".to_vec()),
        PrivProtocol::Aes128,
        PrivKey::passphrase(b"privpassphrase".to_vec()),
    )?;

    for host in hosts {
        let cfg = V3Config::new(*host, user.clone())
            .with_key_cache(Arc::clone(&key_cache))
            .with_engine_cache(Arc::clone(&engine_cache));
        let mgr = Manager::connect_v3_shared(cfg, &shared).await?;
        let vb = mgr.get_one(oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await?;
        println!("{host}: sysUpTime = {}", vb.value);
    }
    Ok(())
}
```

- `Manager::connect_v1_shared`, `Manager::connect_v2c_shared`, and `Manager::connect_v3_shared` multiplex all targets over one socket (supporting concurrent tasks targeting the same peer).
- `UsmKeyCache` avoids repeating the 1 MiB RFC 3414 `password_to_ku` KDF per device (256 shared entries by default; hits do not change insertion order). Each model also has separate, 64-entry LRU caches for localized keys.
- `EngineCache` avoids repeating the RFC 3414 engine-discovery round-trip on reconnect while advancing `engineTime` monotonically (4,096 entries by default; reads do not promote entries, and updating an existing key does not move it).

## 3. Prebound Sockets (`UdpClient::from_socket` / `from_std_socket`)

For custom socket options (`SO_BINDTODEVICE`, VRF routing, DSCP/TOS marking, or custom source ports), configure a `tokio::net::UdpSocket` or `std::net::UdpSocket` yourself and wrap it with `UdpClient`:

```rust
use tokio::net::UdpSocket;
use trishul_snmp::UdpClient;

async fn prebound_client() -> Result<UdpClient, Box<dyn std::error::Error>> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.connect("10.0.0.10:161").await?;
    let client = UdpClient::from_socket(socket)?;
    // Or from a blocking std::net::UdpSocket:
    // let client = UdpClient::from_std_socket(std_socket)?;
    Ok(client)
}
```

## 4. Resilience: Retries, `tooBig` Batch Splitting, Engine Rediscovery & Cycle-Safe Walks

### Configurable Retry Backoff (`RetryPolicy`)
Both `V1Config`/`V2cConfig` and `V3Config` accept `.with_retry_policy(...)`:
- `RetryPolicy::Fixed { delay: Duration::ZERO }` (default — immediate retry on timeout).
- `RetryPolicy::fixed(Duration::from_millis(250))` (constant delay between retries).
- `RetryPolicy::exponential(Duration::from_millis(100), Duration::from_secs(2))` (2× growth with ±25% symmetric jitter).

### Automatic `tooBig` Batch Splitting
When a multi-OID `Manager::get` or `Manager::get_next` batch receives `ErrorStatus::TooBig`, `trishul-snmp` automatically halves the batch recursively and stitches the resulting varbinds back in original request order. Single-OID `TooBig` responses still propagate unchanged.

### Agent Reboot Recovery (`Manager::rediscover_engine`)
If an SNMPv3 agent reboots with a new `snmpEngineID` or reset `snmpEngineBoots`, clear the cached engine state and re-run RFC 3414 discovery without recreating the `Manager`:

```rust
# async fn recover(mgr: &trishul_snmp::Manager) -> Result<(), trishul_snmp::Error> {
mgr.rediscover_engine().await?;
# Ok(())
# }
```

### Non-Increasing / Cycle-Protected Walks (`WalkOptions::allow_non_increasing`)
By default, `walk` and `bulkwalk` stop immediately if an agent returns an OID `<=` the previous OID. For buggy agents with out-of-order tables, opt into cycle-protected tolerance:

```rust
use trishul_snmp::{Manager, WalkOptions, oid};

async fn tolerant_walk(mgr: &Manager) -> Result<(), trishul_snmp::Error> {
    let opts = WalkOptions::default()
        .with_max_repetitions(25)
        .with_allow_non_increasing(true)
        .with_max_varbinds(50_000);

    let rows = mgr.bulkwalk(oid!(1, 3, 6, 1, 2, 1, 2, 2), opts).await?;
    println!("collected {} rows", rows.len());
    Ok(())
}
```

When `allow_non_increasing` is enabled, visited OIDs are tracked in a bounded `HashSet<Oid>` capped by `max_varbinds` (or `DEFAULT_MAX_SEEN_OIDS = 100_000`) so cycles terminate cleanly without unbounded memory growth.

## 5. SNMPv3 Proxy Polling (`context_engine_id` / `-E`)

RFC 3413 proxy forwarders authenticate using the proxy's authoritative `msgAuthoritativeEngineID` while addressing a downstream device via `ScopedPDU.contextEngineID`. Set it on `V3Config`:

```rust
use trishul_snmp::{Manager, UsmUser, V3Config};

async fn proxy_poll(proxy_host: &str, user: UsmUser) -> Result<(), trishul_snmp::Error> {
    let target_engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04];
    let cfg = V3Config::new(proxy_host, user)
        .with_context_name("vlan-100")
        .with_context_engine_id(target_engine_id);
    let mgr = Manager::connect_v3(cfg).await?;
    let _resp = mgr.get(["1.3.6.1.2.1.1.1.0"]).await?;
    Ok(())
}
```

In the CLI, pass `-E` / `--context-engine-id <HEX>` (see [`docs/cli.md`](cli.md)).

## 6. MIB Enrichment & RFC 2579 `DISPLAY-HINT` Rendering

Attach a compiled `trishul-smi` (`tsmi`) JSON bundle with `Manager::with_bundle` (requires the `mib` feature, enabled by default):

```rust
use trishul_snmp::{Manager, V2cConfig, WalkOptions, load_bundle};

async fn enriched_walk(host: &str) -> Result<(), trishul_snmp::Error> {
    let bundle = load_bundle("fixtures/bundles/IF-MIB.json")?;
    let mgr = Manager::connect_v2c(V2cConfig::new(host, "public"))
        .await?
        .with_bundle(bundle);

    let rows = mgr.walk("IF-MIB::ifTable", WalkOptions::default()).await?;
    for vb in &rows {
        println!(
            "{} = {}",
            vb.display_name().unwrap_or(&vb.oid.display()),
            vb.display_value().unwrap_or(&vb.value.to_string()),
        );
    }
    Ok(())
}
```

`enrich_varbinds` applies:
- Enum labels (`up(1)`) and `BITS` labels (`red(0) green(1)`).
- RFC 2579 `DISPLAY-HINT` formatting on textual conventions:
  - **Integers:** `d`, `d-<N>` decimal scaling (e.g., `d-2` renders `1234` as `12.34`), `x`, `o`, `b`.
  - **Octet strings:** `1x:` (MAC addresses), `1d.` (IPv4), `2d-1d-1d,1d:1d:1d.1d` (`DateAndTime`), `255a` (ASCII), `255t` (UTF-8), `*` repeat indicators, with graceful fallback on malformed hints.
- `UNITS` metadata and symbolic `OBJECT IDENTIFIER` value translation.

## 7. Structured Diagnostics (`tracing`)

Enable the optional `tracing` feature to emit zero-cost-when-disabled structured spans and events on dispatcher retries/timeouts, USM discovery/recovery, listener drops, and responder panics:

```toml
[dependencies]
trishul-snmp = { version = "0.2", default-features = false, features = ["v3", "tracing"] }
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
```

```rust
// In main():
tracing_subscriber::fmt()
    .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
    .init();
```

Run with `RUST_LOG=trishul_snmp=debug` (or `trace` for per-attempt packet diagnostics).
