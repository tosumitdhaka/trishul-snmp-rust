//! Example: run an in-process read-only SNMPv2c responder/simulator.
//!
//! Usage: `cargo run --example responder -- [BIND_HOST] [PORT] [COMMUNITY]`

use trishul_snmp::responder::ObjectValue;
use trishul_snmp::{ResponderConfig, SnmpResponder, SnmpValue, Target};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let host = args.next().unwrap_or_else(|| "127.0.0.1".to_string());
    let port: u16 = args
        .next()
        .map(|s| s.parse().expect("PORT must be a number"))
        .unwrap_or(1161);
    let community = args.next().unwrap_or_else(|| "public".to_string());

    let objects = vec![
        (
            Target::try_from("1.3.6.1.2.1.1.1.0")?,
            ObjectValue::Static(SnmpValue::OctetString(
                b"trishul-snmp example responder".to_vec(),
            )),
        ),
        (
            Target::try_from("1.3.6.1.2.1.1.3.0")?,
            ObjectValue::Static(SnmpValue::TimeTicks(12345)),
        ),
    ];

    let cfg = ResponderConfig::in_memory(host, port, objects)
        .with_communities(vec![community.into_bytes()]);
    let responder = SnmpResponder::bind(cfg).await?;
    println!("Listening on {}", responder.local_addr());
    responder.serve_forever().await?;
    Ok(())
}
