//! Example: walk a subtree with compiled-JSON MIB enrichment.
//!
//! Usage:
//! `cargo run --example mib_walk -- [HOST] [PORT] [COMMUNITY] [BUNDLE_PATH] [ROOT]`

use std::time::Duration;

use trishul_snmp::{Manager, Target, V2cConfig, WalkOptions, load_bundle};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let host = args.next().unwrap_or_else(|| "127.0.0.1".to_string());
    let port: u16 = args
        .next()
        .map(|s| s.parse().expect("PORT must be a number"))
        .unwrap_or(161);
    let community = args.next().unwrap_or_else(|| "public".to_string());
    let bundle_path = args
        .next()
        .unwrap_or_else(|| "fixtures/mib/minimal_bundle.json".to_string());
    let root: Target = args
        .next()
        .unwrap_or_else(|| "1.3.6.1.2.1.1".to_string())
        .parse()?;

    let bundle = load_bundle(bundle_path)?;
    let cfg = V2cConfig::new(host, community)
        .with_port(port)
        .with_timeout(Duration::from_secs(2));
    let manager = Manager::connect_v2c(cfg).await?.with_bundle(bundle);

    let varbinds = manager.walk(root, WalkOptions::default()).await?;
    for varbind in &varbinds {
        let name = varbind
            .display_name()
            .map(str::to_string)
            .unwrap_or_else(|| varbind.oid.display());
        let rendered = varbind
            .display_value()
            .map(str::to_string)
            .unwrap_or_else(|| varbind.value.to_string());
        println!("{name} = {rendered}");
    }
    Ok(())
}
