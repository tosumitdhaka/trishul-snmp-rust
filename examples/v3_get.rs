//! Example: one SNMPv3 USM authPriv GET against an agent.
//!
//! Usage:
//! `cargo run --example v3_get -- [HOST] [PORT] [USER] [AUTH_PASS] [PRIV_PASS] [OID]`

use std::time::Duration;

use trishul_snmp::{
    AuthKey, AuthProtocol, Manager, PrivKey, PrivProtocol, Target, UsmUser, V3Config,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let host = args.next().unwrap_or_else(|| "127.0.0.1".to_string());
    let port: u16 = args
        .next()
        .map(|s| s.parse().expect("PORT must be a number"))
        .unwrap_or(161);
    let username = args.next().unwrap_or_else(|| "monitor".to_string());
    let auth_pass = args.next().unwrap_or_else(|| "authpassphrase".to_string());
    let priv_pass = args.next().unwrap_or_else(|| "privpassphrase".to_string());
    let oid: Target = args
        .next()
        .unwrap_or_else(|| "1.3.6.1.2.1.1.3.0".to_string())
        .parse()?;

    let user = UsmUser::new(
        username,
        AuthProtocol::Sha256,
        AuthKey::passphrase(auth_pass.into_bytes()),
        PrivProtocol::Aes128,
        PrivKey::passphrase(priv_pass.into_bytes()),
    )?;
    let cfg = V3Config::new(host, user)
        .with_port(port)
        .with_timeout(Duration::from_secs(2));
    let manager = Manager::connect_v3(cfg).await?;

    let response = manager.get([oid]).await?;
    for varbind in &response.varbinds {
        println!("{} = {}", varbind.oid.display(), varbind.value);
    }
    Ok(())
}
