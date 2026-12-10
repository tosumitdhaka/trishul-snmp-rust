#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use trishul_snmp::notify::event::decode_notification;
use trishul_snmp::security::usm::kdf::{AuthProtocol, PrivProtocol};
use trishul_snmp::security::usm::{AuthKey, PrivKey, UsmUser};

fn fuzz_user() -> &'static UsmUser {
    static USER: OnceLock<UsmUser> = OnceLock::new();
    USER.get_or_init(|| {
        UsmUser::new(
            "fuzz-notify".to_string(),
            AuthProtocol::Sha256,
            AuthKey::passphrase(b"fuzz-auth-passphrase".to_vec()),
            PrivProtocol::Aes128,
            PrivKey::passphrase(b"fuzz-priv-passphrase".to_vec()),
        )
        .expect("valid fuzz notify user")
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = decode_notification(data, None, None, None);
    let _ = decode_notification(data, None, Some(fuzz_user()), None);
});
