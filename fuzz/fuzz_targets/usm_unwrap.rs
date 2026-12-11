#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use trishul_snmp::security::usm::kdf::{AuthProtocol, PrivProtocol};
use trishul_snmp::security::usm::{AuthKey, PrivKey, UsmModel, UsmUser};
use trishul_snmp::time::{SystemClock, SystemRng};

fn model() -> &'static UsmModel {
    static MODEL: OnceLock<UsmModel> = OnceLock::new();
    MODEL.get_or_init(|| {
        let user = UsmUser::new(
            "fuzz-user".to_string(),
            AuthProtocol::Sha256,
            AuthKey::passphrase(b"fuzz-auth-passphrase".to_vec()),
            PrivProtocol::Aes128,
            PrivKey::passphrase(b"fuzz-priv-passphrase".to_vec()),
        )
        .expect("valid fuzz user");
        let m = UsmModel::new(
            user,
            Vec::new(),
            None,
            Arc::new(SystemClock),
            Arc::new(SystemRng),
        );
        m.adopt_engine_state(vec![0x80, 0x00, 0x00, 0x01, 0x02], 1, 100);
        m
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = model().unwrap_message(data);
});
