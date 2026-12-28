//! Isolated manager fixture. No real device, credential, or production clock change.
use std::sync::Arc;
use std::time::Duration;
use trishul_snmp::codec::pdu::{Pdu, StandardPduKind};
use trishul_snmp::security::UnwrapOutcome;
use trishul_snmp::security::usm::UsmModel;
use trishul_snmp::time::{Clock, SystemRng};
use trishul_snmp::{
    AuthKey, AuthProtocol, Oid, PrivKey, PrivProtocol, SnmpValue, UsmKeyCache, UsmUser, VarBind,
};

pub const ENGINE: &[u8] = &[0x80, 0, 0x1f, 0x88, 0x80, 1, 2, 3];
pub const UPTIME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];

struct FixtureClock;
impl Clock for FixtureClock {
    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
    fn unix(&self) -> u64 {
        1_700_000_000
    }
}

pub fn user(mode: &str) -> UsmUser {
    let auth = AuthKey::passphrase(b"fixture-auth-0001");
    match mode {
        "none" => UsmUser::no_auth_no_priv("bench"),
        "auth" => UsmUser::auth_no_priv("bench", AuthProtocol::Sha256, auth).unwrap(),
        "aes" | "des3" => {
            let (hash, cipher) = if mode == "aes" {
                (AuthProtocol::Sha256, PrivProtocol::Aes128)
            } else {
                (AuthProtocol::Sha1, PrivProtocol::Des3Ede)
            };
            UsmUser::auth_priv(
                "bench",
                hash,
                auth,
                cipher,
                PrivKey::passphrase(b"fixture-priv-0002"),
            )
            .unwrap()
        }
        _ => panic!("unknown fixture mode"),
    }
}

pub fn manager(user: UsmUser, cache: UsmKeyCache) -> UsmModel {
    // GET targets the discovered peer; the trap-only authoritative engine is intentionally absent.
    let m = UsmModel::new(
        user,
        Vec::new(),
        None,
        Arc::new(FixtureClock),
        Arc::new(SystemRng),
    )
    .with_key_cache(cache);
    m.adopt_engine_state(ENGINE.to_vec(), 1, 100);
    m
}

pub fn request(count: usize) -> Pdu {
    let oid = Oid::from_arcs(UPTIME).unwrap();
    Pdu::standard(
        StandardPduKind::GetRequest,
        7,
        (0..count)
            .map(|_| VarBind::new(oid.clone(), SnmpValue::Null))
            .collect(),
    )
}

pub fn check(outcome: UnwrapOutcome, wanted: &Pdu) {
    match outcome {
        UnwrapOutcome::Ok(actual) => assert_eq!(&actual, wanted),
        _ => panic!("fixture GET not accepted"),
    }
}
