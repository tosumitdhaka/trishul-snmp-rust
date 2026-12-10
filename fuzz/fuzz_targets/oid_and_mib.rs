#![no_main]

use libfuzzer_sys::fuzz_target;
use trishul_snmp::target::Target;
use trishul_snmp::types::oid::Oid;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Oid::parse(s);
        let _ = Target::try_from(s);
    }
    let arcs: Vec<u32> = data
        .chunks_exact(4)
        .take(128)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let _ = Oid::from_arcs(&arcs);
});
