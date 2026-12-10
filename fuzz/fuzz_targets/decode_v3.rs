#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = trishul_snmp::codec::v3::decode_v3_message(data);
    let _ = trishul_snmp::codec::v3::locate_auth_params(data);
    let _ = trishul_snmp::codec::v3::decode_scoped_pdu(data);
});
