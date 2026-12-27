use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::sync::Arc;
use trishul_snmp::codec::pdu::{Pdu, StandardPduKind};
use trishul_snmp::security::usm::kdf::{AuthProtocol, PrivProtocol};
use trishul_snmp::security::usm::{AuthKey, PrivKey, UsmLocalEngine, UsmModel, UsmUser};
use trishul_snmp::time::{SystemClock, SystemRng};
use trishul_snmp::types::oid::Oid;
use trishul_snmp::types::value::SnmpValue;
use trishul_snmp::types::varbind::VarBind;

fn bench_usm(c: &mut Criterion) {
    let user = UsmUser::new(
        "bench".to_string(),
        AuthProtocol::Sha256,
        AuthKey::passphrase(b"authpassword12345".to_vec()),
        PrivProtocol::Aes128,
        PrivKey::passphrase(b"privpassword12345".to_vec()),
    )
    .unwrap();
    let engine = UsmLocalEngine {
        engine_id: vec![0x80, 0x00, 0x1f, 0x88, 0x80, 0x01, 0x02, 0x03],
        engine_boots: 1,
        engine_time: 100,
    };
    let model = UsmModel::new(
        user,
        Vec::new(),
        Some(engine),
        Arc::new(SystemClock),
        Arc::new(SystemRng),
    );
    let pdu = Pdu::standard(
        StandardPduKind::GetRequest,
        7,
        vec![VarBind::new(
            Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).unwrap(),
            SnmpValue::Null,
        )],
    );
    let wrapped = model.wrap_pdu(&pdu).unwrap();

    c.bench_function("usm/wrap_sha256_aes128", |b| {
        b.iter(|| model.wrap_pdu(black_box(&pdu)).unwrap())
    });
    c.bench_function("usm/unwrap_sha256_aes128", |b| {
        b.iter(|| model.unwrap_message(black_box(&wrapped)))
    });
}

criterion_group!(benches, bench_usm);
criterion_main!(benches);
