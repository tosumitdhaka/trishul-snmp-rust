use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use trishul_snmp::codec::message::{SnmpMessage, SnmpVersion, decode_message, encode_message};
use trishul_snmp::codec::pdu::{Pdu, StandardPduKind};
use trishul_snmp::types::oid::Oid;
use trishul_snmp::types::value::SnmpValue;
use trishul_snmp::types::varbind::VarBind;

fn bench_codec(c: &mut Criterion) {
    let oid = Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).unwrap();
    let msg = SnmpMessage {
        version: SnmpVersion::V2c,
        community: b"public".to_vec(),
        pdu: Pdu::standard(
            StandardPduKind::GetRequest,
            42,
            vec![VarBind::new(oid, SnmpValue::Null)],
        ),
    };
    let encoded = encode_message(&msg).unwrap();

    c.bench_function("codec/encode_v2c_get", |b| {
        b.iter(|| encode_message(black_box(&msg)).unwrap())
    });
    c.bench_function("codec/decode_v2c_get", |b| {
        b.iter(|| decode_message(black_box(&encoded)).unwrap())
    });
}

criterion_group!(benches, bench_codec);
criterion_main!(benches);
