use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use trishul_snmp::UsmKeyCache;

#[path = "support/usm_fixture.rs"]
mod fixture;

fn bench_usm(c: &mut Criterion) {
    let model = fixture::manager(fixture::user("aes"), UsmKeyCache::new());
    let pdu = fixture::request(1);
    let wrapped = model.wrap_pdu(&pdu).expect("wrap synthetic peer GET");
    fixture::check(model.unwrap_message(&wrapped), &pdu);
    c.bench_function("usm/wrap_sha256_aes128", |b| {
        b.iter(|| model.wrap_pdu(black_box(&pdu)).unwrap())
    });
    c.bench_function("usm/unwrap_sha256_aes128", |b| {
        b.iter(|| fixture::check(model.unwrap_message(black_box(&wrapped)), &pdu))
    });
}

criterion_group!(benches, bench_usm);
criterion_main!(benches);
