use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::str::FromStr;
use trishul_snmp::Oid;

fn bench_oid(c: &mut Criterion) {
    let s = "1.3.6.1.2.1.2.2.1.10.1";
    let oid = Oid::from_str(s).unwrap();

    c.bench_function("oid/parse_11_arcs", |b| {
        b.iter(|| Oid::from_str(black_box(s)).unwrap())
    });
    c.bench_function("oid/display_11_arcs", |b| {
        b.iter(|| black_box(&oid).to_string())
    });
}

criterion_group!(benches, bench_oid);
criterion_main!(benches);
