use criterion::{Criterion, black_box, criterion_group, criterion_main};
use std::path::PathBuf;
use trishul_snmp::{Oid, Target, load_bundle};

fn bench_mib(c: &mut Criterion) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/mib/minimal.json");
    if !path.exists() {
        return;
    }
    let bundle = load_bundle(&path).unwrap();
    let target = Target::Numeric(Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap());

    c.bench_function("mib/resolve", |b| {
        b.iter(|| bundle.resolve(black_box(&target)))
    });
}

criterion_group!(benches, bench_mib);
criterion_main!(benches);
