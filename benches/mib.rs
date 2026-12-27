use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::path::PathBuf;
use trishul_snmp::{Oid, SnmpValue, Target, VarBind, load_bundle};

#[path = "support/mib_fixture.rs"]
mod mib_fixture;

use mib_fixture::{assert_case, build_synthetic_5k_bundle, lookup_cases};

fn make_25_varbinds() -> Vec<VarBind> {
    let mut vbs = Vec::with_capacity(25);
    for i in 1u32..=25 {
        let (oid_str, val) = match i % 5 {
            1 => (
                format!("1.3.6.1.2.1.2.2.1.2.{i}"),
                SnmpValue::OctetString(format!("GigabitEthernet0/{i}").into_bytes()),
            ),
            2 => (format!("1.3.6.1.2.1.2.2.1.8.{i}"), SnmpValue::Integer(1)),
            3 => (
                format!("1.3.6.1.2.1.2.2.1.10.{i}"),
                SnmpValue::Counter32(1_000_000 + i * 12345),
            ),
            4 => (
                format!("1.3.6.1.2.1.2.2.1.16.{i}"),
                SnmpValue::Counter32(2_000_000 + i * 54321),
            ),
            _ => (format!("1.3.6.1.2.1.2.2.1.3.{i}"), SnmpValue::Integer(6)),
        };
        vbs.push(VarBind::new(Oid::parse(&oid_str).unwrap(), val));
    }
    vbs
}

fn bench_mib(c: &mut Criterion) {
    let fixture_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/bundles");
    if fixture_dir.exists() {
        let bundle = load_bundle(&fixture_dir).unwrap();
        let target = Target::Numeric(Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap());
        let vbs_template = make_25_varbinds();

        c.bench_function("mib/resolve", |b| {
            b.iter(|| bundle.resolve(black_box(&target)))
        });

        c.bench_function("mib/enrich_25_varbinds", |b| {
            b.iter(|| bundle.enrich(black_box(vbs_template.clone())))
        });
    }

    let (bundle_5k, tmp_path) = build_synthetic_5k_bundle();
    for case in lookup_cases() {
        // Ensure the new cases resolve to the same known symbol, or fail with
        // the same UnknownOid result, before entering the timed loop.
        assert_case(&bundle_5k, &case);
        c.bench_function(&format!("mib/{}", case.name), |b| {
            b.iter(|| black_box(bundle_5k.lookup(black_box(&case.oid))))
        });
    }

    let _ = std::fs::remove_file(&tmp_path);
}

criterion_group!(benches, bench_mib);
criterion_main!(benches);
