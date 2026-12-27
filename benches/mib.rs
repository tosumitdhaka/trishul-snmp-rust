use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::path::PathBuf;
use trishul_snmp::{Oid, SnmpValue, Target, VarBind, load_bundle};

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

fn build_synthetic_5k_bundle() -> (trishul_snmp::MibBundle, PathBuf) {
    let mut objects = serde_json::Map::with_capacity(5_000);
    for i in 0u32..5_000 {
        let name = format!("benchObj{i}");
        let oid = format!("1.3.6.1.4.1.99999.{}.{}", i / 100 + 1, i % 100 + 1);
        objects.insert(
            name.clone(),
            serde_json::json!({
                "module": "BENCH-MIB",
                "name": name,
                "oid": oid,
                "class": "objecttype",
                "object_type": "OBJECT-TYPE",
                "nodetype": "column",
                "syntax": "Integer32",
                "max_access": "read-only",
                "status": "current",
                "index": [],
                "description": "",
                "members": [],
                "constraints": {}
            }),
        );
    }
    let payload = serde_json::json!({
        "module": "BENCH-MIB",
        "language": "SMIv2",
        "generated_by": "trishul-smi",
        "generated_at": "",
        "schema_version": "1.1",
        "producer_version": "0.6.2",
        "imports": {},
        "objects": objects,
        "notifications": {},
        "types": {},
        "module_metadata": {}
    });
    let path = std::env::temp_dir().join(format!("trishul_bench_5k_{}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_vec(&payload).unwrap()).unwrap();
    let bundle = load_bundle(&path).unwrap();
    (bundle, path)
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
    let exact_oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 25, 50]).unwrap();
    let inst_oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 25, 50, 7, 11]).unwrap();

    c.bench_function("mib/lookup_exact_5k", |b| {
        b.iter(|| bundle_5k.lookup(black_box(&exact_oid)).unwrap())
    });

    c.bench_function("mib/lookup_prefix_5k", |b| {
        b.iter(|| bundle_5k.lookup(black_box(&inst_oid)).unwrap())
    });

    let _ = std::fs::remove_file(&tmp_path);
}

criterion_group!(benches, bench_mib);
criterion_main!(benches);
