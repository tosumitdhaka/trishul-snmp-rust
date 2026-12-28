use std::path::PathBuf;
use trishul_snmp::error::TranslationError;
use trishul_snmp::{Error, MibBundle, Oid, load_bundle};

pub fn build_synthetic_5k_bundle() -> (MibBundle, PathBuf) {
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

pub struct LookupCase {
    pub name: String,
    pub oid: Oid,
    pub suffix: Option<Vec<u32>>,
}

/// The same warmed, prebuilt queries feed Criterion and the allocation probe.
pub fn lookup_cases() -> Vec<LookupCase> {
    let exact = [1, 3, 6, 1, 4, 1, 99999, 25, 50];
    let instance = [1, 3, 6, 1, 4, 1, 99999, 25, 50, 7, 11];
    let mut cases = vec![
        LookupCase {
            name: "lookup_exact_5k".into(),
            oid: Oid::from_arcs(&exact).unwrap(),
            suffix: Some(Vec::new()),
        },
        LookupCase {
            name: "lookup_prefix_5k".into(),
            oid: Oid::from_arcs(&instance).unwrap(),
            suffix: Some(vec![7, 11]),
        },
    ];
    for len in [13, 14, 32, 128] {
        let mut hit = exact.to_vec();
        hit.resize(len, 7);
        let mut miss = hit.clone();
        miss[6] = 99998;
        cases.push(LookupCase {
            name: format!("lookup_prefix_5k_{len}_arcs"),
            oid: Oid::from_arcs(&hit).unwrap(),
            suffix: Some(hit[exact.len()..].to_vec()),
        });
        cases.push(LookupCase {
            name: format!("lookup_miss_5k_{len}_arcs"),
            oid: Oid::from_arcs(&miss).unwrap(),
            suffix: None,
        });
    }
    cases
}

pub fn assert_case(bundle: &MibBundle, case: &LookupCase) {
    let result = bundle.lookup(&case.oid);
    match &case.suffix {
        Some(suffix) => {
            let matched = result.unwrap();
            assert_eq!(matched.oid, case.oid);
            assert_eq!(matched.module, "BENCH-MIB");
            assert_eq!(matched.symbol, "benchObj2449");
            assert_eq!(
                matched.matched_oid.arcs(),
                &[1, 3, 6, 1, 4, 1, 99999, 25, 50]
            );
            assert_eq!(&matched.suffix, suffix);
        }
        None => assert!(matches!(
            result,
            Err(Error::Translation(TranslationError::UnknownOid(_)))
        )),
    }
}

