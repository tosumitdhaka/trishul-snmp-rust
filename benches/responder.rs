use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::sync::Arc;
use trishul_snmp::responder::{
    InMemoryObjectSource, ObjectInput, ObjectValue, ResponderConfig, ResponderSource, SnmpResponder,
};
use trishul_snmp::{Manager, Oid, SnmpValue, Target, V2cConfig};

fn make_1500_objects() -> Vec<ObjectInput> {
    (1u32..=1_500)
        .map(|i| {
            (
                Target::Numeric(Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1, i]).unwrap()),
                ObjectValue::Static(SnmpValue::Integer(i as i32)),
            )
        })
        .collect()
}

fn new_in_memory_source(objects: Vec<ObjectInput>) -> InMemoryObjectSource {
    #[cfg(feature = "mib")]
    {
        InMemoryObjectSource::new(None, objects).unwrap()
    }
    #[cfg(not(feature = "mib"))]
    {
        InMemoryObjectSource::new(objects).unwrap()
    }
}

fn bench_responder(c: &mut Criterion) {
    c.bench_function("responder/bulk_load_1500", |b| {
        b.iter(|| new_in_memory_source(black_box(make_1500_objects())));
    });

    let source = new_in_memory_source(make_1500_objects());
    let mid_oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1, 750]).unwrap();
    let first_oid = Oid::from_arcs(&[1, 3, 6, 1, 4, 1, 99999, 1, 1]).unwrap();

    c.bench_function("responder/lookup_exact_1500", |b| {
        b.iter(|| black_box(source.lookup_exact(black_box(&mid_oid))));
    });

    c.bench_function("responder/lookup_next_many_25", |b| {
        let mut out = Vec::with_capacity(25);
        b.iter(|| {
            out.clear();
            source.lookup_next_many(black_box(&first_oid), 25, &mut out);
            black_box(out.len())
        });
    });

    let rt = tokio::runtime::Runtime::new().unwrap();
    let (manager, responder, task) = rt.block_on(async {
        let responder = Arc::new(
            SnmpResponder::bind(ResponderConfig::in_memory(
                "127.0.0.1",
                0,
                make_1500_objects(),
            ))
            .await
            .unwrap(),
        );
        let port = responder.local_addr().port();
        let resp_clone = Arc::clone(&responder);
        let task = tokio::spawn(async move {
            let _ = resp_clone.serve_forever().await;
        });
        let manager = Manager::connect_v2c(V2cConfig::new("127.0.0.1", "public").with_port(port))
            .await
            .unwrap();
        let _ = manager.get(["1.3.6.1.4.1.99999.1.750"]).await.unwrap();
        (manager, responder, task)
    });

    c.bench_function("responder/v2c_get_1vb", |b| {
        b.to_async(&rt).iter(|| async {
            black_box(manager.get(["1.3.6.1.4.1.99999.1.750"]).await.unwrap());
        });
    });

    c.bench_function("responder/v2c_getbulk_r25", |b| {
        b.to_async(&rt).iter(|| async {
            let resp = manager
                .get_bulk(["1.3.6.1.4.1.99999.1.1"], 0, 25)
                .await
                .unwrap();
            debug_assert_eq!(resp.varbinds.len(), 25);
            black_box(resp);
        });
    });

    responder.close();
    task.abort();
}

criterion_group!(benches, bench_responder);
criterion_main!(benches);
