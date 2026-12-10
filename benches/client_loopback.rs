use criterion::{Criterion, criterion_group, criterion_main};
use std::sync::Arc;
use trishul_snmp::responder::{ObjectValue, ResponderConfig, SnmpResponder};
use trishul_snmp::{Manager, Oid, SnmpValue, Target, V2cConfig};

fn bench_client_loopback(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (manager, responder, task) = rt.block_on(async {
        let oid = Oid::from_arcs(&[1, 3, 6, 1, 2, 1, 1, 3, 0]).unwrap();
        let responder = Arc::new(
            SnmpResponder::bind(ResponderConfig::in_memory(
                "127.0.0.1",
                0,
                vec![(
                    Target::Numeric(oid),
                    ObjectValue::Static(SnmpValue::TimeTicks(42)),
                )],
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
        (manager, responder, task)
    });

    c.bench_function("client_loopback/v2c_get", |b| {
        b.to_async(&rt).iter(|| async {
            manager.get(["1.3.6.1.2.1.1.3.0"]).await.unwrap();
        });
    });

    responder.close();
    task.abort();
}

criterion_group!(benches, bench_client_loopback);
criterion_main!(benches);
