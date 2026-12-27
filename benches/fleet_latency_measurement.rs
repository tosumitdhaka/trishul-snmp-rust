//! Temporary isolated process for Stage B request latency and RSS measurements.
//! Run under GNU time; the Criterion binary has no latency instrumentation.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::time::Instant;

#[path = "support/fleet.rs"]
mod fleet;

use fleet::{FleetDispatch, FleetFixture};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert_eq!(args.len(), 5, "arm peers sessions_per_peer concurrency raw_path");
    let arm = match args[0].as_str() {
        "generic" => FleetDispatch::Generic,
        "production" => FleetDispatch::Production,
        _ => panic!("unknown arm"),
    };
    let peers: u32 = args[1].parse().unwrap();
    let sessions: usize = args[2].parse().unwrap();
    let concurrency: usize = args[3].parse().unwrap();
    assert!(matches!(sessions, 1 | 2));
    assert!(matches!(concurrency, 1 | 16 | 32));
    const REQUESTS: usize = 8192;
    const WARMUP: usize = 512;

    let rt = tokio::runtime::Runtime::new().unwrap();
    let fixture = rt.block_on(FleetFixture::new(arm, peers, sessions == 2));
    let mut samples = Vec::with_capacity(REQUESTS);
    let elapsed = rt.block_on(async {
        for _ in 0..WARMUP / concurrency {
            fixture.round::<true>(concurrency, &mut samples).await;
        }
        assert_eq!(samples.len(), WARMUP);
        assert_eq!(fixture.dropped_datagrams(), 0);
        samples.clear();
        let start = Instant::now();
        for _ in 0..REQUESTS / concurrency {
            fixture.round::<true>(concurrency, &mut samples).await;
        }
        start.elapsed()
    });
    assert_eq!(samples.len(), REQUESTS);
    let dropped = fixture.dropped_datagrams();
    assert_eq!(dropped, 0);
    rt.block_on(fixture.close());

    // Only emit a successful result after every expected response and OID/value
    // and the drop counter have been validated. Any timeout/error fails the run.
    let mut raw = BufWriter::new(File::create(&args[4]).unwrap());
    for ns in &samples {
        writeln!(raw, "{ns}").unwrap();
    }
    raw.flush().unwrap();
    println!(
        "{},{peers},{sessions},{concurrency},{REQUESTS},{},0,0,{dropped},{}",
        args[0],
        samples.len(),
        elapsed.as_nanos()
    );
}
