use std::fs::File;
use std::hint::black_box;
use std::io::{BufWriter, Write};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use trishul_snmp::transport::shared::SharedUdpTransport;
use trishul_snmp::transport::udp::UdpTransport;

#[path = "c34_fleet_fixture.rs"]
mod fleet;
use fleet::{FleetDispatch, FleetFixture};

/// Counting and timing executables have identical workloads, but only the
/// counting executable installs an instrumented allocator. Counting includes
/// local responders and Tokio, not just transport data.
pub fn run(start_count: fn(), stop_count: fn() -> [usize; 4]) {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert_eq!(args.len(), 6);
    let arm = args[0].as_str();
    let peers: u32 = args[1].parse().unwrap();
    let sessions: usize = args[2].parse().unwrap();
    let concurrency: usize = args[3].parse().unwrap();
    let bytes: usize = args[4].parse().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut samples = Vec::with_capacity(8192);
    let (elapsed, drops, counts) = if arm == "saturation" {
        assert_eq!((peers, sessions, concurrency), (1, 4, 1));
        let n = 2048;
        rt.block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let shared = SharedUdpTransport::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let mut targets = Vec::new();
            for _ in 0..4 {
                let t = shared.target(server.local_addr().unwrap());
                t.open().await.unwrap();
                targets.push(t);
            }
            // Fill three subscriptions, consuming each datagram at the fourth.
            // This paces the producer; no loss at the kernel can masquerade as
            // a successful sample. The first channel entries stay queued.
            let mut packet = vec![0x5a; bytes];
            for seq in 0u32..256 {
                packet[..4].copy_from_slice(&seq.to_be_bytes());
                server.send_to(&packet, shared.local_addr()).await.unwrap();
                assert_eq!(targets[3].receive(Duration::from_secs(2)).await.unwrap(), packet);
            }
            assert_eq!(shared.dropped_datagrams(), 0);
            start_count();
            let start = Instant::now();
            for seq in 256u32..256+n {
                packet[..4].copy_from_slice(&seq.to_be_bytes());
                let t = Instant::now();
                server.send_to(&packet, shared.local_addr()).await.unwrap();
                let actual = targets[3].receive(Duration::from_secs(2)).await.unwrap();
                samples.push(t.elapsed().as_nanos() as u64);
                assert_eq!(actual, packet);
            }
            let elapsed = start.elapsed();
            let counts = stop_count();
            let drops = shared.dropped_datagrams();
            assert_eq!(drops, 3*u64::from(n));
            for target in &targets[..3] {
                for seq in 0u32..256 {
                    let received = target.receive(Duration::from_secs(2)).await.unwrap();
                    assert_eq!(&received[..4], &seq.to_be_bytes());
                    assert!(received[4..].iter().all(|&b| b == 0x5a));
                }
            }
            for t in &targets { t.close().await.unwrap(); }
            assert_eq!(shared.active_target_count(), 0);
            shared.close().await;
            (elapsed, drops, counts)
        })
    } else {
        let mode = match arm { "generic" => FleetDispatch::Generic, "production" => FleetDispatch::Production, _ => panic!("bad arm") };
        let fixture = rt.block_on(FleetFixture::new(mode, peers, sessions, bytes));
        rt.block_on(async {
            for _ in 0..512/concurrency { fixture.round::<true>(concurrency, &mut samples).await; }
            assert_eq!(samples.len(), 512);
            assert_eq!(fixture.dropped_datagrams(), 0);
            samples.clear();
            start_count();
            let start = Instant::now();
            for _ in 0..8192/concurrency { fixture.round::<true>(concurrency, &mut samples).await; }
            let elapsed = start.elapsed();
            let counts = stop_count();
            assert_eq!(samples.len(), 8192);
            let drops = fixture.dropped_datagrams();
            assert_eq!(drops, 0);
            fixture.close().await;
            (elapsed, drops, counts)
        })
    };
    let mut file = BufWriter::new(File::create(&args[5]).unwrap());
    for ns in &samples { writeln!(file, "{ns}").unwrap(); }
    file.flush().unwrap();
    let [allocs, bytes_alloc, reallocs, bytes_realloc] = counts;
    println!("{arm},{peers},{sessions},{concurrency},{bytes},{},{},{drops},{allocs},{bytes_alloc},{reallocs},{bytes_realloc}", samples.len(), elapsed.as_nanos());
    black_box(samples);
}
