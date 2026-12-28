//! Shared unconnected UDP transport for multi-target fleet polling.
//!
//! Multiplexes outbound requests and inbound responses across many targets
//! over a single bound [`UdpSocket`], avoiding per-target FD and ephemeral port
//! exhaustion.

use crate::util::MutexExt;
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::error::TransportError;
use crate::transport::udp::{
    MAX_DATAGRAM_SIZE, UdpTransport, configure_socket_buffers, is_transient_udp_error,
};

const DEFAULT_TARGET_CHANNEL_CAPACITY: usize = 256;

// Owned delivery keeps the public Vec-returning transport and the common
// single-subscriber case to one payload copy. Only specialized dispatchers
// registered on the same peer can borrow the shared allocation.
enum Inbound {
    Owned(Vec<u8>),
    Shared(Arc<[u8]>),
}

struct TargetSender {
    id: u64,
    can_borrow: bool,
    tx: mpsc::Sender<Inbound>,
}

type TargetSenders = Vec<TargetSender>;
type TargetMap = HashMap<SocketAddr, TargetSenders>;

/// Single socket multiplexing traffic to and from targets by peer address.
pub struct SharedUdpTransport {
    socket: Arc<UdpSocket>,
    targets: Arc<RwLock<TargetMap>>,
    next_id: AtomicU64,
    dropped_datagrams: Arc<AtomicU64>,
    shutdown: tokio::sync::watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl SharedUdpTransport {
    /// Binds a shared unconnected UDP socket on `bind_addr` (e.g. `0.0.0.0:0`).
    pub async fn bind(bind_addr: SocketAddr) -> Result<Arc<Self>, TransportError> {
        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(TransportError::io)?;
        configure_socket_buffers(&socket);
        let socket = Arc::new(socket);
        let targets: Arc<RwLock<TargetMap>> = Arc::new(RwLock::new(HashMap::new()));
        let dropped_datagrams = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let task_socket = Arc::clone(&socket);
        let task_targets = Arc::clone(&targets);
        let task_dropped = Arc::clone(&dropped_datagrams);
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DATAGRAM_SIZE];
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    recv = task_socket.recv_from(&mut buf) => {
                        let (n, peer) = match recv {
                            Ok(res) => res,
                            Err(e) if is_transient_udp_error(&e) => continue,
                            Err(_) => break,
                        };
                        let mut closed_ids: Vec<u64> = Vec::new();
                        {
                            let map = task_targets
                                .read()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(senders) = map.get(&peer) {
                                let mut payload: Option<Arc<[u8]>> = None;
                                for target in senders {
                                    match target.tx.try_reserve() {
                                        Ok(slot) => {
                                            let data = if target.can_borrow && senders.len() > 1 {
                                                let shared = payload
                                                    .get_or_insert_with(|| Arc::from(&buf[..n]));
                                                Inbound::Shared(Arc::clone(shared))
                                            } else {
                                                Inbound::Owned(buf[..n].to_vec())
                                            };
                                            slot.send(data);
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                            closed_ids.push(target.id);
                                        }
                                        Err(mpsc::error::TrySendError::Full(_)) => {
                                            let total =
                                                task_dropped.fetch_add(1, Ordering::Relaxed) + 1;
                                            if total == 1 || total.is_power_of_two() {
                                                crate::log::warn!(
                                                    "SharedUdpTransport target channel full for {peer}; dropping inbound datagram (total dropped: {total})"
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if !closed_ids.is_empty() {
                            let mut map = task_targets
                                .write()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(entry) = map.get_mut(&peer) {
                                entry.retain(|target| !closed_ids.contains(&target.id));
                                if entry.is_empty() {
                                    map.remove(&peer);
                                }
                            }
                        }
                    }
                }
            }
        });

        Ok(Arc::new(Self {
            socket,
            targets,
            next_id: AtomicU64::new(0),
            dropped_datagrams,
            shutdown: shutdown_tx,
            task: Mutex::new(Some(task)),
        }))
    }

    /// Returns the local socket address bound by this shared transport.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.socket
            .local_addr()
            .expect("SharedUdpTransport socket has a local address")
    }

    /// Returns the number of active target registrations currently multiplexed
    /// on this shared transport.
    #[must_use]
    pub fn active_target_count(&self) -> usize {
        self.targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .map(Vec::len)
            .sum()
    }

    /// Returns the total number of inbound datagrams dropped because a target's
    /// bounded receive channel was full.
    #[must_use]
    pub fn dropped_datagrams(&self) -> u64 {
        self.dropped_datagrams.load(Ordering::Relaxed)
    }

    /// Creates a [`SharedTargetTransport`] bound to `peer` that shares this
    /// socket and can be passed directly to `RequestDispatcher::new` or
    /// `SnmpSession::from_parts`.
    #[must_use]
    pub fn target(self: &Arc<Self>, peer: SocketAddr) -> SharedTargetTransport {
        self.make_target(peer, false)
    }

    /// The specialized dispatcher consumes borrowed bytes on normal delivery.
    pub(crate) fn dispatch_target(self: &Arc<Self>, peer: SocketAddr) -> SharedTargetTransport {
        self.make_target(peer, true)
    }

    fn make_target(self: &Arc<Self>, peer: SocketAddr, can_borrow: bool) -> SharedTargetTransport {
        SharedTargetTransport {
            can_borrow,
            shared: Arc::clone(self),
            peer,
            registration_id: AtomicU64::new(0),
            rx: tokio::sync::Mutex::new(None),
        }
    }

    /// Gracefully stops the receive pump task.
    pub async fn close(&self) {
        let _ = self.shutdown.send(true);
        let handle = self.task.lock_unpoisoned().take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

impl Drop for SharedUdpTransport {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(handle) = self.task.lock_unpoisoned().take() {
            handle.abort();
        }
    }
}

/// Per-target handle backed by a [`SharedUdpTransport`].
pub struct SharedTargetTransport {
    shared: Arc<SharedUdpTransport>,
    peer: SocketAddr,
    registration_id: AtomicU64,
    can_borrow: bool,
    rx: tokio::sync::Mutex<Option<mpsc::Receiver<Inbound>>>,
}

impl SharedTargetTransport {
    /// Returns the peer address for this target handle.
    #[must_use]
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// Sends `data` directly over the shared socket without boxing or cloning.
    pub(crate) async fn send_slice(&self, data: &[u8]) -> Result<(), TransportError> {
        self.shared
            .socket
            .send_to(data, self.peer)
            .await
            .map_err(TransportError::io)?;
        Ok(())
    }

    /// Raw discovery and public consumers retain owned, independently mutable data.
    pub(crate) async fn receive_datagram(
        &self,
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        Ok(match self.receive_inbound(timeout).await? {
            Inbound::Owned(data) => data,
            Inbound::Shared(data) => data.to_vec(),
        })
    }

    pub(crate) async fn receive_datagram_with<F, R>(
        &self,
        timeout: Duration,
        f: F,
    ) -> Result<R, TransportError>
    where
        F: FnOnce(&[u8]) -> R,
    {
        Ok(match self.receive_inbound(timeout).await? {
            Inbound::Owned(data) => f(&data),
            Inbound::Shared(data) => f(&data),
        })
    }

    async fn receive_inbound(&self, timeout: Duration) -> Result<Inbound, TransportError> {
        let mut rx_guard = self.rx.lock().await;
        let rx = rx_guard.as_mut().ok_or_else(|| {
            TransportError::io(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "SharedTargetTransport is not open",
            ))
        })?;
        match tokio::time::timeout(timeout, rx.recv()).await {
            Err(_elapsed) => Err(TransportError::Timeout),
            Ok(Some(datagram)) => Ok(datagram),
            Ok(None) => Err(TransportError::io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "SharedUdpTransport closed",
            ))),
        }
    }

    fn deregister(&self) {
        let id = self.registration_id.swap(0, Ordering::AcqRel);
        if id == 0 {
            return;
        }
        let mut map = self
            .shared
            .targets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = map.get_mut(&self.peer) {
            entry.retain(|target| target.id != id);
            if entry.is_empty() {
                map.remove(&self.peer);
            }
        }
    }
}

impl Drop for SharedTargetTransport {
    fn drop(&mut self) {
        self.deregister();
    }
}

impl UdpTransport for SharedTargetTransport {
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
        Box::pin(async move {
            let mut rx_guard = self.rx.lock().await;
            if rx_guard.is_some() {
                return Ok(());
            }
            let (tx, rx) = mpsc::channel(DEFAULT_TARGET_CHANNEL_CAPACITY);
            let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed) + 1;
            self.shared
                .targets
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(self.peer)
                .or_default()
                .push(TargetSender {
                    id,
                    can_borrow: self.can_borrow,
                    tx,
                });
            self.registration_id.store(id, Ordering::Release);
            *rx_guard = Some(rx);
            Ok(())
        })
    }

    fn close(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
        Box::pin(async move {
            let mut rx_guard = self.rx.lock().await;
            *rx_guard = None;
            self.deregister();
            Ok(())
        })
    }

    fn send(
        &self,
        data: &[u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
        let data = data.to_vec();
        Box::pin(async move {
            self.shared
                .socket
                .send_to(&data, self.peer)
                .await
                .map_err(TransportError::io)?;
            Ok(())
        })
    }

    fn receive(
        &self,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + '_>> {
        Box::pin(self.receive_datagram(timeout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::udp::UdpServer;
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn shared_transport_multiplexes_two_targets_over_one_socket() {
        let server_a = UdpServer::bind("127.0.0.1", 0).await.unwrap();
        let server_b = UdpServer::bind("127.0.0.1", 0).await.unwrap();
        let shared = SharedUdpTransport::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();

        let target_a = shared.target(server_a.local_addr());
        let target_b = shared.target(server_b.local_addr());
        target_a.open().await.unwrap();
        target_b.open().await.unwrap();

        target_a.send(b"ping-a").await.unwrap();
        target_b.send(b"ping-b").await.unwrap();

        let pkt_a = server_a.receive().await.unwrap();
        let pkt_b = server_b.receive().await.unwrap();
        assert_eq!(pkt_a.source_address, shared.local_addr());
        assert_eq!(pkt_b.source_address, shared.local_addr());
        assert_eq!(pkt_a.data, b"ping-a");
        assert_eq!(pkt_b.data, b"ping-b");

        server_a
            .sendto(b"pong-a", pkt_a.source_address)
            .await
            .unwrap();
        server_b
            .sendto(b"pong-b", pkt_b.source_address)
            .await
            .unwrap();

        assert_eq!(
            target_a.receive(Duration::from_secs(1)).await.unwrap(),
            b"pong-a"
        );
        assert_eq!(
            target_b.receive(Duration::from_secs(1)).await.unwrap(),
            b"pong-b"
        );

        target_a.close().await.unwrap();
        target_b.close().await.unwrap();
        shared.close().await;
        server_a.close().await;
        server_b.close().await;
    }

    #[tokio::test]
    async fn specialized_fanout_shares_immutable_storage_only_between_dispatchers() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let shared = SharedUdpTransport::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let peer = socket.local_addr().unwrap();
        let public = shared.target(peer);
        public.open().await.unwrap();
        let mut targets = Vec::new();
        for _ in 0..4 {
            let target = shared.dispatch_target(peer);
            target.open().await.unwrap();
            targets.push(target);
        }
        let timeout = Duration::from_secs(2);
        // Cancelling a receive must not consume the next datagram.
        assert!(matches!(
            targets[0].receive_inbound(Duration::ZERO).await,
            Err(TransportError::Timeout)
        ));
        socket.send_to(b"first", shared.local_addr()).await.unwrap();
        let mut blocks = Vec::new();
        for target in &targets {
            let Inbound::Shared(block) = target.receive_inbound(timeout).await.unwrap() else {
                panic!("expected a shared allocation");
            };
            assert_eq!(&*block, b"first");
            blocks.push(block);
        }
        assert!(blocks.iter().all(|b| Arc::ptr_eq(b, &blocks[0])));
        let mut own = public.receive(timeout).await.unwrap();
        own[0] = b'X';
        assert_eq!(&*blocks[0], b"first");
        public.close().await.unwrap();
        for target in &targets[1..] {
            target.close().await.unwrap();
        }
        assert_eq!(shared.active_target_count(), 1);
        socket
            .send_to(b"second", shared.local_addr())
            .await
            .unwrap();
        let Inbound::Owned(only) = targets[0].receive_inbound(timeout).await.unwrap() else {
            panic!("single target must not allocate an Arc");
        };
        assert_eq!(only, b"second");
        assert_eq!(&*blocks[0], b"first");
        targets[0].close().await.unwrap();
        assert_eq!(shared.active_target_count(), 0);
        shared.close().await;
    }

    #[tokio::test]
    async fn shared_transport_counts_dropped_datagrams_when_channel_full() {
        let server = UdpServer::bind("127.0.0.1", 0).await.unwrap();
        let shared = SharedUdpTransport::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();

        let target = shared.target(server.local_addr());
        target.open().await.unwrap();
        let dest = shared.local_addr();

        let flood_count = DEFAULT_TARGET_CHANNEL_CAPACITY + 64;
        for _ in 0..flood_count {
            server.sendto(b"flood", dest).await.unwrap();
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while shared.dropped_datagrams() == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            shared.dropped_datagrams() > 0,
            "expected dropped_datagrams > 0 after flooding {flood_count} packets"
        );

        target.close().await.unwrap();
        shared.close().await;
        server.close().await;
    }
}
