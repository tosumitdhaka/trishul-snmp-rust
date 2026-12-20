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

/// Single unconnected UDP socket multiplexing traffic to/from many targets by
/// peer [`SocketAddr`].
type TargetSenders = Vec<(u64, mpsc::Sender<Vec<u8>>)>;
type TargetMap = HashMap<SocketAddr, TargetSenders>;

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
                                for (id, tx) in senders {
                                    match tx.try_send(buf[..n].to_vec()) {
                                        Ok(()) => {}
                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                            closed_ids.push(*id);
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
                                entry.retain(|(id, _)| !closed_ids.contains(id));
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
        SharedTargetTransport {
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
    rx: tokio::sync::Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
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

    /// Receives a datagram directly from this target's channel without boxing.
    pub(crate) async fn receive_datagram(
        &self,
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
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
            entry.retain(|(entry_id, _)| *entry_id != id);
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
                .push((id, tx));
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
