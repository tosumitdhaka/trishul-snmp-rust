//! Shared unconnected UDP transport for multi-target fleet polling.
//!
//! Multiplexes outbound requests and inbound responses across many targets
//! over a single bound [`UdpSocket`], avoiding per-target FD and ephemeral port
//! exhaustion.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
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
pub struct SharedUdpTransport {
    socket: Arc<UdpSocket>,
    targets: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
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
        let targets: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let task_socket = Arc::clone(&socket);
        let task_targets = Arc::clone(&targets);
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
                        let sender = task_targets
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .get(&peer)
                            .cloned();
                        if let Some(tx) = sender {
                            let _ = tx.try_send(buf[..n].to_vec());
                        }
                    }
                }
            }
        });

        Ok(Arc::new(Self {
            socket,
            targets,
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

    /// Creates a [`SharedTargetTransport`] bound to `peer` that shares this
    /// socket and can be passed directly to `RequestDispatcher::new` or
    /// `SnmpSession::from_parts`.
    #[must_use]
    pub fn target(self: &Arc<Self>, peer: SocketAddr) -> SharedTargetTransport {
        SharedTargetTransport {
            shared: Arc::clone(self),
            peer,
            rx: tokio::sync::Mutex::new(None),
        }
    }

    /// Gracefully stops the receive pump task.
    pub async fn close(&self) {
        let _ = self.shutdown.send(true);
        let handle = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

impl Drop for SharedUdpTransport {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(handle) = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            handle.abort();
        }
    }
}

/// Per-target handle backed by a [`SharedUdpTransport`].
pub struct SharedTargetTransport {
    shared: Arc<SharedUdpTransport>,
    peer: SocketAddr,
    rx: tokio::sync::Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
}

impl SharedTargetTransport {
    /// Returns the peer address for this target handle.
    #[must_use]
    pub fn peer(&self) -> SocketAddr {
        self.peer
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
            self.shared
                .targets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(self.peer, tx);
            *rx_guard = Some(rx);
            Ok(())
        })
    }

    fn close(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
        Box::pin(async move {
            let mut rx_guard = self.rx.lock().await;
            *rx_guard = None;
            self.shared
                .targets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&self.peer);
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
        Box::pin(async move {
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
        })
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
}
