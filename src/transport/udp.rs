//! UdpClient, UdpServer (bounded queue, drop counters)

use crate::util::MutexExt;
use std::future::Future;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::error::TransportError;
use crate::time::{Clock, SystemClock};

/// Maximum datagram size accepted by the transports (reference default).
pub const MAX_DATAGRAM_SIZE: usize = 65535;
/// Best-effort socket buffer size (2 MiB) for UDP client/server sockets.
const SOCKET_BUFFER_BYTES: usize = 2 * 1024 * 1024;

/// Transport abstraction shared by the session, dispatcher, and tests.
///
/// `open`/`close` are idempotent. `receive` applies its own deadline and
/// reports `TransportError::Timeout` on expiry — dispatcher deadlines are
/// built on top of that (tokio::time, not the Clock trait; §7).
///
/// Methods return boxed futures so the trait stays `dyn`-compatible
/// (`async fn` in traits is not object-safe).
pub trait UdpTransport: Send + Sync {
    /// Create and connect/bind the underlying socket.
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>>;
    /// Close the underlying socket (idempotent).
    fn close(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>>;
    /// Send one datagram.
    fn send(
        &self,
        data: &[u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>>;
    /// Receive the next datagram within `timeout`.
    fn receive(
        &self,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + '_>>;
}

pub(crate) fn configure_socket_buffers(socket: &UdpSocket) {
    let sock_ref = socket2::SockRef::from(socket);
    let _ = sock_ref.set_recv_buffer_size(SOCKET_BUFFER_BYTES);
    let _ = sock_ref.set_send_buffer_size(SOCKET_BUFFER_BYTES);
}

pub(crate) fn is_transient_udp_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
    ) {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if err.raw_os_error() == Some(105) {
        return true;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    if err.raw_os_error() == Some(55) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(10055) {
        return true;
    }
    false
}

/// Connected UDP client for request/response flows.
///
/// The tokio socket is created in `open` and shared behind an `Arc` so
/// `send`/`receive` (which take `&self`) can clone it out of the std mutex and
/// never hold the guard across an await. Concurrent `open()` calls are
/// serialized by `open_lock` to prevent TOCTOU races.
pub struct UdpClient {
    host: String,
    port: u16,
    local_addr: Option<SocketAddr>,
    socket: Mutex<Option<Arc<UdpSocket>>>,
    open_lock: tokio::sync::Mutex<()>,
    recv_buf: tokio::sync::Mutex<Vec<u8>>,
}

impl UdpClient {
    /// Creates an unopened client for `host:port`.
    #[must_use]
    pub fn new(host: String, port: u16) -> Self {
        Self {
            host,
            port,
            local_addr: None,
            socket: Mutex::new(None),
            open_lock: tokio::sync::Mutex::new(()),
            recv_buf: tokio::sync::Mutex::new(Vec::new()),
        }
    }

    /// Configures an explicit local bind address (matching family is preferred).
    #[must_use]
    pub fn with_local_addr(mut self, local_addr: Option<SocketAddr>) -> Self {
        self.local_addr = local_addr;
        self
    }

    /// Wraps an already-bound Tokio [`UdpSocket`] (e.g. configured with
    /// `SO_BINDTODEVICE`, VRF options, or a specific local port), connects it
    /// to `target`, and returns an already-open [`UdpClient`].
    pub async fn from_socket(
        socket: UdpSocket,
        target: SocketAddr,
    ) -> Result<Self, TransportError> {
        configure_socket_buffers(&socket);
        socket.connect(target).await.map_err(TransportError::io)?;
        let local_addr = socket.local_addr().ok();
        Ok(Self {
            host: target.ip().to_string(),
            port: target.port(),
            local_addr,
            socket: Mutex::new(Some(Arc::new(socket))),
            open_lock: tokio::sync::Mutex::new(()),
            recv_buf: tokio::sync::Mutex::new(Vec::new()),
        })
    }

    /// Wraps an already-bound [`std::net::UdpSocket`], marks it non-blocking,
    /// connects it to `target`, and returns an already-open [`UdpClient`].
    pub async fn from_std_socket(
        socket: std::net::UdpSocket,
        target: SocketAddr,
    ) -> Result<Self, TransportError> {
        socket.set_nonblocking(true).map_err(TransportError::io)?;
        let tokio_socket = UdpSocket::from_std(socket).map_err(TransportError::io)?;
        Self::from_socket(tokio_socket, target).await
    }

    /// The bound local address, once open.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.socket
            .lock_unpoisoned()
            .as_ref()
            .and_then(|socket| socket.local_addr().ok())
    }

    fn with_socket<T>(&self, f: impl FnOnce(&Arc<UdpSocket>) -> T) -> Result<T, TransportError> {
        let guard = self.socket.lock_unpoisoned();
        match guard.as_ref() {
            Some(socket) => Ok(f(socket)),
            None => Err(TransportError::io(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "UDP client is not open",
            ))),
        }
    }

    /// Sends `data` directly without boxing or cloning.
    pub(crate) async fn send_slice(&self, data: &[u8]) -> Result<(), TransportError> {
        let socket = self.with_socket(Arc::clone)?;
        socket.send(data).await.map_err(TransportError::io)?;
        Ok(())
    }

    /// Receives a datagram into the reusable scratch buffer and invokes `f`
    /// with the borrowed `&[u8]` slice directly (zero per-packet heap allocation).
    pub(crate) async fn receive_datagram_with<F, R>(
        &self,
        timeout: Duration,
        f: F,
    ) -> Result<R, TransportError>
    where
        F: FnOnce(&[u8]) -> R,
    {
        let socket = self.with_socket(Arc::clone)?;
        let mut buf = self.recv_buf.lock().await;
        if buf.len() < MAX_DATAGRAM_SIZE {
            buf.resize(MAX_DATAGRAM_SIZE, 0);
        }
        let n = match tokio::time::timeout(timeout, socket.recv(&mut buf)).await {
            Err(_elapsed) => return Err(TransportError::Timeout),
            Ok(Err(e)) => return Err(TransportError::io(e)),
            Ok(Ok(n)) => n,
        };
        Ok(f(&buf[..n]))
    }

    /// Receives a datagram into the reusable scratch buffer (avoiding a
    /// 64 KiB zero-fill per packet) and returns an exact-sized `Vec<u8>`.
    pub(crate) async fn receive_datagram(
        &self,
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.receive_datagram_with(timeout, <[u8]>::to_vec).await
    }
}

impl UdpTransport for UdpClient {
    fn open(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
        Box::pin(async move {
            {
                let guard = self.socket.lock_unpoisoned();
                if guard.is_some() {
                    return Ok(());
                }
            }
            let _open_guard = self.open_lock.lock().await;
            {
                let guard = self.socket.lock_unpoisoned();
                if guard.is_some() {
                    return Ok(());
                }
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((self.host.as_str(), self.port))
                .await
                .map_err(TransportError::io)?
                .collect();
            if addrs.is_empty() {
                return Err(TransportError::io(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("Unable to resolve UDP target {}:{}", self.host, self.port),
                )));
            }

            let mut last_error: Option<TransportError> = None;
            let mut connected_socket: Option<UdpSocket> = None;
            for addr in addrs {
                let bind_addr = match self.local_addr {
                    Some(local) => {
                        if local.is_ipv4() != addr.is_ipv4() {
                            last_error.get_or_insert_with(|| {
                                TransportError::io(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    format!("Local bind address {local} does not match target family {addr}"),
                                ))
                            });
                            continue;
                        }
                        local
                    }
                    None => match addr {
                        SocketAddr::V4(_) => {
                            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                        }
                        SocketAddr::V6(_) => {
                            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
                        }
                    },
                };

                let socket = match UdpSocket::bind(bind_addr).await {
                    Ok(socket) => socket,
                    Err(e) => {
                        last_error = Some(TransportError::io(e));
                        continue;
                    }
                };
                configure_socket_buffers(&socket);
                if let Err(e) = socket.connect(addr).await {
                    last_error = Some(TransportError::io(e));
                    continue;
                }
                connected_socket = Some(socket);
                break;
            }

            let socket = connected_socket.ok_or_else(|| {
                last_error.unwrap_or_else(|| {
                    TransportError::io(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        format!(
                            "Unable to connect UDP socket to {}:{}",
                            self.host, self.port
                        ),
                    ))
                })
            })?;

            *self.socket.lock_unpoisoned() = Some(Arc::new(socket));
            Ok(())
        })
    }

    fn close(&self) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
        Box::pin(async move {
            let _open_guard = self.open_lock.lock().await;
            *self.socket.lock_unpoisoned() = None;
            Ok(())
        })
    }

    fn send(
        &self,
        data: &[u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + '_>> {
        let data = data.to_vec();
        Box::pin(async move { self.send_slice(&data).await })
    }

    fn receive(
        &self,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + '_>> {
        Box::pin(async move { self.receive_datagram(timeout).await })
    }
}

/// One inbound datagram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedDatagram {
    /// The datagram payload.
    pub data: Vec<u8>,
    /// The sending peer address.
    pub source_address: SocketAddr,
}

/// Bound UDP server for inbound receive and reply flows.
///
/// A background task pumps the socket into a bounded mpsc channel. Datagrams
/// arriving while the queue is full are dropped and counted (`dropped`), with
/// a rate-limited warning (at most one per `DROP_LOG_INTERVAL`, gated by the
/// injected `Clock`). The `shutdown` watch signal stops the task; once it
/// exits, the channel closes and pending `receive()` calls return `None`.
pub struct UdpServer {
    socket: Arc<UdpSocket>,
    rx: tokio::sync::Mutex<mpsc::Receiver<ReceivedDatagram>>,
    dropped: Arc<AtomicU64>,
    shutdown: tokio::sync::watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

const DROP_LOG_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_QUEUE_CAPACITY: usize = 1024;

impl UdpServer {
    /// Binds the UDP server socket on `host:port` (port 0 = ephemeral).
    pub async fn bind(host: &str, port: u16) -> Result<Self, TransportError> {
        Self::bind_with(host, port, DEFAULT_QUEUE_CAPACITY, Arc::new(SystemClock)).await
    }

    /// Binds with an explicit queue capacity and clock (test seam).
    pub async fn bind_with(
        host: &str,
        port: u16,
        queue_capacity: usize,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TransportError> {
        if queue_capacity < 1 {
            return Err(TransportError::io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "queue_capacity must be at least 1",
            )));
        }
        let socket = UdpSocket::bind((host, port))
            .await
            .map_err(TransportError::io)?;
        configure_socket_buffers(&socket);
        let socket = Arc::new(socket);
        let (tx, rx) = mpsc::channel(queue_capacity);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let dropped = Arc::new(AtomicU64::new(0));
        let task_socket = Arc::clone(&socket);
        let task_clock = Arc::clone(&clock);
        let task_dropped = Arc::clone(&dropped);
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DATAGRAM_SIZE];
            let mut last_drop_warning: Option<Duration> = None;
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
                        let (n, source_address) = match recv {
                            Ok(result) => result,
                            Err(e) if is_transient_udp_error(&e) => continue,
                            Err(_) => break,
                        };
                        let datagram = ReceivedDatagram {
                            data: buf[..n].to_vec(),
                            source_address,
                        };
                        if tx.try_send(datagram).is_err() {
                            // Overflow: drop + count, rate-limited warning.
                            task_dropped.fetch_add(1, Ordering::Relaxed);
                            let now = task_clock.monotonic();
                            if last_drop_warning
                                .is_none_or(|l| now.saturating_sub(l) >= DROP_LOG_INTERVAL)
                            {
                                last_drop_warning = Some(now);
                                crate::log::warn!(
                                    "UDP receive queue is full (capacity {queue_capacity}); dropping inbound datagrams"
                                );
                            }
                        }
                    }
                }
            }
        });
        Ok(Self {
            socket,
            rx: tokio::sync::Mutex::new(rx),
            dropped,
            shutdown: shutdown_tx,
            task: Some(task),
        })
    }

    /// Number of inbound datagrams dropped because the queue was full.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// The bound local address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.socket
            .local_addr()
            .expect("UdpServer socket has a local address")
    }

    /// Sends a datagram to a specific remote peer.
    pub async fn sendto(&self, data: &[u8], addr: SocketAddr) -> Result<(), TransportError> {
        self.socket
            .send_to(data, addr)
            .await
            .map_err(TransportError::io)?;
        Ok(())
    }

    /// Waits for the next inbound datagram; `None` once the channel closes
    /// (server dropped or the pump task exited).
    pub async fn receive(&self) -> Option<ReceivedDatagram> {
        self.rx.lock().await.recv().await
    }

    /// Gracefully stops the receive pump task and awaits its completion.
    pub async fn close(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for UdpServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::SystemClock;

    #[tokio::test]
    async fn udp_client_open_send_receive_close_roundtrip() {
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let client = Arc::new(UdpClient::new("127.0.0.1".to_string(), server_addr.port()));
        assert_eq!(client.local_addr(), None);
        client.open().await.unwrap();
        assert!(client.local_addr().is_some());

        let client_socket = client.socket.lock().unwrap().clone().unwrap();
        let client_addr = client_socket.local_addr().unwrap();
        let mut buf = [0u8; 16];
        let sender = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client.send(b"ping").await.unwrap();
            }
        });
        let (n, from) = server_socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(from, client_addr);
        server_socket.send_to(b"pong", from).await.unwrap();
        sender.await.unwrap();
        let reply = client.receive(Duration::from_secs(1)).await.unwrap();
        assert_eq!(reply, b"pong");

        client.close().await.unwrap();
        assert_eq!(client.local_addr(), None);
        assert!(matches!(
            client.send(b"x").await,
            Err(TransportError::Io(_))
        ));
    }

    #[tokio::test]
    async fn udp_client_and_server_ipv6_loopback_roundtrip() {
        let Ok(server) = UdpServer::bind("::1", 0).await else {
            return; // IPv6 loopback disabled in kernel
        };
        let server_addr = server.local_addr();
        assert!(server_addr.is_ipv6());

        let client = UdpClient::new("::1".to_string(), server_addr.port());
        client.open().await.unwrap();
        assert!(client.local_addr().expect("local addr").is_ipv6());

        client.send(b"ping6").await.unwrap();
        let datagram = tokio::time::timeout(Duration::from_secs(1), server.receive())
            .await
            .unwrap()
            .expect("server open");
        assert_eq!(datagram.data, b"ping6");
        assert!(datagram.source_address.is_ipv6());

        server
            .sendto(b"pong6", datagram.source_address)
            .await
            .unwrap();
        let reply = client.receive(Duration::from_secs(1)).await.unwrap();
        assert_eq!(reply, b"pong6");
    }

    #[tokio::test]
    async fn udp_client_concurrent_open_is_serialized() {
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server_socket.local_addr().unwrap().port();
        let client = Arc::new(UdpClient::new("127.0.0.1".to_string(), port));

        let mut handles = Vec::new();
        for _ in 0..16 {
            let c = Arc::clone(&client);
            handles.push(tokio::spawn(async move { c.open().await }));
        }
        for h in handles {
            h.await.unwrap().unwrap();
        }
        assert!(client.local_addr().is_some());
    }

    #[tokio::test]
    async fn udp_client_receive_times_out() {
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpClient::new(
            "127.0.0.1".to_string(),
            server_socket.local_addr().unwrap().port(),
        );
        client.open().await.unwrap();
        let err = client.receive(Duration::from_millis(30)).await.unwrap_err();
        assert!(matches!(err, TransportError::Timeout));
    }

    #[tokio::test]
    async fn udp_server_receive_and_sendto_roundtrip() {
        let server = UdpServer::bind("127.0.0.1", 0).await.unwrap();
        let server_addr = server.local_addr();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(b"hello", server_addr).await.unwrap();
        let datagram = tokio::time::timeout(Duration::from_secs(1), server.receive())
            .await
            .unwrap()
            .expect("server open");
        assert_eq!(datagram.data, b"hello");
        server
            .sendto(b"reply", datagram.source_address)
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"reply");
    }

    #[tokio::test]
    async fn udp_server_drops_and_counts_when_queue_full() {
        let server = UdpServer::bind_with("127.0.0.1", 0, 1, Arc::new(SystemClock))
            .await
            .unwrap();
        let addr = server.local_addr();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..5u8 {
            peer.send_to(&[i], addr).await.unwrap();
        }
        for _ in 0..100 {
            if server.dropped() >= 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(server.dropped() >= 4, "dropped = {}", server.dropped());
    }

    #[tokio::test]
    async fn udp_client_from_socket_and_from_std_socket_roundtrip() {
        let server = UdpServer::bind("127.0.0.1", 0).await.unwrap();
        let server_addr = server.local_addr();

        let prebound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let prebound_addr = prebound.local_addr().unwrap();
        let client = UdpClient::from_socket(prebound, server_addr).await.unwrap();
        assert_eq!(client.local_addr(), Some(prebound_addr));
        // open() is an idempotent no-op on an already-open client.
        client.open().await.unwrap();
        assert_eq!(client.local_addr(), Some(prebound_addr));

        client.send(b"from-tokio").await.unwrap();
        let pkt = server.receive().await.unwrap();
        assert_eq!(pkt.data, b"from-tokio");
        assert_eq!(pkt.source_address, prebound_addr);
        server
            .sendto(b"ack-tokio", pkt.source_address)
            .await
            .unwrap();
        assert_eq!(
            client.receive(Duration::from_secs(1)).await.unwrap(),
            b"ack-tokio"
        );

        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let std_addr = std_sock.local_addr().unwrap();
        let client2 = UdpClient::from_std_socket(std_sock, server_addr)
            .await
            .unwrap();
        assert_eq!(client2.local_addr(), Some(std_addr));
        client2.send(b"from-std").await.unwrap();
        let pkt2 = server.receive().await.unwrap();
        assert_eq!(pkt2.data, b"from-std");
        assert_eq!(pkt2.source_address, std_addr);
        server
            .sendto(b"ack-std", pkt2.source_address)
            .await
            .unwrap();
        assert_eq!(
            client2.receive(Duration::from_secs(1)).await.unwrap(),
            b"ack-std"
        );

        server.close().await;
    }

    #[test]
    fn system_clock_and_rng_are_injectable() {
        let clock = SystemClock;
        let _mono = clock.monotonic();
        let _unix = clock.unix();
        let rng = crate::time::SystemRng;
        let mut buf = [0u8; 8];
        crate::time::Rng::fill_bytes(&rng, &mut buf);
        assert_ne!(buf, [0u8; 8]);
    }
}
