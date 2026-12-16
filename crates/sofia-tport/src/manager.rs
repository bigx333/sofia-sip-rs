//! Unified transport manager and incoming-message event stream.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use sofia_msg::{MessageParser, RawMessage};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::config::TportConfig;
use crate::error::{Result, TportError};
use crate::tcp::TcpTransport;
use crate::tls::TlsTransport;
use crate::types::TransportStats;
use crate::udp::UdpTransport;
use crate::ws::WsTransport;
use crate::{TpName, TransportProtocol};

/// Identifier assigned to a transport bound in a [`TportManager`].
pub type TransportId = u64;

/// A complete message received by a managed transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingMessage {
    /// Manager-assigned transport identifier.
    pub transport_id: TransportId,
    /// Protocol over which the message arrived.
    pub protocol: TransportProtocol,
    /// Local socket address that received the message.
    pub local_addr: SocketAddr,
    /// Peer socket address that sent the message.
    pub remote_addr: SocketAddr,
    /// Parsed SIP/HTTP message.
    pub message: RawMessage,
}

#[derive(Clone)]
enum BoundTransport {
    Udp(UdpTransport),
    Tcp(TcpTransport),
    Tls(TlsTransport),
    Ws(WsTransport),
}

impl BoundTransport {
    fn protocol(&self) -> TransportProtocol {
        match self {
            Self::Udp(_) => TransportProtocol::Udp,
            Self::Tcp(_) => TransportProtocol::Tcp,
            Self::Tls(_) => TransportProtocol::Tls,
            Self::Ws(transport) => transport.protocol(),
        }
    }

    fn local_addr(&self) -> SocketAddr {
        match self {
            Self::Udp(transport) => transport.local_addr(),
            Self::Tcp(transport) => transport.local_addr(),
            Self::Tls(transport) => transport.local_addr(),
            Self::Ws(transport) => transport.local_addr(),
        }
    }

    fn stats(&self) -> TransportStats {
        match self {
            Self::Udp(transport) => transport.stats(),
            Self::Tcp(transport) => transport.stats(),
            Self::Tls(transport) => transport.stats(),
            Self::Ws(transport) => transport.stats(),
        }
    }

    async fn shutdown(&self) {
        match self {
            Self::Udp(transport) => transport.shutdown().await,
            Self::Tcp(transport) => transport.shutdown().await,
            Self::Tls(transport) => transport.shutdown().await,
            Self::Ws(transport) => transport.shutdown().await,
        }
    }
}

struct ManagedTransport {
    transport: BoundTransport,
    ident: Option<String>,
    forwarder: JoinHandle<()>,
}

struct ManagerInner {
    config: TportConfig,
    transports: RwLock<HashMap<TransportId, ManagedTransport>>,
    /// Sender template cloned per forwarding task. Shutdown takes it so the
    /// incoming channel closes once every forwarder has stopped, terminating
    /// pending `recv()` calls with `None` without ever locking the receiver.
    incoming_tx: Mutex<Option<mpsc::Sender<IncomingMessage>>>,
    incoming_rx: Mutex<mpsc::Receiver<IncomingMessage>>,
    next_transport_id: AtomicU64,
    closed: AtomicBool,
}

/// Unified asynchronous transport manager.
///
/// The manager binds independent UDP, TCP, TLS, WebSocket, and secure
/// WebSocket primary transports, forwards all complete incoming messages to a
/// single bounded Tokio channel, selects outbound transports by `TpName`, and
/// owns graceful shutdown of the complete set.
#[derive(Clone)]
pub struct TportManager {
    inner: Arc<ManagerInner>,
}

impl TportManager {
    /// Creates a manager with the supplied shared configuration.
    #[must_use]
    pub fn new(config: TportConfig) -> Self {
        let (incoming_tx, incoming_rx) = mpsc::channel(config.channel_capacity.max(1));
        Self {
            inner: Arc::new(ManagerInner {
                config,
                transports: RwLock::new(HashMap::new()),
                incoming_tx: Mutex::new(Some(incoming_tx)),
                incoming_rx: Mutex::new(incoming_rx),
                next_transport_id: AtomicU64::new(1),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// Creates a manager using [`TportConfig::default`].
    #[must_use]
    pub fn default_config() -> Self {
        Self::new(TportConfig::default())
    }

    /// Binds a primary transport described by `name`.
    ///
    /// A missing or wildcard bind port means an ephemeral port. The returned
    /// handle carries the actual bound local address.
    pub async fn bind(&self, name: &TpName) -> Result<TransportHandle> {
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(TportError::Closed);
        }
        let bind_addr = resolve_bind_addr(name).await?;
        let transport = match name.protocol {
            TransportProtocol::Udp => {
                BoundTransport::Udp(UdpTransport::bind(bind_addr, self.inner.config.clone()).await?)
            }
            TransportProtocol::Tcp => {
                BoundTransport::Tcp(TcpTransport::bind(bind_addr, self.inner.config.clone()).await?)
            }
            TransportProtocol::Tls => {
                BoundTransport::Tls(TlsTransport::bind(bind_addr, self.inner.config.clone()).await?)
            }
            TransportProtocol::Ws | TransportProtocol::Wss => BoundTransport::Ws(
                WsTransport::bind_with_protocol(
                    bind_addr,
                    name.protocol,
                    self.inner.config.clone(),
                )
                .await?,
            ),
        };

        let id = self.inner.next_transport_id.fetch_add(1, Ordering::Relaxed);
        let incoming_tx = self
            .inner
            .incoming_tx
            .lock()
            .await
            .clone()
            .ok_or(TportError::Closed)?;
        let forwarder = spawn_forwarder(
            id,
            transport.clone(),
            incoming_tx,
            self.inner.config.clone(),
        );
        let local_addr = transport.local_addr();
        let protocol = transport.protocol();
        let managed = ManagedTransport {
            transport: transport.clone(),
            ident: name.ident.clone(),
            forwarder,
        };
        {
            let mut transports = self.inner.transports.write().await;
            // Shutdown sets `closed` before draining the registry under this
            // same write lock, so exactly one of the two owns a raced bind:
            // either the insert lands before the drain and shutdown tears the
            // transport down, or `closed` is already visible here and the
            // bind cleans up after itself.
            if self.inner.closed.load(Ordering::SeqCst) {
                drop(transports);
                managed.forwarder.abort();
                managed.transport.shutdown().await;
                return Err(TportError::Closed);
            }
            transports.insert(id, managed);
        }
        debug!(transport_id = id, %protocol, %local_addr, "bound managed transport");

        Ok(TransportHandle {
            id,
            protocol,
            local_addr,
            ident: name.ident.clone(),
            transport,
        })
    }

    /// Receives the next complete incoming message from any managed
    /// transport.
    pub async fn recv(&self) -> Option<IncomingMessage> {
        self.inner.incoming_rx.lock().await.recv().await
    }

    /// Sends bytes toward `target` using a bound transport with the matching
    /// protocol. When `target.ident` is present, only a primary transport with
    /// the same connectivity-domain identifier is selected.
    pub async fn send(&self, target: &TpName, bytes: impl AsRef<[u8]>) -> Result<()> {
        let managed = {
            let transports = self.inner.transports.read().await;
            transports
                .values()
                .find(|managed| {
                    managed.transport.protocol() == target.protocol
                        && target
                            .ident
                            .as_ref()
                            .map_or(true, |ident| managed.ident.as_ref() == Some(ident))
                })
                .map(|managed| managed.transport.clone())
        };
        let Some(transport) = managed else {
            return Err(TportError::UnsupportedProtocol(format!(
                "no bound {} transport",
                target.protocol
            )));
        };
        send_using_transport(&transport, target, bytes.as_ref()).await
    }

    /// Returns handles for all currently bound transports.
    pub async fn handles(&self) -> Vec<TransportHandle> {
        self.inner
            .transports
            .read()
            .await
            .iter()
            .map(|(id, managed)| TransportHandle {
                id: *id,
                protocol: managed.transport.protocol(),
                local_addr: managed.transport.local_addr(),
                ident: managed.ident.clone(),
                transport: managed.transport.clone(),
            })
            .collect()
    }

    /// Returns a statistics snapshot for one managed transport.
    pub async fn transport_stats(&self, id: TransportId) -> Option<TransportStats> {
        self.inner
            .transports
            .read()
            .await
            .get(&id)
            .map(|managed| managed.transport.stats())
    }

    /// Returns aggregate statistics over all currently bound transports.
    pub async fn stats(&self) -> TransportStats {
        let mut aggregate = TransportStats::default();
        for managed in self.inner.transports.read().await.values() {
            aggregate.add(&managed.transport.stats());
        }
        aggregate
    }

    /// Number of currently bound primary transports.
    pub async fn transport_count(&self) -> usize {
        self.inner.transports.read().await.len()
    }

    /// Gracefully closes every listener and connection and stops forwarding
    /// tasks. Messages already received remain available to [`TportManager::recv`],
    /// which returns `None` once they are drained.
    pub async fn shutdown(&self) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let managed: Vec<ManagedTransport> = {
            let mut transports = self.inner.transports.write().await;
            transports.drain().map(|(_, managed)| managed).collect()
        };
        // Dropping the template sender first means the channel closes as
        // soon as the aborted forwarders release their clones, without
        // shutdown ever waiting on a pending `recv()` caller.
        self.inner.incoming_tx.lock().await.take();
        for managed in managed {
            managed.forwarder.abort();
            managed.transport.shutdown().await;
        }
        debug!("transport manager shut down");
    }

    /// Returns true after shutdown.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }
}

/// Handle for a transport bound in a [`TportManager`].
///
/// Handles are cloneable and can send directly through their primary
/// transport. Connection-oriented transports retain the connection pooling
/// behavior described by the protocol-specific transport types.
#[derive(Clone)]
pub struct TransportHandle {
    id: TransportId,
    protocol: TransportProtocol,
    local_addr: SocketAddr,
    ident: Option<String>,
    transport: BoundTransport,
}

impl TransportHandle {
    /// Manager-assigned transport identifier.
    #[must_use]
    pub fn id(&self) -> TransportId {
        self.id
    }

    /// Transport protocol.
    #[must_use]
    pub fn protocol(&self) -> TransportProtocol {
        self.protocol
    }

    /// Actual local socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Optional connectivity-domain identifier from the bind name.
    #[must_use]
    pub fn ident(&self) -> Option<&str> {
        self.ident.as_deref()
    }

    /// Sends bytes through this transport to `target`.
    pub async fn send(&self, target: &TpName, bytes: impl AsRef<[u8]>) -> Result<()> {
        if target.protocol != self.protocol {
            return Err(TportError::UnsupportedProtocol(format!(
                "handle is {}, target is {}",
                self.protocol, target.protocol
            )));
        }
        send_using_transport(&self.transport, target, bytes.as_ref()).await
    }

    /// Returns this transport's current statistics.
    #[must_use]
    pub fn stats(&self) -> TransportStats {
        self.transport.stats()
    }
}

async fn send_using_transport(
    transport: &BoundTransport,
    target: &TpName,
    bytes: &[u8],
) -> Result<()> {
    let target_addr = resolve_target_addr(target).await?;
    match transport {
        BoundTransport::Udp(udp) => udp.send_to(target_addr, bytes).await,
        BoundTransport::Tcp(tcp) => tcp.send_to(target_addr, bytes).await,
        BoundTransport::Tls(tls) => {
            tls.send_to(target_addr, target.resolution_host(), bytes)
                .await
        }
        BoundTransport::Ws(ws) => {
            ws.send_to(target_addr, Some(target.resolution_host()), bytes)
                .await
        }
    }
}

fn spawn_forwarder(
    id: TransportId,
    transport: BoundTransport,
    incoming_tx: mpsc::Sender<IncomingMessage>,
    config: TportConfig,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        match transport {
            BoundTransport::Udp(transport) => loop {
                let Some(datagram) = transport.recv().await else {
                    break;
                };
                match MessageParser::parse_datagram(config.framing.protocol_mode(), &datagram.data)
                {
                    Ok(message) => {
                        let incoming = IncomingMessage {
                            transport_id: id,
                            protocol: TransportProtocol::Udp,
                            local_addr: datagram.local_addr,
                            remote_addr: datagram.remote_addr,
                            message,
                        };
                        if incoming_tx.send(incoming).await.is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        warn!(transport_id = id, remote = %datagram.remote_addr, %error, "discarding malformed UDP message");
                    }
                }
            },
            BoundTransport::Tcp(transport) => loop {
                let Some(message) = transport.recv().await else {
                    break;
                };
                if incoming_tx
                    .send(IncomingMessage {
                        transport_id: id,
                        protocol: message.protocol,
                        local_addr: message.local_addr,
                        remote_addr: message.remote_addr,
                        message: message.message,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            },
            BoundTransport::Tls(transport) => loop {
                let Some(message) = transport.recv().await else {
                    break;
                };
                if incoming_tx
                    .send(IncomingMessage {
                        transport_id: id,
                        protocol: message.protocol,
                        local_addr: message.local_addr,
                        remote_addr: message.remote_addr,
                        message: message.message,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            },
            BoundTransport::Ws(transport) => loop {
                let Some(message) = transport.recv().await else {
                    break;
                };
                if incoming_tx
                    .send(IncomingMessage {
                        transport_id: id,
                        protocol: message.protocol,
                        local_addr: message.local_addr,
                        remote_addr: message.remote_addr,
                        message: message.message,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            },
        }
        trace!(transport_id = id, "transport forwarder stopped");
    })
}

async fn resolve_bind_addr(name: &TpName) -> Result<SocketAddr> {
    let host = name.resolution_host();
    if host.is_empty() || host == "*" || host == "0" || host.eq_ignore_ascii_case("0.0.0.0") {
        return Ok(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            name.port.unwrap_or(0),
        ));
    }
    if host == "::" {
        return Ok(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            name.port.unwrap_or(0),
        ));
    }
    resolve_host_port(host, name.port.unwrap_or(0)).await
}

async fn resolve_target_addr(name: &TpName) -> Result<SocketAddr> {
    let host = name.resolution_host();
    if host.is_empty() || host == "*" {
        return Err(TportError::MissingHost);
    }
    resolve_host_port(host, name.port_or_default()).await
}

async fn resolve_host_port(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addresses = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| TportError::Resolution {
            host: host.to_owned(),
            port,
            reason: error.to_string(),
        })?;
    addresses.next().ok_or_else(|| TportError::Resolution {
        host: host.to_owned(),
        port,
        reason: "no addresses returned".to_owned(),
    })
}
