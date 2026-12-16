//! Asynchronous TLS-over-TCP transport using rustls.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use rustls::pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use tracing::{debug, trace, warn};

use crate::config::TportConfig;
use crate::error::{Result, TportError};
use crate::stream::{
    close_all_connections, register_stream_connection, spawn_connection_maintenance,
    write_stream_message, BoxRead, BoxWrite, Connections, StreamConnection, StreamReaderContext,
};
use crate::types::{StatsInner, TransportMessage, TransportStats};
use crate::TransportProtocol;

struct TlsTransportInner {
    local_addr: SocketAddr,
    config: TportConfig,
    connections: Connections,
    /// Sender template cloned per connection. Shutdown takes it so the event
    /// channel closes once every connection reader task has stopped, which
    /// terminates pending `recv()` calls with `None`.
    event_tx: Mutex<Option<mpsc::Sender<TransportMessage>>>,
    event_rx: Mutex<mpsc::Receiver<TransportMessage>>,
    stats: Arc<StatsInner>,
    closed: AtomicBool,
    /// Broadcast to in-flight handshake tasks so shutdown cancels them even
    /// when the peer never finishes the TLS handshake.
    shutdown_tx: watch::Sender<bool>,
    accept_task: Mutex<Option<JoinHandle<()>>>,
    maintenance_task: Mutex<Option<JoinHandle<()>>>,
}

/// Async TLS-over-TCP transport.
///
/// Listeners use [`TportConfig::tls_server_config`]; outbound connections use
/// [`TportConfig::tls_client_config`]. rustls performs certificate
/// verification, protocol-version negotiation, cipher selection, SNI, and
/// ALPN according to those standard configurations. Once established, TLS
/// connections share the TCP transport's streaming `MessageParser` framing,
/// connection reuse, idle cleanup, and RFC 5626 whitespace keepalive logic.
#[derive(Clone)]
pub struct TlsTransport {
    inner: Arc<TlsTransportInner>,
}

impl std::fmt::Debug for TlsTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TlsTransport")
            .field("local_addr", &self.inner.local_addr)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl TlsTransport {
    /// Binds a TLS listener. `config.tls_server_config` is required.
    pub async fn bind(local_addr: SocketAddr, config: TportConfig) -> Result<Self> {
        if config.tls_server_config.is_none() {
            return Err(TportError::MissingTlsConfig { side: "server" });
        }
        let listener = TcpListener::bind(local_addr).await?;
        let local_addr = listener.local_addr()?;
        let inner = new_inner(local_addr, config);
        // The accept task owns the listener outright: aborting it during
        // shutdown or transport drop releases the port.
        let accept_task = spawn_accept_loop(listener, &inner);
        *inner.accept_task.lock().await = Some(accept_task);
        start_maintenance(&inner).await;
        Ok(Self { inner })
    }

    /// Creates a client-only TLS transport connected to `target`.
    ///
    /// `server_name` is sent as SNI and is the name rustls verifies in the
    /// peer certificate. IP address strings are accepted by rustls as IP
    /// subject-alternative names.
    pub async fn connect(
        target: SocketAddr,
        server_name: impl AsRef<str>,
        config: TportConfig,
    ) -> Result<Self> {
        if config.tls_client_config.is_none() {
            return Err(TportError::MissingTlsConfig { side: "client" });
        }
        let server_name = server_name.as_ref().to_owned();
        let probe = TcpStream::connect(target).await?;
        let local_addr = probe.local_addr()?;
        let inner = new_inner(local_addr, config);
        complete_client_tls_connection(&inner, probe, target, &server_name).await?;
        start_maintenance(&inner).await;
        Ok(Self { inner })
    }

    /// Returns the listener or initial client socket's local address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Sends bytes to `target`, reusing a pooled connection when available.
    /// `server_name` is used for SNI and certificate verification if a new
    /// connection must be established.
    pub async fn send_to(
        &self,
        target: SocketAddr,
        server_name: impl AsRef<str>,
        bytes: impl AsRef<[u8]>,
    ) -> Result<()> {
        if self.inner.closed.load(Ordering::SeqCst) {
            self.inner.stats.record_send_error();
            return Err(TportError::Closed);
        }
        let bytes = bytes.as_ref();

        let connection = self.get_or_connect(target, server_name.as_ref()).await?;
        match write_stream_message(&connection, bytes, &self.inner.stats).await {
            Ok(()) => {
                trace!(%target, bytes = bytes.len(), "sent TLS stream message");
                Ok(())
            }
            Err(error) => {
                self.inner.stats.record_send_error();
                crate::stream::close_connection_entry(&self.inner.connections, target, &connection)
                    .await;
                Err(error.into())
            }
        }
    }

    /// Sends bytes using the target IP address as the TLS server name.
    ///
    /// This is appropriate for loopback tests whose certificate contains an
    /// IP subject-alternative name. Prefer [`TlsTransport::send_to`] with an
    /// explicit DNS name in production.
    pub async fn send_to_addr(&self, target: SocketAddr, bytes: impl AsRef<[u8]>) -> Result<()> {
        let server_name = target.ip().to_string();
        self.send_to(target, server_name, bytes).await
    }

    /// Receives the next complete SIP/HTTP message from any TLS connection.
    pub async fn recv(&self) -> Option<TransportMessage> {
        self.inner.event_rx.lock().await.recv().await
    }

    /// Returns a snapshot of transport statistics.
    #[must_use]
    pub fn stats(&self) -> TransportStats {
        self.inner.stats.snapshot()
    }

    /// Number of currently pooled TLS connections.
    pub async fn connection_count(&self) -> usize {
        self.inner.connections.lock().await.len()
    }

    /// Returns true if a connection is currently pooled for `target`.
    pub async fn has_connection(&self, target: SocketAddr) -> bool {
        self.inner.connections.lock().await.contains_key(&target)
    }

    /// Closes the listener and all pooled TLS connections. The listening
    /// port is released before this call returns.
    pub async fn shutdown(&self) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // Cancels in-flight accept-loop handshakes before tearing down the
        // tasks and the connection pool.
        let _ = self.inner.shutdown_tx.send(true);
        for task in [
            self.inner.accept_task.lock().await.take(),
            self.inner.maintenance_task.lock().await.take(),
        ]
        .into_iter()
        .flatten()
        {
            task.abort();
            // Awaiting the aborted accept task makes teardown deterministic:
            // its listener is dropped before shutdown returns.
            let _ = task.await;
        }
        self.inner.event_tx.lock().await.take();
        close_all_connections(&self.inner.connections).await;
        debug!(local = %self.inner.local_addr, "TLS transport shut down");
    }

    /// Returns true after shutdown.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    async fn get_or_connect(
        &self,
        target: SocketAddr,
        server_name: &str,
    ) -> Result<Arc<StreamConnection>> {
        if let Some(connection) = self.inner.connections.lock().await.get(&target).cloned() {
            return Ok(connection);
        }

        let stream = TcpStream::connect(target).await?;
        let guard = self.inner.connections.lock().await;
        if let Some(connection) = guard.get(&target).cloned() {
            drop(guard);
            return Ok(connection);
        }
        drop(guard);
        complete_client_tls_connection(&self.inner, stream, target, server_name).await
    }
}

impl Drop for TlsTransportInner {
    fn drop(&mut self) {
        // The accept and maintenance tasks hold only weak references to this
        // struct, so the last transport clone dropping reaches here: cancel
        // the tasks instead of leaking a bound listener.
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.accept_task.get_mut().as_ref() {
            task.abort();
        }
        if let Some(task) = self.maintenance_task.get_mut().as_ref() {
            task.abort();
        }
    }
}

fn new_inner(local_addr: SocketAddr, config: TportConfig) -> Arc<TlsTransportInner> {
    let (event_tx, event_rx) = mpsc::channel(config.channel_capacity.max(1));
    let (shutdown_tx, _) = watch::channel(false);
    Arc::new(TlsTransportInner {
        local_addr,
        connections: Arc::new(Mutex::new(Default::default())),
        event_tx: Mutex::new(Some(event_tx)),
        event_rx: Mutex::new(event_rx),
        stats: Arc::new(StatsInner::default()),
        closed: AtomicBool::new(false),
        shutdown_tx,
        accept_task: Mutex::new(None),
        maintenance_task: Mutex::new(None),
        config,
    })
}

async fn start_maintenance(inner: &Arc<TlsTransportInner>) {
    if let Some(task) = spawn_connection_maintenance(
        &inner.connections,
        inner.config.clone(),
        inner.stats.clone(),
    ) {
        *inner.maintenance_task.lock().await = Some(task);
    }
}

async fn register_tls_connection(
    inner: &Arc<TlsTransportInner>,
    stream: TlsStream<TcpStream>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
) -> Result<Arc<StreamConnection>> {
    if inner.closed.load(Ordering::SeqCst) {
        return Err(TportError::Closed);
    }
    let events = inner
        .event_tx
        .lock()
        .await
        .clone()
        .ok_or(TportError::Closed)?;
    let (reader, writer) = tokio::io::split(stream);
    let reader: BoxRead = Box::pin(reader);
    let writer: BoxWrite = Box::pin(writer);
    let context = StreamReaderContext::new(
        TransportProtocol::Tls,
        local_addr,
        remote_addr,
        &inner.config,
        events,
        inner.stats.clone(),
        &inner.connections,
    );
    let connection = register_stream_connection(&inner.connections, context, reader, writer).await;
    // A shutdown that interleaved with registration must not leak the
    // connection: close it explicitly if the transport is now closed.
    if inner.closed.load(Ordering::SeqCst) {
        crate::stream::close_connection_entry(&inner.connections, remote_addr, &connection).await;
        return Err(TportError::Closed);
    }
    Ok(connection)
}

async fn complete_client_tls_connection(
    inner: &Arc<TlsTransportInner>,
    tcp: TcpStream,
    remote_addr: SocketAddr,
    server_name: &str,
) -> Result<Arc<StreamConnection>> {
    tcp.set_nodelay(true)?;
    let local_addr = tcp.local_addr()?;
    let client_config = inner
        .config
        .tls_client_config
        .clone()
        .ok_or(TportError::MissingTlsConfig { side: "client" })?;
    let server_name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| TportError::InvalidServerName(server_name.to_owned()))?;
    let connector = TlsConnector::from(client_config);
    let stream = connector.connect(server_name, tcp).await?;
    register_tls_connection(inner, TlsStream::Client(stream), local_addr, remote_addr).await
}

async fn accept_tls_handshake(
    inner: &Arc<TlsTransportInner>,
    tcp: TcpStream,
) -> Result<(TlsStream<TcpStream>, SocketAddr)> {
    tcp.set_nodelay(true)?;
    let local_addr = tcp.local_addr()?;
    let server_config = inner
        .config
        .tls_server_config
        .clone()
        .ok_or(TportError::MissingTlsConfig { side: "server" })?;
    let acceptor = TlsAcceptor::from(server_config);
    let stream = acceptor.accept(tcp).await?;
    Ok((TlsStream::Server(stream), local_addr))
}

fn spawn_accept_loop(listener: TcpListener, inner: &Arc<TlsTransportInner>) -> JoinHandle<()> {
    let weak: Weak<TlsTransportInner> = Arc::downgrade(inner);
    tokio::spawn(async move {
        loop {
            // `accept` is awaited without holding a strong `inner` reference;
            // otherwise the task itself would keep the transport alive.
            let accepted = listener.accept().await;
            let Some(inner) = weak.upgrade() else {
                break;
            };
            // Subscribe before checking `closed`: the receiver then observes
            // any shutdown broadcast no matter how the two order.
            let mut shutdown_rx = inner.shutdown_tx.subscribe();
            if inner.closed.load(Ordering::SeqCst) {
                break;
            }
            match accepted {
                Ok((stream, remote_addr)) => {
                    trace!(%remote_addr, "accepted TCP connection for TLS handshake");
                    // The TLS handshake requires network round-trips. Run it
                    // in a per-connection task so a slow or stalled peer
                    // cannot block acceptance of later connections. Shutdown
                    // cancels the handshake through the watch channel, so a
                    // peer that never completes the handshake cannot keep
                    // its socket open past shutdown.
                    let inner = inner.clone();
                    tokio::spawn(async move {
                        // Only the network handshake is cancellable: once it
                        // completes, registration runs to completion outside
                        // the `select` so a connection inserted into the pool
                        // cannot be orphaned half-registered (the pool, not
                        // the task, then owns its cleanup).
                        let handshake = tokio::select! {
                            result = accept_tls_handshake(&inner, stream) => Some(result),
                            _ = shutdown_rx.changed() => None,
                        };
                        match handshake {
                            Some(Ok((tls_stream, local_addr))) => {
                                if let Err(error) = register_tls_connection(
                                    &inner,
                                    tls_stream,
                                    local_addr,
                                    remote_addr,
                                )
                                .await
                                {
                                    debug!(%remote_addr, %error, "TLS accept registration failed");
                                }
                            }
                            Some(Err(error)) => {
                                debug!(%remote_addr, %error, "TLS accept handshake failed");
                            }
                            None => {
                                trace!(%remote_addr, "TLS accept handshake cancelled by shutdown");
                            }
                        }
                    });
                }
                Err(error) => {
                    if !inner.closed.load(Ordering::SeqCst) {
                        warn!(%error, "TLS listener accept failed");
                    }
                    break;
                }
            }
        }
    })
}
