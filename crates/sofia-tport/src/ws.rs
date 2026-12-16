//! RFC 7118 WebSocket SIP transport.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use rustls::pki_types::ServerName;
use sofia_msg::MessageParser;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use tokio_tungstenite::tungstenite::client::ClientRequestBuilder;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse, Request as ServerRequest, Response as ServerResponse,
};
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{accept_hdr_async, client_async, WebSocketStream};
use tracing::{debug, trace, warn};

use crate::config::TportConfig;
use crate::error::{Result, TportError};
use crate::types::{StatsInner, TransportMessage, TransportStats};
use crate::TransportProtocol;

type WsSink = Pin<Box<dyn Sink<Message, Error = WsError> + Send + 'static>>;
type WsStream = Pin<Box<dyn Stream<Item = std::result::Result<Message, WsError>> + Send + 'static>>;
/// Pool key: peer address plus the authority the connection was upgraded
/// with. `None` marks an accepted connection, which any send may reuse: once
/// the RFC 7118 upgrade completes the connection is a symmetric pipe and the
/// virtual-host choice only concerned the peer reaching us. Outbound
/// connections are reused only for the authority their upgrade carried —
/// two virtual hosts can share one socket address, and sending the second
/// host's messages down the first host's upgrade misroutes them.
type WsKey = (SocketAddr, Option<String>);
type WsConnectionMap = HashMap<WsKey, Arc<WsConnection>>;
type WsConnections = Arc<Mutex<WsConnectionMap>>;

static NEXT_WS_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

struct WsConnection {
    id: u64,
    key: WsKey,
    sink: Arc<Mutex<WsSink>>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    last_activity: Arc<Mutex<Instant>>,
}

impl Drop for WsConnection {
    fn drop(&mut self) {
        // Dropping a pooled connection must not detach the reader task with
        // the socket still open: abort it so the stream is closed promptly.
        if let Some(task) = self.reader_task.get_mut().as_ref() {
            task.abort();
        }
    }
}

struct WsTransportInner {
    protocol: TransportProtocol,
    local_addr: SocketAddr,
    config: TportConfig,
    connections: WsConnections,
    /// Sender template cloned per connection. Shutdown takes it so the event
    /// channel closes once every connection reader task has stopped, which
    /// terminates pending `recv()` calls with `None`.
    event_tx: Mutex<Option<mpsc::Sender<TransportMessage>>>,
    event_rx: Mutex<mpsc::Receiver<TransportMessage>>,
    stats: Arc<StatsInner>,
    closed: AtomicBool,
    /// Broadcast to in-flight handshake tasks so shutdown cancels them even
    /// when the peer never finishes the handshake.
    shutdown_tx: watch::Sender<bool>,
    accept_task: Mutex<Option<JoinHandle<()>>>,
    maintenance_task: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Clone)]
struct WsReaderContext {
    protocol: TransportProtocol,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    key: WsKey,
    config: TportConfig,
    events: mpsc::Sender<TransportMessage>,
    stats: Arc<StatsInner>,
    connections: Weak<Mutex<WsConnectionMap>>,
    connection_id: u64,
}

/// Async WebSocket (`ws` or `wss`) SIP transport.
///
/// The server handshake requires and negotiates the RFC 7118
/// `Sec-WebSocket-Protocol: sip` subprotocol. Text and binary frames are
/// accepted, and each frame must carry exactly one complete SIP/HTTP message.
/// Text frames are emitted when the payload is valid UTF-8 (matching upstream
/// Sofia-SIP's text-frame sender); otherwise binary frames are used.
#[derive(Clone)]
pub struct WsTransport {
    inner: Arc<WsTransportInner>,
}

impl std::fmt::Debug for WsTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WsTransport")
            .field("protocol", &self.inner.protocol)
            .field("local_addr", &self.inner.local_addr)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl WsTransport {
    /// Binds a plaintext `ws` listener.
    pub async fn bind(local_addr: SocketAddr, config: TportConfig) -> Result<Self> {
        Self::bind_with_protocol(local_addr, TransportProtocol::Ws, config).await
    }

    /// Binds a secure `wss` listener. `config.tls_server_config` is required.
    pub async fn bind_secure(local_addr: SocketAddr, config: TportConfig) -> Result<Self> {
        Self::bind_with_protocol(local_addr, TransportProtocol::Wss, config).await
    }

    /// Binds a WebSocket listener for `protocol` (`ws` or `wss`).
    pub async fn bind_with_protocol(
        local_addr: SocketAddr,
        protocol: TransportProtocol,
        config: TportConfig,
    ) -> Result<Self> {
        validate_ws_protocol(protocol)?;
        if protocol == TransportProtocol::Wss && config.tls_server_config.is_none() {
            return Err(TportError::MissingTlsConfig { side: "server" });
        }
        let listener = TcpListener::bind(local_addr).await?;
        let local_addr = listener.local_addr()?;
        let inner = new_inner(local_addr, protocol, config);
        // The accept task owns the listener outright: aborting it during
        // shutdown or transport drop releases the port.
        let accept_task = spawn_accept_loop(listener, &inner);
        *inner.accept_task.lock().await = Some(accept_task);
        start_maintenance(&inner).await;
        Ok(Self { inner })
    }

    /// Creates a client-only plaintext `ws` transport connected to `target`.
    pub async fn connect(target: SocketAddr, config: TportConfig) -> Result<Self> {
        Self::connect_with_protocol(target, TransportProtocol::Ws, None, config).await
    }

    /// Creates a client-only secure `wss` transport connected to `target`.
    /// `server_name` is used for TLS SNI and certificate verification.
    pub async fn connect_secure(
        target: SocketAddr,
        server_name: impl AsRef<str>,
        config: TportConfig,
    ) -> Result<Self> {
        Self::connect_with_protocol(
            target,
            TransportProtocol::Wss,
            Some(server_name.as_ref()),
            config,
        )
        .await
    }

    /// Creates a client-only WebSocket transport for `protocol`.
    pub async fn connect_with_protocol(
        target: SocketAddr,
        protocol: TransportProtocol,
        server_name: Option<&str>,
        config: TportConfig,
    ) -> Result<Self> {
        validate_ws_protocol(protocol)?;
        if protocol == TransportProtocol::Wss && config.tls_client_config.is_none() {
            return Err(TportError::MissingTlsConfig { side: "client" });
        }
        let probe = TcpStream::connect(target).await?;
        let local_addr = probe.local_addr()?;
        let inner = new_inner(local_addr, protocol, config);
        establish_client_connection(&inner, probe, target, server_name).await?;
        start_maintenance(&inner).await;
        Ok(Self { inner })
    }

    /// Returns the listener or initial client socket's local address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Returns the WebSocket protocol implemented by this transport.
    #[must_use]
    pub fn protocol(&self) -> TransportProtocol {
        self.inner.protocol
    }

    /// Sends a complete message in one WebSocket frame, reusing a pooled
    /// connection or establishing a new one to `target`.
    ///
    /// `server_name` is required only when a new secure connection is created
    /// and the target IP is not the correct certificate name.
    pub async fn send_to(
        &self,
        target: SocketAddr,
        server_name: Option<&str>,
        bytes: impl AsRef<[u8]>,
    ) -> Result<()> {
        if self.inner.closed.load(Ordering::SeqCst) {
            self.inner.stats.record_send_error();
            return Err(TportError::Closed);
        }
        let bytes = bytes.as_ref();

        let connection = self.get_or_connect(target, server_name).await?;
        match write_ws_message(&connection, bytes, &self.inner.stats).await {
            Ok(()) => {
                trace!(%target, bytes = bytes.len(), protocol = %self.inner.protocol, "sent WebSocket message frame");
                Ok(())
            }
            Err(error) => {
                self.inner.stats.record_send_error();
                close_ws_connection(&self.inner.connections, &connection).await;
                Err(error)
            }
        }
    }

    /// Sends using the target IP as the TLS/WebSocket host name.
    pub async fn send_to_addr(&self, target: SocketAddr, bytes: impl AsRef<[u8]>) -> Result<()> {
        let server_name = target.ip().to_string();
        self.send_to(target, Some(&server_name), bytes).await
    }

    /// Receives the next complete SIP/HTTP message from any WebSocket
    /// connection.
    pub async fn recv(&self) -> Option<TransportMessage> {
        self.inner.event_rx.lock().await.recv().await
    }

    /// Returns a snapshot of transport statistics.
    #[must_use]
    pub fn stats(&self) -> TransportStats {
        self.inner.stats.snapshot()
    }

    /// Number of currently pooled WebSocket connections.
    pub async fn connection_count(&self) -> usize {
        self.inner.connections.lock().await.len()
    }

    /// Returns true if a connection is currently pooled for `target`.
    pub async fn has_connection(&self, target: SocketAddr) -> bool {
        self.inner
            .connections
            .lock()
            .await
            .keys()
            .any(|(address, _)| *address == target)
    }

    /// Closes the listener and all pooled WebSocket connections. The
    /// listening port is released before this call returns.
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
        close_all_ws_connections(&self.inner.connections).await;
        debug!(local = %self.inner.local_addr, protocol = %self.inner.protocol, "WebSocket transport shut down");
    }

    /// Returns true after shutdown.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    /// Picks the pooled connection a send may reuse, if any.
    ///
    /// A send naming a server reuses only a connection whose upgrade carried
    /// that authority: two virtual hosts can share one socket address, and
    /// the wrong upgrade misroutes the traffic. A send without a name does
    /// not care which upgrade the pipe came from — the RFC 7118 connection
    /// is symmetric either way — so any connection to the target qualifies;
    /// this matters in practice because redialing a DNS-named endpoint with
    /// the bare-IP fallback fails certificate verification when the
    /// certificate covers only the DNS name. Accepted connections (the
    /// `None` key) are symmetric pipes any send may reuse.
    fn pooled_connection(
        guard: &WsConnectionMap,
        target: SocketAddr,
        server_name: Option<&str>,
    ) -> Option<Arc<WsConnection>> {
        match server_name {
            Some(name) if !name.is_empty() => {
                let key = (target, Some(authority_key(target, server_name)));
                guard
                    .get(&key)
                    .or_else(|| guard.get(&(target, None)))
                    .cloned()
            }
            _ => guard
                .get(&(target, Some(authority_key(target, None))))
                .or_else(|| guard.get(&(target, None)))
                .cloned()
                .or_else(|| {
                    guard
                        .iter()
                        .find(|((address, _), _)| *address == target)
                        .map(|(_, connection)| connection.clone())
                }),
        }
    }

    async fn get_or_connect(
        &self,
        target: SocketAddr,
        server_name: Option<&str>,
    ) -> Result<Arc<WsConnection>> {
        {
            let guard = self.inner.connections.lock().await;
            if let Some(connection) = Self::pooled_connection(&guard, target, server_name) {
                return Ok(connection);
            }
        }

        let stream = TcpStream::connect(target).await?;
        {
            let guard = self.inner.connections.lock().await;
            if let Some(connection) = Self::pooled_connection(&guard, target, server_name) {
                return Ok(connection);
            }
        }
        establish_client_connection(&self.inner, stream, target, server_name).await
    }
}

fn validate_ws_protocol(protocol: TransportProtocol) -> Result<()> {
    if matches!(protocol, TransportProtocol::Ws | TransportProtocol::Wss) {
        Ok(())
    } else {
        Err(TportError::UnsupportedProtocol(protocol.to_string()))
    }
}

impl Drop for WsTransportInner {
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

fn new_inner(
    local_addr: SocketAddr,
    protocol: TransportProtocol,
    config: TportConfig,
) -> Arc<WsTransportInner> {
    let (event_tx, event_rx) = mpsc::channel(config.channel_capacity.max(1));
    let (shutdown_tx, _) = watch::channel(false);
    Arc::new(WsTransportInner {
        protocol,
        local_addr,
        connections: Arc::new(Mutex::new(HashMap::new())),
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

async fn start_maintenance(inner: &Arc<WsTransportInner>) {
    if inner.config.idle_timeout.is_none() && inner.config.keepalive_interval.is_none() {
        return;
    }
    let connections = Arc::downgrade(&inner.connections);
    let config = inner.config.clone();
    let stats = inner.stats.clone();
    let mut tick = Duration::from_secs(1);
    for duration in [config.idle_timeout, config.keepalive_interval]
        .into_iter()
        .flatten()
    {
        tick = tick.min((duration / 2).max(Duration::from_millis(10)));
    }
    let task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(tick).await;
            let Some(connections) = connections.upgrade() else {
                break;
            };
            let entries: Vec<Arc<WsConnection>> =
                connections.lock().await.values().cloned().collect();
            for connection in entries {
                let remote_addr = connection.key.0;
                let now = Instant::now();
                let last_activity = *connection.last_activity.lock().await;
                if config
                    .idle_timeout
                    .is_some_and(|timeout| now.duration_since(last_activity) >= timeout)
                {
                    close_ws_connection(&connections, &connection).await;
                    continue;
                }
                if config
                    .keepalive_interval
                    .is_some_and(|interval| now.duration_since(last_activity) >= interval)
                {
                    let result = {
                        let mut sink = connection.sink.lock().await;
                        sink.send(Message::Ping(Vec::new())).await
                    };
                    match result {
                        Ok(()) => {
                            stats.record_sent_bytes(0);
                            *connection.last_activity.lock().await = Instant::now();
                        }
                        Err(error) => {
                            stats.record_send_error();
                            warn!(%remote_addr, %error, "WebSocket keepalive ping failed");
                            close_ws_connection(&connections, &connection).await;
                        }
                    }
                }
            }
        }
    });
    *inner.maintenance_task.lock().await = Some(task);
}

fn sip_subprotocol_callback(
    request: &ServerRequest,
    mut response: ServerResponse,
) -> std::result::Result<ServerResponse, ErrorResponse> {
    let offers_sip = request
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|protocols| {
            protocols
                .split(',')
                .any(|protocol| protocol.trim().eq_ignore_ascii_case("sip"))
        });

    if offers_sip {
        response
            .headers_mut()
            .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("sip"));
        Ok(response)
    } else {
        Err(tokio_tungstenite::tungstenite::http::Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Some(
                "RFC 7118 requires the `sip` WebSocket subprotocol".to_owned(),
            ))
            .expect("static WebSocket rejection response"))
    }
}

/// RFC 7118 requires the server to select the `sip` subprotocol; tungstenite
/// does not validate the echo itself, so the client checks it explicitly.
fn validate_negotiated_subprotocol(
    response: &tokio_tungstenite::tungstenite::handshake::client::Response,
) -> Result<()> {
    let negotiated = response
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|protocols| {
            protocols
                .split(',')
                .any(|protocol| protocol.trim().eq_ignore_ascii_case("sip"))
        });
    if negotiated {
        Ok(())
    } else {
        Err(TportError::MissingSipSubprotocol)
    }
}

async fn accept_websocket<S>(stream: S) -> Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_hdr_async(stream, sip_subprotocol_callback)
        .await
        .map_err(TportError::WebSocket)
}

/// The pool authority identity for an outbound connection: the server name
/// when given, otherwise the target IP — matching what the upgrade request
/// carries in its `Host` header. Names are case-insensitive per DNS.
fn authority_key(target: SocketAddr, server_name: Option<&str>) -> String {
    match server_name {
        Some(name) if !name.is_empty() => name.to_lowercase(),
        _ => target.ip().to_string(),
    }
}

/// Brackets a host literal for use in a URI authority. `SocketAddr` display
/// output is already bracketed, but a bare IPv6 server name is not.
fn bracket_ipv6_host(name: &str) -> String {
    if name.starts_with('[') {
        name.to_owned()
    } else if name.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{name}]")
    } else {
        name.to_owned()
    }
}

fn websocket_uri(
    protocol: TransportProtocol,
    target: SocketAddr,
    server_name: Option<&str>,
    path: &str,
) -> Result<String> {
    let scheme = match protocol {
        TransportProtocol::Ws => "ws",
        TransportProtocol::Wss => "wss",
        other => return Err(TportError::UnsupportedProtocol(other.to_string())),
    };
    // The upgrade request's `Host` header carries the certificate/server
    // name when one is known: endpoints behind virtual hosts reject a bare
    // resolved IP. `SocketAddr` already formats IPv6 with brackets.
    let authority = match server_name {
        Some(name) if !name.is_empty() => format!("{}:{}", bracket_ipv6_host(name), target.port()),
        _ => target.to_string(),
    };
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    Ok(format!("{scheme}://{authority}{path}"))
}

fn client_request(
    protocol: TransportProtocol,
    target: SocketAddr,
    server_name: Option<&str>,
    path: &str,
) -> Result<ClientRequestBuilder> {
    let uri = websocket_uri(protocol, target, server_name, path)?
        .parse()
        .map_err(|error| TportError::InvalidName(format!("invalid WebSocket URI: {error}")))?;
    Ok(ClientRequestBuilder::new(uri).with_sub_protocol("sip"))
}

async fn register_ws_connection<S>(
    inner: &Arc<WsTransportInner>,
    websocket: WebSocketStream<S>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    key: WsKey,
) -> Result<Arc<WsConnection>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if inner.closed.load(Ordering::SeqCst) {
        return Err(TportError::Closed);
    }
    let (sink, stream) = websocket.split();
    let sink: WsSink = Box::pin(sink);
    let stream: WsStream = Box::pin(stream);
    let connection_id = NEXT_WS_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
    let writer = Arc::new(Mutex::new(sink));
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let connection = Arc::new(WsConnection {
        id: connection_id,
        key: key.clone(),
        sink: writer,
        reader_task: Mutex::new(None),
        last_activity: last_activity.clone(),
    });
    {
        let mut guard = inner.connections.lock().await;
        if let Some(existing) = guard.get(&key) {
            return Ok(existing.clone());
        }
        guard.insert(key.clone(), connection.clone());
    }

    let events = inner
        .event_tx
        .lock()
        .await
        .clone()
        .ok_or(TportError::Closed)?;
    let context = WsReaderContext {
        protocol: inner.protocol,
        local_addr,
        remote_addr,
        key: key.clone(),
        config: inner.config.clone(),
        events,
        stats: inner.stats.clone(),
        connections: Arc::downgrade(&inner.connections),
        connection_id,
    };
    let task = tokio::spawn(ws_read_loop(stream, last_activity, context));
    *connection.reader_task.lock().await = Some(task);
    // A shutdown that interleaved with registration must not leak the
    // connection: close it explicitly if the transport is now closed.
    if inner.closed.load(Ordering::SeqCst) {
        close_ws_connection(&inner.connections, &connection).await;
        return Err(TportError::Closed);
    }
    Ok(connection)
}

async fn establish_client_connection(
    inner: &Arc<WsTransportInner>,
    tcp: TcpStream,
    remote_addr: SocketAddr,
    server_name: Option<&str>,
) -> Result<Arc<WsConnection>> {
    tcp.set_nodelay(true)?;
    let local_addr = tcp.local_addr()?;
    let request = client_request(
        inner.protocol,
        remote_addr,
        server_name,
        &inner.config.websocket_path,
    )?;
    let key = (remote_addr, Some(authority_key(remote_addr, server_name)));
    match inner.protocol {
        TransportProtocol::Ws => {
            let (websocket, response) = client_async(request, tcp).await?;
            validate_negotiated_subprotocol(&response)?;
            register_ws_connection(inner, websocket, local_addr, remote_addr, key).await
        }
        TransportProtocol::Wss => {
            let client_config = inner
                .config
                .tls_client_config
                .clone()
                .ok_or(TportError::MissingTlsConfig { side: "client" })?;
            let fallback_name = remote_addr.ip().to_string();
            let server_name = server_name.unwrap_or(&fallback_name);
            let server_name = ServerName::try_from(server_name.to_owned())
                .map_err(|_| TportError::InvalidServerName(server_name.to_owned()))?;
            let connector = TlsConnector::from(client_config);
            let tls = connector.connect(server_name, tcp).await?;
            let stream = TlsStream::Client(tls);
            let (websocket, response) = client_async(request, stream).await?;
            validate_negotiated_subprotocol(&response)?;
            register_ws_connection(inner, websocket, local_addr, remote_addr, key).await
        }
        other => Err(TportError::UnsupportedProtocol(other.to_string())),
    }
}

// Both stream types are large, so the variants are boxed: one allocation
// per accepted connection, negligible against the handshake round-trips.
enum AcceptedWebSocket {
    Plain(Box<WebSocketStream<TcpStream>>),
    Secure(Box<WebSocketStream<TlsStream<TcpStream>>>),
}

/// Performs the network handshake for an accepted connection. Registration
/// is deliberately separate: it runs outside any shutdown-cancellable
/// `select` so a connection inserted into the pool cannot be orphaned
/// half-registered.
async fn accept_ws_handshake(
    inner: &Arc<WsTransportInner>,
    tcp: TcpStream,
) -> Result<(AcceptedWebSocket, SocketAddr)> {
    tcp.set_nodelay(true)?;
    let local_addr = tcp.local_addr()?;
    match inner.protocol {
        TransportProtocol::Ws => {
            let websocket = accept_websocket(tcp).await?;
            Ok((AcceptedWebSocket::Plain(Box::new(websocket)), local_addr))
        }
        TransportProtocol::Wss => {
            let server_config = inner
                .config
                .tls_server_config
                .clone()
                .ok_or(TportError::MissingTlsConfig { side: "server" })?;
            let acceptor = TlsAcceptor::from(server_config);
            let tls = acceptor.accept(tcp).await?;
            let stream = TlsStream::Server(tls);
            let websocket = accept_websocket(stream).await?;
            Ok((AcceptedWebSocket::Secure(Box::new(websocket)), local_addr))
        }
        other => Err(TportError::UnsupportedProtocol(other.to_string())),
    }
}

async fn ws_read_loop(
    mut stream: WsStream,
    last_activity: Arc<Mutex<Instant>>,
    context: WsReaderContext,
) {
    while let Some(item) = stream.next().await {
        match item {
            Ok(message) => {
                *last_activity.lock().await = Instant::now();
                match message {
                    Message::Text(text) => {
                        if !handle_ws_payload(text.into_bytes(), &context).await {
                            break;
                        }
                    }
                    Message::Binary(bytes) => {
                        if !handle_ws_payload(bytes, &context).await {
                            break;
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => {
                        trace!(remote = %context.remote_addr, "received WebSocket ping/pong frame");
                    }
                    Message::Close(frame) => {
                        trace!(remote = %context.remote_addr, ?frame, "WebSocket close frame received");
                        break;
                    }
                    Message::Frame(_) => {
                        trace!(remote = %context.remote_addr, "ignoring raw WebSocket frame");
                    }
                }
            }
            Err(error) => {
                context.stats.record_recv_error();
                debug!(remote = %context.remote_addr, %error, "WebSocket read failed");
                break;
            }
        }
    }

    if let Some(connections) = context.connections.upgrade() {
        let mut guard = connections.lock().await;
        if guard
            .get(&context.key)
            .is_some_and(|connection| connection.id == context.connection_id)
        {
            guard.remove(&context.key);
        }
    }
}

async fn handle_ws_payload(bytes: Vec<u8>, context: &WsReaderContext) -> bool {
    context.stats.record_recv_bytes(bytes.len());
    if bytes.len() > context.config.max_message_size {
        context.stats.record_recv_error();
        warn!(
            remote = %context.remote_addr,
            size = bytes.len(),
            max = context.config.max_message_size,
            "oversized WebSocket message frame"
        );
        return false;
    }

    match MessageParser::parse_datagram(context.config.framing.protocol_mode(), &bytes) {
        Ok(message) => {
            context.stats.record_recv_message();
            let event = TransportMessage {
                protocol: context.protocol,
                local_addr: context.local_addr,
                remote_addr: context.remote_addr,
                message,
            };
            context.events.send(event).await.is_ok()
        }
        Err(error) => {
            context.stats.record_recv_error();
            warn!(remote = %context.remote_addr, %error, "invalid SIP/HTTP WebSocket frame payload");
            true
        }
    }
}

async fn write_ws_message(
    connection: &WsConnection,
    bytes: &[u8],
    stats: &StatsInner,
) -> Result<()> {
    let message = match std::str::from_utf8(bytes) {
        Ok(text) => Message::Text(text.to_owned()),
        Err(_) => Message::Binary(bytes.to_vec()),
    };
    {
        let mut sink = connection.sink.lock().await;
        sink.send(message).await?;
    }
    *connection.last_activity.lock().await = Instant::now();
    stats.record_sent_message(bytes.len());
    Ok(())
}

async fn close_ws_connection(connections: &WsConnections, connection: &Arc<WsConnection>) {
    {
        let mut guard = connections.lock().await;
        if guard
            .get(&connection.key)
            .is_some_and(|existing| existing.id == connection.id)
        {
            guard.remove(&connection.key);
        }
    }
    if let Some(task) = connection.reader_task.lock().await.as_ref() {
        task.abort();
    }
    let mut sink = connection.sink.lock().await;
    let _ = sink.close().await;
}

async fn close_all_ws_connections(connections: &WsConnections) {
    let entries = {
        let mut guard = connections.lock().await;
        std::mem::take(&mut *guard)
    };
    for (_remote_addr, connection) in entries {
        if let Some(task) = connection.reader_task.lock().await.as_ref() {
            task.abort();
        }
        let mut sink = connection.sink.lock().await;
        let _ = sink.close().await;
    }
}

fn spawn_accept_loop(listener: TcpListener, inner: &Arc<WsTransportInner>) -> JoinHandle<()> {
    let weak: Weak<WsTransportInner> = Arc::downgrade(inner);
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
                    trace!(%remote_addr, protocol = %inner.protocol, "accepted TCP connection for WebSocket handshake");
                    // TLS and WebSocket handshakes require network
                    // round-trips. Run them in a per-connection task so a
                    // slow or stalled peer cannot block later accepts.
                    // Shutdown cancels the handshake through the watch
                    // channel, so a peer that never completes it cannot keep
                    // its socket open past shutdown.
                    let inner = inner.clone();
                    tokio::spawn(async move {
                        // Only the network handshake is cancellable: once it
                        // completes, registration runs to completion outside
                        // the `select` so the pool, not the task, owns the
                        // connection's cleanup.
                        let handshake = tokio::select! {
                            result = accept_ws_handshake(&inner, stream) => Some(result),
                            _ = shutdown_rx.changed() => None,
                        };
                        let registered = match handshake {
                            Some(Ok((AcceptedWebSocket::Plain(websocket), local_addr))) => Some(
                                register_ws_connection(
                                    &inner,
                                    *websocket,
                                    local_addr,
                                    remote_addr,
                                    (remote_addr, None),
                                )
                                .await,
                            ),
                            Some(Ok((AcceptedWebSocket::Secure(websocket), local_addr))) => Some(
                                register_ws_connection(
                                    &inner,
                                    *websocket,
                                    local_addr,
                                    remote_addr,
                                    (remote_addr, None),
                                )
                                .await,
                            ),
                            Some(Err(error)) => {
                                debug!(%remote_addr, %error, "WebSocket accept handshake failed");
                                None
                            }
                            None => {
                                trace!(%remote_addr, "WebSocket accept handshake cancelled by shutdown");
                                None
                            }
                        };
                        if let Some(Err(error)) = registered {
                            debug!(%remote_addr, %error, "WebSocket accept registration failed");
                        }
                    });
                }
                Err(error) => {
                    if !inner.closed.load(Ordering::SeqCst) {
                        warn!(%error, "WebSocket listener accept failed");
                    }
                    break;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_uri_uses_socket_addr_without_server_name() {
        let target: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let uri = websocket_uri(TransportProtocol::Ws, target, None, "/").unwrap();
        assert_eq!(uri, "ws://127.0.0.1:8443/");
    }

    #[test]
    fn websocket_uri_prefers_server_name_for_host() {
        // Endpoints behind virtual hosts reject an upgrade whose Host header
        // is a bare resolved IP; the certificate/server name must be used.
        let target: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let uri =
            websocket_uri(TransportProtocol::Wss, target, Some("sip.example.com"), "/").unwrap();
        assert_eq!(uri, "wss://sip.example.com:8443/");
    }

    #[test]
    fn websocket_uri_honors_configured_path() {
        let target: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let uri = websocket_uri(TransportProtocol::Ws, target, None, "/ws").unwrap();
        assert_eq!(uri, "ws://127.0.0.1:8443/ws");
        let uri = websocket_uri(TransportProtocol::Ws, target, None, "ws").unwrap();
        assert_eq!(uri, "ws://127.0.0.1:8443/ws");
    }

    #[test]
    fn websocket_uri_brackets_ipv6_targets() {
        let target: SocketAddr = "[::1]:5060".parse().unwrap();
        let uri = websocket_uri(TransportProtocol::Ws, target, None, "/").unwrap();
        assert_eq!(uri, "ws://[::1]:5060/");
    }

    #[test]
    fn websocket_uri_brackets_ipv6_server_names() {
        // A bare IPv6 literal as server name must be bracketed or the
        // authority cannot parse and the upgrade never starts.
        let target: SocketAddr = "[::1]:5060".parse().unwrap();
        let uri = websocket_uri(TransportProtocol::Wss, target, Some("::1"), "/").unwrap();
        assert_eq!(uri, "wss://[::1]:5060/");
        let uri = websocket_uri(TransportProtocol::Wss, target, Some("[::1]"), "/").unwrap();
        assert_eq!(uri, "wss://[::1]:5060/");
    }

    #[test]
    fn authority_key_distinguishes_virtual_hosts() {
        let target: SocketAddr = "127.0.0.1:5060".parse().unwrap();
        assert_eq!(authority_key(target, None), "127.0.0.1");
        assert_eq!(
            authority_key(target, Some("a.example.com")),
            "a.example.com"
        );
        // DNS names are case-insensitive: the pool key normalizes case.
        assert_eq!(
            authority_key(target, Some("A.Example.COM")),
            "a.example.com"
        );
        assert_ne!(
            authority_key(target, Some("a.example.com")),
            authority_key(target, Some("b.example.com"))
        );
    }
}
