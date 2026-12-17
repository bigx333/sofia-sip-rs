//! Asynchronous HTTP/1.1 server transaction engine and hierarchical sites.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use bytes::{Bytes, BytesMut};
use sofia_http::{
    http_status_phrase, Allow, Connection, ContentLength, ContentType, Date, Host, HttpHeader,
    HttpMessage, HttpMethod, HttpVersion, Location, Server,
};
use sofia_msg::parser_util::MsgParam;
use sofia_msg::BodyFraming;
use sofia_su::SuTime;
use sofia_url::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, trace, warn};

use crate::config::NthServerConfig;
use crate::error::{NthError, Result};
use crate::io::BoxIoStream;
use crate::response::NthResponse;
use crate::wire::{valid_http_field_value, validate_encoded_headers, WireMessage, WireParser};

const HEAD_LIMIT: usize = 64 * 1024;
const READ_BUFFER_SIZE: usize = 16 * 1024;
const CONTINUE_RESPONSE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

fn message_limit(max_body_size: usize) -> usize {
    max_body_size.saturating_add(HEAD_LIMIT)
}

/// Future returned by an asynchronous NTH request handler.
pub type NthHandlerFuture = Pin<Box<dyn Future<Output = Result<NthResponse>> + Send + 'static>>;

/// Asynchronous request handler trait.
///
/// Ordinary closures implementing `Fn(NthRequest) -> Future` automatically
/// implement this trait when their future is `Send` and owns all captured
/// state (`'static`).
pub trait NthHandler: Send + Sync + 'static {
    /// Handles one complete HTTP request.
    fn handle(&self, request: NthRequest) -> NthHandlerFuture;
}

impl<F, Fut> NthHandler for F
where
    F: Fn(NthRequest) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<NthResponse>> + Send + 'static,
{
    fn handle(&self, request: NthRequest) -> NthHandlerFuture {
        Box::pin((self)(request))
    }
}

/// One complete inbound HTTP request passed to a site handler.
#[derive(Clone, Debug)]
pub struct NthRequest {
    /// Parsed typed HTTP request message.
    pub message: HttpMessage,
    /// Request method from the request line.
    pub method: HttpMethod,
    /// Parsed request target. This is normally origin-form (`/path?query`),
    /// but absolute-form is preserved when a client sends it.
    pub url: Url,
    /// Remote peer address.
    pub peer_addr: SocketAddr,
    /// Local listener address.
    pub local_addr: SocketAddr,
    /// Registered route path that matched this request.
    pub route_path: String,
    /// True when the registered route is a trailing-slash prefix route.
    pub route_is_prefix: bool,
    /// True when the request arrived over TLS.
    pub secure: bool,
}

impl NthRequest {
    /// Typed request headers in wire order.
    #[must_use]
    pub fn headers(&self) -> &[HttpHeader] {
        &self.message.headers
    }

    /// Complete decoded request body. Chunked transfer coding has already
    /// been reassembled by the transaction layer.
    #[must_use]
    pub fn body(&self) -> &Bytes {
        &self.message.body
    }

    /// Request target path beginning with `/`.
    #[must_use]
    pub fn path(&self) -> String {
        request_path(&self.url)
    }

    /// Returns the first header with `name`, case-insensitively.
    #[must_use]
    pub fn header(&self, name: &[u8]) -> Option<&HttpHeader> {
        self.message.header_named(name)
    }
}

/// Immutable route registration corresponding to upstream `nth_site_create`.
///
/// Paths ending in `/` are prefix (directory) routes; other paths are exact.
/// The root path `/` is a prefix route matching every path. A virtual-host
/// site additionally requires the request `Host` hostname to match.
pub struct NthSite {
    host: Option<String>,
    path: String,
    prefix: bool,
    methods: Option<Vec<HttpMethod>>,
    handler: Arc<dyn NthHandler>,
}

impl NthSite {
    /// Creates a wildcard-host route for `path` using `handler`.
    pub fn new<H>(path: impl AsRef<str>, handler: H) -> Result<Self>
    where
        H: NthHandler,
    {
        Self::with_optional_host(None, path, handler)
    }

    /// Creates a virtual-host route for `host` and `path`.
    pub fn virtual_host<H>(host: impl AsRef<str>, path: impl AsRef<str>, handler: H) -> Result<Self>
    where
        H: NthHandler,
    {
        Self::with_optional_host(Some(host.as_ref()), path, handler)
    }

    fn with_optional_host<H>(host: Option<&str>, path: impl AsRef<str>, handler: H) -> Result<Self>
    where
        H: NthHandler,
    {
        let path = normalize_route_path(path.as_ref())?;
        let prefix = path == "/" || path.ends_with('/');
        Ok(Self {
            host: host.map(normalize_host_name),
            path,
            prefix,
            methods: None,
            handler: Arc::new(handler),
        })
    }

    /// Restricts the route to the supplied methods and enables automatic
    /// `405 Method Not Allowed` responses with an `Allow` header.
    #[must_use]
    pub fn methods(mut self, methods: impl IntoIterator<Item = HttpMethod>) -> Self {
        let mut list = Vec::new();
        for method in methods {
            if !list.contains(&method) {
                list.push(method);
            }
        }
        self.methods = Some(list);
        self
    }

    /// Adds one allowed method to the route restriction.
    #[must_use]
    pub fn allow_method(mut self, method: HttpMethod) -> Self {
        let methods = self.methods.get_or_insert_with(Vec::new);
        if !methods.contains(&method) {
            methods.push(method);
        }
        self
    }

    /// Registered route path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Optional virtual-host hostname.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Whether this route is a trailing-slash prefix route.
    #[must_use]
    pub fn is_prefix(&self) -> bool {
        self.prefix
    }
}

#[derive(Clone)]
struct RouteRegistration {
    host: Option<String>,
    path: String,
    prefix: bool,
    methods: Option<Vec<HttpMethod>>,
    handler: Arc<dyn NthHandler>,
}

impl From<NthSite> for RouteRegistration {
    fn from(site: NthSite) -> Self {
        Self {
            host: site.host,
            path: site.path,
            prefix: site.prefix,
            methods: site.methods,
            handler: site.handler,
        }
    }
}

struct SharedState {
    config: NthServerConfig,
    routes: RwLock<Vec<RouteRegistration>>,
    closed: AtomicBool,
    secure: bool,
}

/// Cloneable asynchronous HTTP server handle.
///
/// Binding starts the accept loop immediately. [`NthServer::shutdown`] stops
/// the listener, prevents further request reads, lets already-running handlers
/// finish, and awaits connection tasks.
#[derive(Clone)]
pub struct NthServer {
    state: Arc<SharedState>,
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_handle: Arc<std::sync::Mutex<Option<JoinHandle<()>>>>,
    connections: Arc<Mutex<JoinSet<()>>>,
}

impl NthServer {
    /// Binds the configured address and starts accepting connections.
    pub async fn bind(config: NthServerConfig) -> Result<Self> {
        if !valid_http_field_value(&config.server_header) {
            return Err(NthError::InvalidHeaderValue("Server".to_owned()));
        }
        let listener = TcpListener::bind(config.bind_address).await?;
        let local_addr = listener.local_addr()?;
        let secure = config.tls_server_config.is_some();
        let state = Arc::new(SharedState {
            config,
            routes: RwLock::new(Vec::new()),
            closed: AtomicBool::new(false),
            secure,
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let connections = Arc::new(Mutex::new(JoinSet::new()));
        let accept_state = state.clone();
        let accept_connections = connections.clone();
        let accept_handle = tokio::spawn(accept_loop(
            listener,
            accept_state,
            accept_connections,
            shutdown_rx,
        ));
        debug!(%local_addr, secure, "NTH server bound");
        Ok(Self {
            state,
            local_addr,
            shutdown_tx,
            accept_handle: Arc::new(std::sync::Mutex::new(Some(accept_handle))),
            connections,
        })
    }

    /// Local bound socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Registers an immutable site. Re-registering the same host, path, and
    /// route kind replaces the previous handler.
    pub fn add_site(&self, site: NthSite) -> Result<()> {
        if self.state.closed.load(Ordering::SeqCst) {
            return Err(NthError::Closed);
        }
        let registration = RouteRegistration::from(site);
        let mut routes = self
            .state
            .routes
            .write()
            .map_err(|_| NthError::InvalidRoute("route table is poisoned".to_owned()))?;
        routes.retain(|route| {
            !(route.host == registration.host
                && route.path == registration.path
                && route.prefix == registration.prefix)
        });
        routes.push(registration);
        Ok(())
    }

    /// Convenience wrapper for constructing and registering a wildcard-host
    /// site in one call.
    pub fn route<H>(&self, path: impl AsRef<str>, handler: H) -> Result<()>
    where
        H: NthHandler,
    {
        self.add_site(NthSite::new(path, handler)?)
    }

    /// Gracefully shuts down the server and awaits active connection tasks.
    pub async fn shutdown(&self) {
        self.state.closed.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);

        if let Some(handle) = self
            .accept_handle
            .lock()
            .ok()
            .and_then(|mut handle| handle.take())
        {
            handle.abort();
            let _ = handle.await;
        }

        let mut connections = self.connections.lock().await;
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                trace!(%error, "NTH connection task ended during shutdown");
            }
        }
        debug!(%self.local_addr, "NTH server shut down");
    }

    /// Returns true after shutdown has started.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.closed.load(Ordering::SeqCst)
    }
}

async fn accept_loop(
    listener: TcpListener,
    state: Arc<SharedState>,
    connections: Arc<Mutex<JoinSet<()>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let tls_acceptor = state
        .config
        .tls_server_config
        .clone()
        .map(TlsAcceptor::from);
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        let connection_state = state.clone();
                        let connection_shutdown = shutdown_rx.clone();
                        let tls_acceptor = tls_acceptor.clone();
                        let local_addr = stream.local_addr().unwrap_or(state.config.bind_address);
                        let mut connection_tasks = connections.lock().await;
                        while let Some(result) = connection_tasks.try_join_next() {
                            if let Err(error) = result {
                                trace!(%error, "NTH connection task ended before shutdown");
                            }
                        }
                        connection_tasks.spawn(async move {
                            if let Err(error) = handle_connection(
                                stream,
                                peer_addr,
                                local_addr,
                                connection_state,
                                tls_acceptor,
                                connection_shutdown,
                            )
                            .await
                            {
                                trace!(%error, %peer_addr, "NTH connection ended with error");
                            }
                        });
                    }
                    Err(error) => {
                        warn!(%error, "NTH accept failed");
                    }
                }
            }
        }
    }
}

async fn handle_connection(
    tcp: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    state: Arc<SharedState>,
    tls_acceptor: Option<TlsAcceptor>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    tcp.set_nodelay(true)?;
    let mut stream: BoxIoStream = if let Some(acceptor) = tls_acceptor {
        let handshake = tokio::time::timeout(state.config.request_timeout, acceptor.accept(tcp));
        tokio::pin!(handshake);
        let tls = tokio::select! {
            result = &mut handshake => match result {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => return Err(NthError::ServerRequestTimeout),
            },
            _ = shutdown_rx.changed() => return Ok(()),
        };
        Box::pin(tls)
    } else {
        Box::pin(tcp)
    };
    let result = connection_loop(&mut stream, peer_addr, local_addr, state, shutdown_rx).await;
    if let Err(error) = stream.shutdown().await {
        trace!(%error, %peer_addr, "NTH stream close notification failed");
    }
    result
}

enum Incoming {
    Message(WireMessage),
    Eof,
    Shutdown,
    Timeout,
}

async fn read_one_request(
    stream: &mut BoxIoStream,
    parser: &mut WireParser,
    state: &Arc<SharedState>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<Incoming> {
    if let Some(message) = parser.next_request(false)? {
        return Ok(Incoming::Message(message));
    }

    let mut buffer = [0_u8; READ_BUFFER_SIZE];
    let deadline = tokio::time::Instant::now() + state.config.request_timeout;
    let mut continue_sent = false;
    loop {
        let event = tokio::time::timeout_at(deadline, async {
            tokio::select! {
                read = stream.read(&mut buffer) => Some(read),
                changed = shutdown_rx.changed() => {
                    let _ = changed;
                    None
                }
            }
        })
        .await;

        let event = match event {
            Ok(Some(read)) => read?,
            Ok(None) => return Ok(Incoming::Shutdown),
            Err(_) => return Ok(Incoming::Timeout),
        };
        if event == 0 {
            if let Some(message) = parser.next_request(true)? {
                return Ok(Incoming::Message(message));
            }
            return Ok(Incoming::Eof);
        }
        parser.feed(&buffer[..event])?;
        if let Some(message) = parser.next_request(false)? {
            return Ok(Incoming::Message(message));
        }
        if !continue_sent && parser.pending_expect_continue()? {
            stream.write_all(CONTINUE_RESPONSE).await?;
            stream.flush().await?;
            continue_sent = true;
        }
    }
}

async fn connection_loop(
    stream: &mut BoxIoStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    state: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let mut parser = WireParser::new(
        message_limit(state.config.max_body_size),
        state.config.max_body_size,
    );
    loop {
        if state.closed.load(Ordering::SeqCst) {
            return Ok(());
        }
        match read_one_request(stream, &mut parser, &state, &mut shutdown_rx).await {
            Ok(Incoming::Message(wire)) => {
                let (encoded, close) =
                    process_request(wire.message, peer_addr, local_addr, &state).await;
                stream.write_all(&encoded).await?;
                stream.flush().await?;
                trace!(%peer_addr, close, "NTH response written");
                if close {
                    return Ok(());
                }
            }
            Ok(Incoming::Eof) | Ok(Incoming::Shutdown) => return Ok(()),
            Ok(Incoming::Timeout) => {
                let response = error_response(408, "Request Timeout");
                let (encoded, _) = finalize_response(
                    response,
                    &HttpMethod::Get,
                    &HttpVersion::Http11,
                    true,
                    &state.config,
                )?;
                let _ = stream.write_all(&encoded).await;
                let _ = stream.flush().await;
                return Err(NthError::ServerRequestTimeout);
            }
            Err(error) => {
                let status = match error {
                    NthError::MessageTooLarge { .. } | NthError::BodyTooLarge { .. } => 413,
                    _ => 400,
                };
                let response =
                    error_response(status, http_status_phrase(status).unwrap_or("Error"));
                let (encoded, _) = finalize_response(
                    response,
                    &HttpMethod::Get,
                    &HttpVersion::Http11,
                    true,
                    &state.config,
                )?;
                let _ = stream.write_all(&encoded).await;
                let _ = stream.flush().await;
                return Err(error);
            }
        }
    }
}

fn request_path(url: &Url) -> String {
    if url.root || url.path.is_some() {
        format!("/{}", url.path.as_deref().unwrap_or_default())
    } else {
        "/".to_owned()
    }
}

fn normalize_route_path(path: &str) -> Result<String> {
    if path.is_empty() || !path.starts_with('/') || path.contains(['?', '#']) {
        return Err(NthError::InvalidRoute(path.to_owned()));
    }
    Ok(path.to_owned())
}

fn normalize_host_name(host: &str) -> String {
    let host = host.trim();
    let hostname = if let Some(rest) = host.strip_prefix('[') {
        rest.split_once(']').map(|(inner, _)| inner).unwrap_or(rest)
    } else if host.matches(':').count() == 1 {
        host.split_once(':').map(|(host, _)| host).unwrap_or(host)
    } else {
        host
    };
    hostname.trim_end_matches('.').to_ascii_lowercase()
}

fn host_header_name(message: &HttpMessage) -> Option<String> {
    message.headers.iter().find_map(|header| match header {
        HttpHeader::Host(Host { host, .. }) => {
            Some(normalize_host_name(&String::from_utf8_lossy(host)))
        }
        _ => None,
    })
}

fn url_host_name(url: &Url) -> Option<String> {
    url.host.as_deref().map(normalize_host_name)
}

fn path_matches(route: &RouteRegistration, path: &str) -> bool {
    if route.prefix {
        path.starts_with(&route.path)
    } else {
        path == route.path
    }
}

fn host_matches(route: &RouteRegistration, request_host: Option<&str>) -> bool {
    match (&route.host, request_host) {
        (Some(route_host), Some(request_host)) => route_host == request_host,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

fn best_route(
    routes: &[RouteRegistration],
    host: Option<&str>,
    path: &str,
) -> Option<RouteRegistration> {
    let mut host_matches_routes = routes
        .iter()
        .filter(|route| {
            route.host.is_some() && host_matches(route, host) && path_matches(route, path)
        })
        .cloned()
        .collect::<Vec<_>>();
    if host_matches_routes.is_empty() {
        host_matches_routes = routes
            .iter()
            .filter(|route| route.host.is_none() && path_matches(route, path))
            .cloned()
            .collect();
    }
    host_matches_routes.sort_by(|left, right| {
        left.path
            .len()
            .cmp(&right.path.len())
            .then((!left.prefix).cmp(&!right.prefix))
    });
    host_matches_routes.pop()
}

fn trailing_slash_route_exists(
    routes: &[RouteRegistration],
    host: Option<&str>,
    path: &str,
) -> bool {
    if path == "/" || path.ends_with('/') {
        return false;
    }
    let directory = format!("{path}/");
    routes
        .iter()
        .any(|route| host_matches(route, host) && route.prefix && route.path == directory)
}

fn connection_contains(message: &HttpMessage, token: &[u8]) -> bool {
    message
        .headers
        .iter()
        .filter_map(|header| match header {
            HttpHeader::Connection(connection) => Some(connection),
            _ => None,
        })
        .any(|connection| connection.contains_token(token))
}

fn request_requires_close(message: &HttpMessage, version: &HttpVersion) -> bool {
    if connection_contains(message, b"close") {
        return true;
    }
    match version {
        HttpVersion::Http09 | HttpVersion::Custom(_) => true,
        HttpVersion::Http10 => !connection_contains(message, b"keep-alive"),
        HttpVersion::Http11 => false,
    }
}

fn response_is_bodyless(method: &HttpMethod, status: u32) -> bool {
    matches!(method, HttpMethod::Head) || status < 200 || status == 204 || status == 304
}

fn encode_response_message(message: &HttpMessage, emit_body: bool) -> BytesMut {
    let mut out = BytesMut::new();
    out.extend_from_slice(&message.start_line.encode());
    out.extend_from_slice(b"\r\n");
    for header in &message.headers {
        out.extend_from_slice(&header.encode());
    }
    out.extend_from_slice(b"\r\n");

    if emit_body {
        if message.framing == BodyFraming::Chunked {
            if !message.body.is_empty() {
                out.extend_from_slice(format!("{:x}\r\n", message.body.len()).as_bytes());
                out.extend_from_slice(&message.body);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n");
            for trailer in &message.trailers {
                out.extend_from_slice(&trailer.encode());
            }
            out.extend_from_slice(b"\r\n");
        } else {
            out.extend_from_slice(&message.body);
        }
    }
    out
}

fn finalize_response(
    response: NthResponse,
    request_method: &HttpMethod,
    request_version: &HttpVersion,
    force_close: bool,
    config: &NthServerConfig,
) -> Result<(BytesMut, bool)> {
    let mut message = response.into_message();
    let status = message
        .start_line
        .status()
        .map(|line| line.status)
        .ok_or_else(|| NthError::InvalidResponse("handler returned a request line".to_owned()))?;

    if message.header_named(b"Server").is_none() && !config.server_header.is_empty() {
        message.push_header(HttpHeader::Server(Server::new(
            config.server_header.as_bytes().to_vec(),
        )));
    }
    if message.header_named(b"Date").is_none() {
        message.push_header(HttpHeader::Date(Date::new(SuTime::now().tv_sec)));
    }

    let response_close = connection_contains(&message, b"close");
    let close = force_close || response_close || matches!(request_version, HttpVersion::Http09);
    let bodyless = response_is_bodyless(request_method, status);
    let body_len = message.body.len();
    let framing_forbidden = status < 200 || status == 204;

    if matches!(request_version, HttpVersion::Http10) {
        message
            .headers
            .retain(|header| !matches!(header, HttpHeader::TransferEncoding(_)));
    }

    if framing_forbidden {
        message.headers.retain(|header| {
            !matches!(
                header,
                HttpHeader::ContentLength(_) | HttpHeader::TransferEncoding(_)
            )
        });
        message.framing = BodyFraming::None;
    } else if status == 304 {
        message
            .headers
            .retain(|header| !matches!(header, HttpHeader::TransferEncoding(_)));
    }

    if bodyless {
        if !framing_forbidden
            && message.content_length().is_none()
            && message.transfer_encoding().is_none()
            && body_len != 0
        {
            let len = u32::try_from(body_len).map_err(|_| NthError::BodyTooLarge {
                size: body_len,
                max: u32::MAX as usize,
            })?;
            message.push_header(HttpHeader::ContentLength(ContentLength(len)));
        }
    } else {
        let body = message.body.clone();
        message.set_body(body)?;
    }

    if close {
        message
            .headers
            .retain(|header| !matches!(header, HttpHeader::Connection(_)));
        message.push_header(HttpHeader::Connection(Connection::new(vec![
            b"close".to_vec()
        ])));
    } else if matches!(request_version, HttpVersion::Http10)
        && !connection_contains(&message, b"keep-alive")
    {
        message.push_header(HttpHeader::Connection(Connection::new(vec![
            b"keep-alive".to_vec()
        ])));
    }

    validate_encoded_headers(&message.headers)?;
    Ok((encode_response_message(&message, !bodyless), close))
}

fn html_error_body(status: u16, detail: &str) -> String {
    let phrase = http_status_phrase(status).unwrap_or("Error");
    format!(
        "<html><head><title>{status} {phrase}</title></head><body><h1>{status} {phrase}</h1><p>{detail}</p></body></html>"
    )
}

fn error_response(status: u16, detail: &str) -> NthResponse {
    let mut response = NthResponse::with_body(status, html_error_body(status, detail).into_bytes())
        .unwrap_or_else(|_| NthResponse::new(500).expect("500 is a valid status"));
    response
        .message
        .push_header(HttpHeader::ContentType(ContentType {
            media_type: MsgParam::from_slice(b"text/html"),
            main_type: MsgParam::from_slice(b"text"),
            subtype: MsgParam::from_slice(b"html"),
            params: Vec::new(),
        }));
    response
}

fn redirect_response(location: Url) -> NthResponse {
    let mut response = error_response(301, "The resource has moved permanently");
    response
        .message
        .push_header(HttpHeader::Location(Location::new(location)));
    response
}

fn method_not_allowed_response(methods: &[HttpMethod]) -> NthResponse {
    let mut response = error_response(405, "The method is not allowed for this resource");
    let allow = methods
        .iter()
        .map(|method| method.as_str().as_bytes().to_vec())
        .collect::<Vec<_>>();
    if !allow.is_empty() {
        response
            .message
            .push_header(HttpHeader::Allow(Allow::new(allow)));
    }
    response
}

async fn process_request(
    message: HttpMessage,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    state: &Arc<SharedState>,
) -> (BytesMut, bool) {
    let response = match dispatch_request(message.clone(), peer_addr, local_addr, state).await {
        Ok(response) => response,
        Err(error) => {
            trace!(%error, "NTH request handler failed");
            error_response(500, "Internal Server Error")
        }
    };

    let (request_method, request_version, request_close) = match message.start_line.request() {
        Some(line) => (
            line.method.clone(),
            line.version.clone(),
            request_requires_close(&message, &line.version),
        ),
        None => (HttpMethod::Get, HttpVersion::Http11, true),
    };
    match finalize_response(
        response,
        &request_method,
        &request_version,
        request_close,
        &state.config,
    ) {
        Ok(finalized) => finalized,
        Err(error) => {
            warn!(%error, "failed to finalize NTH response");
            (
                BytesMut::from(&b"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"[..]),
                true,
            )
        }
    }
}

async fn dispatch_request(
    message: HttpMessage,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    state: &Arc<SharedState>,
) -> Result<NthResponse> {
    let Some(request_line) = message.start_line.request().cloned() else {
        return Ok(error_response(400, "Expected an HTTP request line"));
    };
    if matches!(
        request_line.version,
        HttpVersion::Http09 | HttpVersion::Custom(_)
    ) {
        return Ok(error_response(505, "HTTP Version Not Supported"));
    }
    // As in upstream `nth_server.c`, an explicit Host header takes
    // precedence over authority information carried in absolute-form URIs.
    let host = host_header_name(&message).or_else(|| url_host_name(&request_line.url));
    if matches!(request_line.version, HttpVersion::Http11) && host.is_none() {
        return Ok(error_response(
            400,
            "HTTP/1.1 requests require a Host header",
        ));
    }

    let path = request_path(&request_line.url);
    let routes = state
        .routes
        .read()
        .map_err(|_| NthError::InvalidRoute("route table is poisoned".to_owned()))?
        .clone();

    let Some(route) = best_route(&routes, host.as_deref(), &path) else {
        if trailing_slash_route_exists(&routes, host.as_deref(), &path) {
            let mut redirect_target = format!("{path}/");
            if let Some(query) = &request_line.url.headers {
                redirect_target.push('?');
                redirect_target.push_str(query);
            }
            let location = Url::parse(&redirect_target)
                .map_err(|error| NthError::InvalidRoute(error.to_string()))?;
            return Ok(redirect_response(location));
        }
        return Ok(error_response(404, "No site matches this request target"));
    };

    if let Some(methods) = &route.methods {
        if !methods.contains(&request_line.method) {
            return Ok(method_not_allowed_response(methods));
        }
    }

    let request = NthRequest {
        method: request_line.method.clone(),
        url: request_line.url.clone(),
        message,
        peer_addr,
        local_addr,
        route_path: route.path.clone(),
        route_is_prefix: route.prefix,
        secure: state.secure,
    };
    route.handler.handle(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(path: &str, prefix: bool) -> RouteRegistration {
        RouteRegistration {
            host: None,
            path: path.to_owned(),
            prefix,
            methods: None,
            handler: Arc::new(|_request: NthRequest| async { NthResponse::new(204) }),
        }
    }

    #[test]
    fn longest_prefix_route_wins() {
        let routes = vec![
            route("/", true),
            route("/sub/", true),
            route("/sub/nested/", true),
        ];
        let selected = best_route(&routes, None, "/sub/nested/file").unwrap();
        assert_eq!(selected.path, "/sub/nested/");
    }

    #[test]
    fn exact_route_beats_same_length_prefix() {
        let routes = vec![route("/a", false), route("/", true)];
        let selected = best_route(&routes, None, "/a").unwrap();
        assert_eq!(selected.path, "/a");
        assert!(!selected.prefix);
    }

    #[test]
    fn trailing_slash_candidate_is_detected() {
        let routes = vec![route("/sub/", true)];
        assert!(trailing_slash_route_exists(&routes, None, "/sub"));
        assert!(!trailing_slash_route_exists(&routes, None, "/other"));
    }

    #[test]
    fn virtual_host_names_ignore_port_and_case() {
        assert_eq!(normalize_host_name("Example.COM:8080"), "example.com");
        assert_eq!(normalize_host_name("[::1]:8080"), "::1");
    }

    #[test]
    fn duplicate_methods_are_not_inserted() {
        let site = NthSite::new("/", |_request: NthRequest| async { NthResponse::new(204) })
            .unwrap()
            .allow_method(HttpMethod::Get)
            .allow_method(HttpMethod::Get);
        assert_eq!(site.methods.unwrap().len(), 1);
    }
}
