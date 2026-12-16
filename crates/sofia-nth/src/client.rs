//! Asynchronous HTTP/1.1 client transaction engine.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use rustls::pki_types::ServerName;
use sofia_http::{
    http_strip_hostport, Connection, Host, HttpHeader, HttpMessage, HttpMethod, HttpVersion,
    Location, TransferEncoding, UserAgent,
};
use sofia_url::{Url, UrlScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio_rustls::TlsConnector;
use tracing::{debug, trace};

use crate::config::NthClientConfig;
use crate::error::{NthError, Result};
use crate::io::{numeric_host_text, BoxIoStream};
use crate::response::NthResponse;
use crate::wire::{valid_http_field_value, validate_encoded_headers, WireParser};

const MAX_MESSAGE_SIZE: usize = 1024 * 1024;
// The upstream client did not expose a separate response-body cap in NTHTAG
// parameters. Keep the cap generous but finite so a malformed peer cannot
// grow memory without bound.
const MAX_RESPONSE_BODY_SIZE: usize = 1024 * 1024 * 1024;
const READ_BUFFER_SIZE: usize = 16 * 1024;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Endpoint {
    secure: bool,
    host: String,
    port: u16,
}

impl Endpoint {
    fn from_url(url: &Url) -> Result<Self> {
        let secure = match url.scheme {
            UrlScheme::Http => false,
            UrlScheme::Https => true,
            _ => {
                return Err(NthError::UnsupportedScheme(
                    url.scheme_str().unwrap_or_default().to_owned(),
                ))
            }
        };
        let host = url.host.as_deref().ok_or(NthError::MissingHost)?;
        let port_text = url
            .port
            .as_deref()
            .filter(|port| !port.is_empty())
            .unwrap_or(url.scheme.default_port());
        let port = port_text
            .parse::<u16>()
            .map_err(|_| NthError::InvalidPort(port_text.to_owned()))?;
        Ok(Self {
            secure,
            host: numeric_host_text(host)
                .trim_end_matches('.')
                .to_ascii_lowercase(),
            port,
        })
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct PoolKey {
    target: Endpoint,
    proxy: Option<Endpoint>,
}

struct PooledConnection {
    stream: BoxIoStream,
}

struct NthEngineInner {
    config: NthClientConfig,
    pool: Mutex<HashMap<PoolKey, VecDeque<PooledConnection>>>,
    semaphores: Mutex<HashMap<PoolKey, Arc<Semaphore>>>,
    closed: AtomicBool,
}

impl NthEngineInner {
    fn new(config: NthClientConfig) -> Self {
        Self {
            config,
            pool: Mutex::new(HashMap::new()),
            semaphores: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        }
    }

    async fn semaphore_for(&self, key: &PoolKey) -> Arc<Semaphore> {
        let mut semaphores = self.semaphores.lock().await;
        semaphores
            .entry(key.clone())
            .or_insert_with(|| {
                Arc::new(Semaphore::new(self.config.max_connections_per_host.max(1)))
            })
            .clone()
    }

    async fn checkout(&self, key: &PoolKey) -> Result<Option<PooledConnection>> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(NthError::Closed);
        }
        Ok(self
            .pool
            .lock()
            .await
            .get_mut(key)
            .and_then(VecDeque::pop_front))
    }

    async fn return_connection(&self, key: PoolKey, connection: PooledConnection) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        self.pool
            .lock()
            .await
            .entry(key)
            .or_default()
            .push_back(connection);
    }

    async fn shutdown(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let mut pool = self.pool.lock().await;
        pool.clear();
    }
}

fn is_http_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn request_builder(
    inner: Arc<NthEngineInner>,
    method: HttpMethod,
    url: impl AsRef<str>,
) -> Result<NthRequestBuilder> {
    if !is_http_token(method.as_str()) {
        return Err(NthError::InvalidRequest(
            "method is not a valid HTTP token".to_owned(),
        ));
    }
    let url_text = url.as_ref();
    let url = Url::parse(url_text).map_err(|error| NthError::InvalidUrl {
        url: url_text.to_owned(),
        reason: error.to_string(),
    })?;
    Endpoint::from_url(&url)?;
    Ok(NthRequestBuilder {
        inner,
        method,
        url,
        headers: Vec::new(),
        body: Bytes::new(),
        chunked: false,
        close: None,
    })
}

/// Shared asynchronous HTTP client transaction engine.
///
/// The engine owns the persistent-connection pool, per-origin concurrency
/// limits, TLS configuration, proxy configuration, and shutdown state.
/// Cloneable [`NthClient`] handles issue transactions through it.
#[derive(Clone)]
pub struct NthEngine {
    inner: Arc<NthEngineInner>,
}

impl NthEngine {
    /// Creates an engine with the supplied configuration.
    #[must_use]
    pub fn new(config: NthClientConfig) -> Self {
        Self {
            inner: Arc::new(NthEngineInner::new(config)),
        }
    }

    /// Creates an engine using [`NthClientConfig::default`].
    #[must_use]
    pub fn default_config() -> Self {
        Self::new(NthClientConfig::default())
    }

    /// Returns a cloneable high-level client handle using this engine.
    #[must_use]
    pub fn client(&self) -> NthClient {
        NthClient {
            inner: self.inner.clone(),
        }
    }

    /// Starts a request builder through this engine.
    pub fn request(&self, method: HttpMethod, url: impl AsRef<str>) -> Result<NthRequestBuilder> {
        request_builder(self.inner.clone(), method, url)
    }

    /// Sends one request using the engine's configured redirect policy.
    pub async fn execute(
        &self,
        method: HttpMethod,
        url: impl AsRef<str>,
        body: impl Into<Bytes>,
    ) -> Result<NthResponse> {
        self.request(method, url)?.body(body).send().await
    }

    /// Closes all idle pooled connections and rejects new transactions.
    pub async fn shutdown(&self) {
        self.inner.shutdown().await;
        debug!("NTH client engine shut down");
    }

    /// Returns true after shutdown.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    /// Number of currently idle persistent connections. This is primarily
    /// useful to integration tests and embedders inspecting connection reuse.
    pub async fn idle_connection_count(&self) -> usize {
        self.inner
            .pool
            .lock()
            .await
            .values()
            .map(VecDeque::len)
            .sum()
    }
}

impl Default for NthEngine {
    fn default() -> Self {
        Self::default_config()
    }
}

/// Cloneable asynchronous HTTP client handle.
#[derive(Clone)]
pub struct NthClient {
    inner: Arc<NthEngineInner>,
}

impl NthClient {
    /// Creates a client and its private engine using `config`.
    #[must_use]
    pub fn new(config: NthClientConfig) -> Self {
        NthEngine::new(config).client()
    }

    /// Creates a client using [`NthClientConfig::default`].
    #[must_use]
    pub fn default_config() -> Self {
        Self::new(NthClientConfig::default())
    }

    /// Starts a request builder.
    pub fn request(&self, method: HttpMethod, url: impl AsRef<str>) -> Result<NthRequestBuilder> {
        request_builder(self.inner.clone(), method, url)
    }

    /// Sends a `GET` request.
    pub async fn get(&self, url: impl AsRef<str>) -> Result<NthResponse> {
        self.request(HttpMethod::Get, url)?.send().await
    }

    /// Sends a `HEAD` request.
    pub async fn head(&self, url: impl AsRef<str>) -> Result<NthResponse> {
        self.request(HttpMethod::Head, url)?.send().await
    }

    /// Sends an `OPTIONS` request.
    pub async fn options(&self, url: impl AsRef<str>) -> Result<NthResponse> {
        self.request(HttpMethod::Options, url)?.send().await
    }

    /// Sends a `DELETE` request.
    pub async fn delete(&self, url: impl AsRef<str>) -> Result<NthResponse> {
        self.request(HttpMethod::Delete, url)?.send().await
    }

    /// Starts a `POST` request builder.
    pub fn post(&self, url: impl AsRef<str>) -> Result<NthRequestBuilder> {
        self.request(HttpMethod::Post, url)
    }

    /// Starts a `PUT` request builder.
    pub fn put(&self, url: impl AsRef<str>) -> Result<NthRequestBuilder> {
        self.request(HttpMethod::Put, url)
    }

    /// Starts a `PATCH` request builder.
    pub fn patch(&self, url: impl AsRef<str>) -> Result<NthRequestBuilder> {
        self.request(HttpMethod::Extension("PATCH".to_owned()), url)
    }

    /// Closes all idle pooled connections and rejects new transactions.
    pub async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
}

impl Default for NthClient {
    fn default() -> Self {
        Self::default_config()
    }
}

/// Builder for one client transaction.
pub struct NthRequestBuilder {
    inner: Arc<NthEngineInner>,
    method: HttpMethod,
    url: Url,
    headers: Vec<HttpHeader>,
    body: Bytes,
    chunked: bool,
    close: Option<bool>,
}

impl NthRequestBuilder {
    /// Appends a typed request header.
    #[must_use]
    pub fn header(mut self, header: HttpHeader) -> Self {
        self.headers.push(header);
        self
    }

    /// Replaces the request body.
    #[must_use]
    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    /// Uses chunked transfer coding for the request body.
    #[must_use]
    pub fn chunked(mut self, enabled: bool) -> Self {
        self.chunked = enabled;
        self
    }

    /// Uses chunked transfer coding and replaces the request body.
    #[must_use]
    pub fn chunked_body(mut self, body: impl Into<Bytes>) -> Self {
        self.chunked = true;
        self.body = body.into();
        self
    }

    /// Overrides the engine keep-alive behavior for this transaction.
    #[must_use]
    pub fn connection_close(mut self, close: bool) -> Self {
        self.close = Some(close);
        self
    }

    /// Executes the transaction. Dropping the returned future cancels the
    /// transaction; no response callback is delivered after cancellation.
    pub async fn send(self) -> Result<NthResponse> {
        let timeout = self.inner.config.request_timeout;
        let inner = self.inner.clone();
        let operation = execute_with_redirects(
            inner.clone(),
            self.method,
            self.url,
            self.headers,
            self.body,
            self.chunked,
            self.close,
        );
        match tokio::time::timeout(timeout, operation).await {
            Ok(result) => result,
            Err(_) => Err(NthError::RequestTimeout(timeout)),
        }
    }
}

fn host_header(url: &Url) -> Result<Host> {
    let host = url.host.as_deref().ok_or(NthError::MissingHost)?;
    let port = url.port.as_deref().filter(|port| !port.is_empty());
    Ok(Host::new(
        host.as_bytes().to_vec(),
        port.map(|port| port.as_bytes().to_vec()),
    ))
}

fn origin_form(url: &Url) -> String {
    let mut origin = url.clone();
    http_strip_hostport(&mut origin);
    let text = origin.to_string();
    if text.is_empty() {
        "/".to_owned()
    } else {
        text
    }
}

fn absolute_form(url: &Url) -> String {
    let mut absolute = url.clone();
    absolute.fragment = None;
    absolute.to_string()
}

fn method_can_have_implicit_empty_body(method: &HttpMethod) -> bool {
    matches!(method, HttpMethod::Post | HttpMethod::Put)
        || method.as_str().eq_ignore_ascii_case("PATCH")
}

struct RequestParts {
    headers: Vec<HttpHeader>,
    body: Bytes,
    chunked: bool,
    close: bool,
}

fn prepare_request_message(
    method: &HttpMethod,
    url: &Url,
    parts: RequestParts,
    user_agent: &str,
    absolute_target: bool,
) -> Result<HttpMessage> {
    let RequestParts {
        headers,
        body,
        chunked,
        close,
    } = parts;
    let target = if absolute_target {
        absolute_form(url)
    } else {
        origin_form(url)
    };
    let mut message = HttpMessage::request(method.clone(), target)?;
    for header in headers {
        message.push_header(header);
    }

    if message.host().is_none() {
        message.push_header(HttpHeader::Host(host_header(url)?));
    }
    if !user_agent.is_empty() && message.header_named(b"User-Agent").is_none() {
        if !valid_http_field_value(user_agent) {
            return Err(NthError::InvalidHeaderValue("User-Agent".to_owned()));
        }
        message.push_header(HttpHeader::UserAgent(UserAgent::new(
            user_agent.as_bytes().to_vec(),
        )));
    }

    if chunked && message.transfer_encoding().is_none() {
        message.push_header(HttpHeader::TransferEncoding(TransferEncoding::new(vec![
            b"chunked".to_vec(),
        ])));
    }

    let has_manual_framing =
        message.content_length().is_some() || message.transfer_encoding().is_some();
    if chunked
        || has_manual_framing
        || !body.is_empty()
        || method_can_have_implicit_empty_body(method)
    {
        message.set_body(body)?;
    }

    if close {
        message
            .headers
            .retain(|header| !matches!(header, HttpHeader::Connection(_)));
        message.push_header(HttpHeader::Connection(Connection::new(vec![
            b"close".to_vec()
        ])));
    }
    Ok(message)
}

async fn connect_tcp(host: &str, port: u16) -> Result<TcpStream> {
    let mut last_error = None;
    let mut resolved = false;
    for address in lookup_host((host, port)).await? {
        resolved = true;
        match TcpStream::connect(address).await {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    if let Some(error) = last_error {
        Err(error.into())
    } else if resolved {
        unreachable!()
    } else {
        Err(NthError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no addresses resolved for {host}:{port}"),
        )))
    }
}

async fn connect_tls(
    tcp: TcpStream,
    endpoint: &Endpoint,
    config: &NthClientConfig,
) -> Result<BoxIoStream> {
    let client_config = config
        .tls_client_config
        .clone()
        .ok_or(NthError::MissingTlsClientConfig)?;
    let server_name =
        ServerName::try_from(endpoint.host.clone()).map_err(|_| NthError::InvalidUrl {
            url: endpoint.host.clone(),
            reason: "invalid TLS server name".to_owned(),
        })?;
    let stream = TlsConnector::from(client_config)
        .connect(server_name, tcp)
        .await?;
    Ok(Box::pin(stream))
}

async fn read_connect_response<S>(stream: &mut S) -> Result<NthResponse>
where
    S: AsyncRead + Unpin,
{
    let mut parser = WireParser::new(MAX_MESSAGE_SIZE, MAX_MESSAGE_SIZE);
    let mut buffer = [0_u8; READ_BUFFER_SIZE];
    loop {
        if let Some(message) = parser.next_response(true, false)? {
            return Ok(NthResponse {
                message: message.message,
            });
        }
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return match parser.next_response(true, true)? {
                Some(message) => Ok(NthResponse {
                    message: message.message,
                }),
                None => Err(NthError::ConnectionClosed),
            };
        }
        parser.feed(&buffer[..read])?;
    }
}

fn connect_authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn establish_connect_tunnel(
    tcp: &mut TcpStream,
    target: &Endpoint,
    user_agent: &str,
) -> Result<()> {
    let authority = connect_authority(&target.host, target.port);
    if !valid_http_field_value(user_agent) {
        return Err(NthError::InvalidHeaderValue("User-Agent".to_owned()));
    }
    let request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {user_agent}\r\n\r\n"
    );
    tcp.write_all(request.as_bytes()).await?;
    tcp.flush().await?;
    let response = read_connect_response(tcp).await?;
    match response.status() {
        Some(200..=299) => Ok(()),
        Some(status) => Err(NthError::Proxy(format!(
            "CONNECT tunnel failed with status {status}"
        ))),
        None => Err(NthError::Proxy("proxy returned no response".to_owned())),
    }
}

async fn connect_target(
    target: &Endpoint,
    proxy: Option<&Endpoint>,
    config: &NthClientConfig,
) -> Result<BoxIoStream> {
    let connect_to = proxy.unwrap_or(target);
    let mut tcp = connect_tcp(&connect_to.host, connect_to.port).await?;
    if proxy.is_some() && target.secure {
        establish_connect_tunnel(&mut tcp, target, &config.user_agent).await?;
    }
    if target.secure {
        connect_tls(tcp, target, config).await
    } else {
        Ok(Box::pin(tcp))
    }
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

fn response_requires_close(message: &HttpMessage, close_delimited: bool) -> bool {
    if close_delimited || connection_contains(message, b"close") {
        return true;
    }
    let version = message.start_line.status().map(|status| &status.version);
    matches!(version, Some(HttpVersion::Http10)) && !connection_contains(message, b"keep-alive")
}

fn method_is_idempotent(method: &HttpMethod) -> bool {
    matches!(
        method,
        HttpMethod::Get
            | HttpMethod::Head
            | HttpMethod::Options
            | HttpMethod::Put
            | HttpMethod::Delete
            | HttpMethod::Trace
    )
}

fn retrying_stale_connection_is_safe(method: &HttpMethod, error: &NthError) -> bool {
    method_is_idempotent(method)
        && matches!(
            error,
            NthError::ConnectionClosed | NthError::Io(_) | NthError::Tls(_)
        )
}

async fn read_response<S>(
    stream: &mut S,
    method: &HttpMethod,
    max_body_size: usize,
) -> Result<(NthResponse, bool)>
where
    S: AsyncRead + Unpin,
{
    let head_response = matches!(method, HttpMethod::Head);
    let mut parser = WireParser::new(max_body_size.saturating_add(64 * 1024), max_body_size);
    let mut buffer = [0_u8; READ_BUFFER_SIZE];

    loop {
        if let Some(wire) = parser.next_response(head_response, false)? {
            let status = wire
                .message
                .start_line
                .status()
                .map(|status| status.status)
                .ok_or_else(|| NthError::InvalidResponse("expected a status line".to_owned()))?;
            if (100..200).contains(&status) {
                trace!(status, "skipping informational response");
                continue;
            }
            let mut close = response_requires_close(&wire.message, wire.close_delimited);
            if head_response && parser.buffered_len() != 0 {
                // A server that incorrectly emits bytes after a HEAD response
                // has desynchronized the stream, so it cannot be reused.
                close = true;
            }
            return Ok((
                NthResponse {
                    message: wire.message,
                },
                !close,
            ));
        }

        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return match parser.next_response(head_response, true)? {
                Some(wire) => {
                    let status = wire
                        .message
                        .start_line
                        .status()
                        .map(|status| status.status)
                        .ok_or_else(|| {
                            NthError::InvalidResponse("expected a status line".to_owned())
                        })?;
                    if (100..200).contains(&status) {
                        Err(NthError::ConnectionClosed)
                    } else {
                        Ok((
                            NthResponse {
                                message: wire.message,
                            },
                            false,
                        ))
                    }
                }
                None => Err(NthError::ConnectionClosed),
            };
        }
        parser.feed(&buffer[..read])?;
    }
}

async fn write_and_read_response(
    connection: &mut PooledConnection,
    wire: &[u8],
    method: &HttpMethod,
) -> Result<(NthResponse, bool)> {
    if let Err(error) = connection.stream.write_all(wire).await {
        trace!(%error, "client request write failed");
        return Err(error.into());
    }
    if let Err(error) = connection.stream.flush().await {
        trace!(%error, "client request flush failed");
        return Err(error.into());
    }
    read_response(
        &mut connection.stream,
        method,
        MAX_RESPONSE_BODY_SIZE,
    )
    .await
}

fn proxy_endpoint(config: &NthClientConfig) -> Result<Option<Endpoint>> {
    let Some(proxy) = &config.default_proxy else {
        return Ok(None);
    };
    if proxy.scheme != UrlScheme::Http {
        return Err(NthError::Proxy(
            "only plain http:// proxy URLs are supported".to_owned(),
        ));
    }
    Endpoint::from_url(proxy).map(Some)
}

async fn single_exchange(
    inner: Arc<NthEngineInner>,
    method: HttpMethod,
    url: Url,
    headers: Vec<HttpHeader>,
    body: Bytes,
    chunked: bool,
    close_override: Option<bool>,
) -> Result<NthResponse> {
    if inner.closed.load(Ordering::SeqCst) {
        return Err(NthError::Closed);
    }

    let target = Endpoint::from_url(&url)?;
    let proxy = proxy_endpoint(&inner.config)?;
    let key = PoolKey {
        target: target.clone(),
        proxy: proxy.clone(),
    };
    let semaphore = inner.semaphore_for(&key).await;
    let _permit = semaphore.acquire().await.map_err(|_| NthError::Closed)?;

    let close = close_override.unwrap_or(!inner.config.keep_alive);
    let message = prepare_request_message(
        &method,
        &url,
        RequestParts {
            headers,
            body,
            chunked,
            close,
        },
        &inner.config.user_agent,
        proxy.is_some() && !target.secure,
    )?;
    validate_encoded_headers(&message.headers)?;
    let request_will_close = close || connection_contains(&message, b"close");
    let wire = message.encode();

    let (mut connection, reused_connection) = match inner.checkout(&key).await? {
        Some(connection) => (connection, true),
        None => (
            PooledConnection {
                stream: connect_target(&target, proxy.as_ref(), &inner.config).await?,
            },
            false,
        ),
    };

    let first_attempt = write_and_read_response(&mut connection, &wire, &method).await;
    let (response, reusable, connection) = match first_attempt {
        Ok((response, reusable)) => (response, reusable, connection),
        Err(error) if reused_connection && retrying_stale_connection_is_safe(&method, &error) => {
            trace!(%error, "retrying idempotent request on a fresh connection");
            let mut fresh = PooledConnection {
                stream: connect_target(&target, proxy.as_ref(), &inner.config).await?,
            };
            let (response, reusable) = write_and_read_response(&mut fresh, &wire, &method).await?;
            (response, reusable, fresh)
        }
        Err(error) => return Err(error),
    };
    if reusable && inner.config.keep_alive && !request_will_close {
        inner.return_connection(key, connection).await;
    }
    Ok(response)
}

fn redirect_location(response: &NthResponse) -> Option<Url> {
    response
        .message
        .headers
        .iter()
        .find_map(|header| match header {
            HttpHeader::Location(Location { url }) => Some(url.clone()),
            _ => None,
        })
}

fn location_path_reference(location: &Url) -> String {
    let mut reference = String::new();
    if location.host.is_some() && !location.root {
        // Sofia's URL parser treats the first segment of a schemeless
        // relative reference as a host-like authority component. In HTTP
        // `Location`, only `//host` is a network-path reference, so recombine
        // that component into the relative path here.
        if let Some(host) = &location.host {
            reference.push_str(host);
        }
        if let Some(port) = &location.port {
            reference.push(':');
            reference.push_str(port);
        }
        if let Some(path) = &location.path {
            reference.push('/');
            reference.push_str(path);
        }
    } else {
        if location.root {
            reference.push('/');
        }
        if let Some(path) = &location.path {
            reference.push_str(path);
        }
    }
    if let Some(params) = &location.params {
        reference.push(';');
        reference.push_str(params);
    }
    reference
}

fn remove_last_path_segment(output: &mut String) {
    if let Some(index) = output.rfind('/') {
        output.truncate(index);
    } else {
        output.clear();
    }
}

/// RFC 3986 section 5.2.4 dot-segment removal for merged HTTP paths.
fn remove_dot_segments(path: &str) -> String {
    let mut input = path.to_owned();
    let mut output = String::new();

    while !input.is_empty() {
        if input.starts_with("../") {
            input.drain(..3);
        } else if input.starts_with("./") {
            input.drain(..2);
        } else if input.starts_with("/./") {
            input.replace_range(..3, "/");
        } else if input == "/." {
            input.replace_range(.., "/");
        } else if input.starts_with("/../") {
            input.replace_range(..4, "/");
            remove_last_path_segment(&mut output);
        } else if input == "/.." {
            input.replace_range(.., "/");
            remove_last_path_segment(&mut output);
        } else if input == "." || input == ".." {
            input.clear();
        } else {
            let search_start = usize::from(input.starts_with('/'));
            let segment_end = input[search_start..]
                .find('/')
                .map(|index| search_start + index)
                .unwrap_or(input.len());
            output.push_str(&input[..segment_end]);
            input.drain(..segment_end);
        }
    }

    output
}

fn merge_redirect_path(base: &Url, reference_path: &str) -> String {
    if reference_path.starts_with('/') {
        return remove_dot_segments(reference_path);
    }
    let base_path = if base.root || base.path.is_some() {
        format!("/{}", base.path.as_deref().unwrap_or_default())
    } else {
        "/".to_owned()
    };
    if reference_path.is_empty() {
        return base_path;
    }
    let directory = match base_path.rfind('/') {
        Some(index) => &base_path[..=index],
        None => "/",
    };
    let mut merged = directory.to_owned();
    merged.push_str(reference_path);
    if merged.is_empty() {
        merged.push('/');
    }
    remove_dot_segments(&merged)
}

fn resolve_redirect(base: &Url, location: &Url) -> Result<Url> {
    let mut authority_redirect = location.clone();
    authority_redirect.fragment = None;
    if matches!(
        authority_redirect.scheme,
        UrlScheme::Http | UrlScheme::Https
    ) && authority_redirect.host.is_some()
    {
        Endpoint::from_url(&authority_redirect)?;
        return Ok(authority_redirect);
    }

    if authority_redirect.host.is_some() && authority_redirect.root {
        // Network-path reference (`//host/path`): inherit only the scheme.
        authority_redirect.set_scheme(base.scheme.clone());
        Endpoint::from_url(&authority_redirect)?;
        return Ok(authority_redirect);
    }

    let reference_path = location_path_reference(location);
    let merged = merge_redirect_path(base, &reference_path);
    let mut redirected = Url::new(base.scheme.clone());
    redirected.user = base.user.clone();
    redirected.password = base.password.clone();
    redirected.host = base.host.clone();
    redirected.port = base.port.clone();
    redirected.root = true;
    redirected.path = Some(merged.trim_start_matches('/').to_owned());
    // RFC 3986 reference resolution inherits the base query only when the
    // reference does not replace the path.
    redirected.headers = if reference_path.is_empty() {
        location.headers.clone().or_else(|| base.headers.clone())
    } else {
        location.headers.clone()
    };
    Endpoint::from_url(&redirected)?;
    Ok(redirected)
}

fn is_redirect(status: u32) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn strip_cross_origin_headers(headers: &mut Vec<HttpHeader>) {
    headers.retain(|header| {
        !matches!(
            header,
            HttpHeader::Authorization(_)
                | HttpHeader::ProxyAuthorization(_)
                | HttpHeader::Cookie(_)
                | HttpHeader::Host(_)
        )
    });
}

async fn execute_with_redirects(
    inner: Arc<NthEngineInner>,
    mut method: HttpMethod,
    mut url: Url,
    mut headers: Vec<HttpHeader>,
    mut body: Bytes,
    mut chunked: bool,
    close: Option<bool>,
) -> Result<NthResponse> {
    let mut followed = 0usize;
    loop {
        let response = single_exchange(
            inner.clone(),
            method.clone(),
            url.clone(),
            headers.clone(),
            body.clone(),
            chunked,
            close,
        )
        .await?;
        let Some(status) = response.status() else {
            return Err(NthError::InvalidResponse(
                "expected a status line".to_owned(),
            ));
        };
        if inner.config.max_redirects == 0 || !is_redirect(status) {
            return Ok(response);
        }
        let Some(location) = redirect_location(&response) else {
            return Ok(response);
        };
        if followed >= inner.config.max_redirects {
            return Err(NthError::TooManyRedirects(inner.config.max_redirects));
        }
        followed += 1;
        let previous_endpoint = Endpoint::from_url(&url)?;
        url = resolve_redirect(&url, &location)?;
        if Endpoint::from_url(&url)? != previous_endpoint {
            // Never forward caller-supplied credentials or a stale authority
            // to a different origin.
            strip_cross_origin_headers(&mut headers);
        }
        if (status == 303 || (matches!(status, 301 | 302) && method == HttpMethod::Post))
            && method != HttpMethod::Head
        {
            method = HttpMethod::Get;
            body = Bytes::new();
            chunked = false;
            headers.retain(|header| {
                !matches!(
                    header,
                    HttpHeader::ContentLength(_) | HttpHeader::TransferEncoding(_)
                )
            });
        }
        trace!(status, redirect = %url, "following HTTP redirect");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_form_strips_authority_and_keeps_query() {
        let url = Url::parse("http://example.com:8080/a/b?x=1#fragment").unwrap();
        assert_eq!(origin_form(&url), "/a/b?x=1");
    }

    #[test]
    fn relative_redirect_resolution_merges_paths() {
        let base = Url::parse("http://example.com/a/b?old=1").unwrap();
        let location = Url::parse("c?new=1").unwrap();
        let resolved = resolve_redirect(&base, &location).unwrap();
        assert_eq!(resolved.to_string(), "http://example.com/a/c?new=1");
    }

    #[test]
    fn absolute_path_redirect_resolution_replaces_path_and_query() {
        let base = Url::parse("http://example.com/a/b?old=1").unwrap();
        let location = Url::parse("/c").unwrap();
        let resolved = resolve_redirect(&base, &location).unwrap();
        assert_eq!(resolved.to_string(), "http://example.com/c");
    }

    #[test]
    fn query_only_redirect_resolution_keeps_base_path() {
        let base = Url::parse("http://example.com/a/b?old=1").unwrap();
        let location = Url::parse("?new=1").unwrap();
        let resolved = resolve_redirect(&base, &location).unwrap();
        assert_eq!(resolved.to_string(), "http://example.com/a/b?new=1");
    }

    #[test]
    fn redirect_resolution_removes_dot_segments() {
        let base = Url::parse("http://a/b/c/d;p?q").unwrap();
        for (reference, expected) in [
            ("../g", "http://a/b/g"),
            ("./g", "http://a/b/c/g"),
            ("g/./h", "http://a/b/c/g/h"),
            ("g/../h", "http://a/b/c/h"),
        ] {
            let location = Url::parse(reference).unwrap();
            let resolved = resolve_redirect(&base, &location).unwrap();
            assert_eq!(resolved.to_string(), expected, "reference {reference}");
        }
        assert_eq!(remove_dot_segments("/a/b/c/./../../g"), "/a/g");
    }

    #[test]
    fn network_path_redirect_inherits_only_scheme() {
        let base = Url::parse("https://example.com/a/b?old=1").unwrap();
        let location = Url::parse("//example.net/x?new=1#fragment").unwrap();
        let resolved = resolve_redirect(&base, &location).unwrap();
        assert_eq!(resolved.to_string(), "https://example.net/x?new=1");
    }

    #[test]
    fn cross_origin_redirect_strips_credentials_and_stale_host() {
        let mut headers = vec![
            HttpHeader::parse(b"Authorization", b"Bearer token").unwrap(),
            HttpHeader::parse(b"Cookie", b"session=secret").unwrap(),
            HttpHeader::parse(b"Host", b"old.example").unwrap(),
            HttpHeader::parse(b"User-Agent", b"test-agent").unwrap(),
        ];
        strip_cross_origin_headers(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].name(), b"User-Agent");
    }
}
