//! Error type for the HTTP transaction engine.

use std::time::Duration;

use thiserror::Error;

/// Errors returned by NTH client and server operations.
#[derive(Debug, Error)]
pub enum NthError {
    /// A URL could not be parsed or is not valid for the operation.
    #[error("invalid URL `{url}`: {reason}")]
    InvalidUrl {
        /// URL text or component being parsed.
        url: String,
        /// Parser or validation detail.
        reason: String,
    },
    /// Only HTTP and HTTPS URLs are supported by the transaction engine.
    #[error("unsupported URL scheme `{0}`")]
    UnsupportedScheme(String),
    /// The URL did not contain a host.
    #[error("URL has no host")]
    MissingHost,
    /// The URL port was absent, malformed, or outside the TCP port range.
    #[error("invalid port `{0}`")]
    InvalidPort(String),
    /// A client transaction did not complete within its configured timeout.
    #[error("request timed out after {0:?}")]
    RequestTimeout(Duration),
    /// A server-side request did not arrive within the configured timeout.
    #[error("server request timed out")]
    ServerRequestTimeout,
    /// A complete or incomplete message exceeded the configured wire-size cap.
    #[error("message too large: {size} bytes exceeds limit {max}")]
    MessageTooLarge {
        /// Message size in bytes.
        size: usize,
        /// Configured maximum size.
        max: usize,
    },
    /// A message body exceeded the configured body-size cap.
    #[error("body too large: {size} bytes exceeds limit {max}")]
    BodyTooLarge {
        /// Body size in bytes.
        size: usize,
        /// Configured maximum size.
        max: usize,
    },
    /// The peer closed the stream before a complete message was available.
    #[error("connection closed unexpectedly")]
    ConnectionClosed,
    /// The engine or server has been shut down.
    #[error("HTTP transaction engine is closed")]
    Closed,
    /// The peer sent bytes that are not a valid HTTP request.
    #[error("invalid HTTP request: {0}")]
    InvalidRequest(String),
    /// The peer sent bytes that are not a valid HTTP response.
    #[error("invalid HTTP response: {0}")]
    InvalidResponse(String),
    /// A configured or constructed header value contains characters that
    /// cannot be represented safely in an HTTP field value.
    #[error("invalid `{0}` header value")]
    InvalidHeaderValue(String),
    /// A route or virtual-host registration was malformed or conflicted.
    #[error("invalid route `{0}`")]
    InvalidRoute(String),
    /// The configured redirect limit was exhausted.
    #[error("redirect limit of {0} was exhausted")]
    TooManyRedirects(usize),
    /// A TLS client configuration was required but not present.
    #[error("missing TLS client configuration")]
    MissingTlsClientConfig,
    /// A TLS server configuration was required but not present.
    #[error("missing TLS server configuration")]
    MissingTlsServerConfig,
    /// The HTTP proxy URL or proxy response is not supported.
    #[error("HTTP proxy error: {0}")]
    Proxy(String),
    /// HTTP message construction or typed-header parsing failed.
    #[error("HTTP error: {0}")]
    Http(#[from] sofia_http::HttpError),
    /// Protocol-neutral message framing failed.
    #[error("message framing error: {0}")]
    Message(#[from] sofia_msg::MsgError),
    /// Transport-layer error.
    #[error("transport error: {0}")]
    Transport(#[from] sofia_tport::TportError),
    /// TLS negotiation or certificate verification failed.
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenient result alias used by this crate.
pub type Result<T> = std::result::Result<T, NthError>;
