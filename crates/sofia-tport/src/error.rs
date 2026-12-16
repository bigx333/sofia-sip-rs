//! Error type for the transport layer.

use std::net::SocketAddr;

use thiserror::Error;

/// Errors returned by Sofia transport operations.
#[derive(Debug, Error)]
pub enum TportError {
    /// A transport name or address string was malformed.
    #[error("invalid transport name: {0}")]
    InvalidName(String),
    /// The requested transport protocol is not implemented by this crate.
    #[error("unsupported transport protocol `{0}`")]
    UnsupportedProtocol(String),
    /// A host is required but missing.
    #[error("transport name has no host")]
    MissingHost,
    /// A port is required but missing.
    #[error("transport name has no port")]
    MissingPort,
    /// A socket address could not be resolved.
    #[error("could not resolve `{host}:{port}`: {reason}")]
    Resolution {
        /// Host name or address.
        host: String,
        /// Port number.
        port: u16,
        /// Resolution error or explanation.
        reason: String,
    },
    /// A message exceeded a configured size limit.
    #[error("message too large: {size} bytes exceeds limit {max}")]
    MessageTooLarge {
        /// Message size in bytes.
        size: usize,
        /// Configured maximum size.
        max: usize,
    },
    /// TLS configuration required for this operation was absent.
    #[error("missing TLS {side} configuration")]
    MissingTlsConfig {
        /// Which side's configuration is missing (`server` or `client`).
        side: &'static str,
    },
    /// A DNS name or IP address could not be represented as a TLS server name.
    #[error("invalid TLS server name `{0}`")]
    InvalidServerName(String),
    /// The transport has been shut down.
    #[error("transport is closed")]
    Closed,
    /// No connection exists for the requested peer.
    #[error("no connection to {0}")]
    ConnectionNotFound(SocketAddr),
    /// The event or handler channel is closed.
    #[error("transport channel is closed")]
    ChannelClosed,
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// SIP/HTTP message framing error.
    #[error("message framing error: {0}")]
    Message(#[from] sofia_msg::MsgError),
    /// TLS error.
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    /// Certificate generation or conversion error.
    #[error("certificate error: {0}")]
    Certificate(String),
    /// Certificate generation error from `rcgen`.
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    /// WebSocket error.
    #[error("WebSocket error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),
    /// The server did not negotiate the RFC 7118 `sip` WebSocket subprotocol.
    #[error("WebSocket server did not negotiate the `sip` subprotocol")]
    MissingSipSubprotocol,
}

/// Convenient result alias used by this crate.
pub type Result<T> = std::result::Result<T, TportError>;
