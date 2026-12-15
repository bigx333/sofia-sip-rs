//! Error type for HTTP parsing and serialization.

use sofia_msg::MsgError;
use sofia_url::UrlError;
use thiserror::Error;

/// Errors returned by the safe Sofia HTTP parser port.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum HttpError {
    /// The request line is malformed.
    #[error("invalid HTTP request line")]
    InvalidRequestLine,
    /// The status line is malformed.
    #[error("invalid HTTP status line")]
    InvalidStatusLine,
    /// The method token is malformed.
    #[error("invalid HTTP method")]
    InvalidMethod,
    /// The protocol version is malformed.
    #[error("invalid HTTP version")]
    InvalidVersion,
    /// A typed header value is malformed.
    #[error("invalid {name} header: {reason}")]
    InvalidHeader {
        /// Canonical header name.
        name: &'static str,
        /// Parser failure detail.
        reason: String,
    },
    /// A URL in a request target or header is malformed.
    #[error("invalid URL in {context}: {source}")]
    InvalidUrl {
        /// Component containing the URL.
        context: &'static str,
        /// URL parser failure.
        source: UrlError,
    },
    /// A numeric status code has no canonical or extension reason phrase in
    /// upstream `http_status_phrase()`.
    #[error("unknown HTTP status code {0}")]
    UnknownStatus(u16),
    /// `http_request_complete()` was requested for a non-request message.
    #[error("HTTP message has no request line")]
    MissingRequestLine,
    /// `http_request_complete()` requires a Host header, as upstream does.
    #[error("HTTP request has no Host header")]
    MissingHostHeader,
    /// Serialized bytes are not valid UTF-8.
    #[error("HTTP message is not valid UTF-8")]
    InvalidUtf8,
    /// The message body is too large for upstream's 32-bit content length.
    #[error("HTTP body length {0} exceeds u32::MAX")]
    BodyTooLarge(usize),
    /// Errors from the protocol-neutral message framing layer.
    #[error(transparent)]
    Message(#[from] MsgError),
}

/// Convenient result alias used by this crate.
pub type Result<T> = std::result::Result<T, HttpError>;

pub(crate) fn invalid_header(name: &'static str, error: impl std::fmt::Display) -> HttpError {
    HttpError::InvalidHeader {
        name,
        reason: error.to_string(),
    }
}

pub(crate) fn invalid_url(context: &'static str, source: UrlError) -> HttpError {
    HttpError::InvalidUrl { context, source }
}
