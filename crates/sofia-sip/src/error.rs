//! Error types for SIP parsing and serialization.

use thiserror::Error;

/// Errors returned by the SIP parser and typed header parsers.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum SipError {
    /// The wire-level message framing or header unfolding failed.
    #[error(transparent)]
    Message(#[from] sofia_msg::MsgError),
    /// The request URI or a URI inside a header is malformed.
    #[error(transparent)]
    Url(#[from] sofia_url::UrlError),
    /// The request or status line is malformed.
    #[error("invalid SIP start line")]
    InvalidStartLine,
    /// The named header is malformed.
    #[error("invalid SIP header `{name}`")]
    InvalidHeader {
        /// Canonical header name.
        name: String,
    },
    /// A singleton header appeared more than once.
    #[error("duplicate singleton SIP header `{name}`")]
    DuplicateHeader {
        /// Canonical header name.
        name: String,
    },
    /// A SIP method, version, or transport token is malformed.
    #[error("invalid SIP token")]
    InvalidToken,
    /// A numeric SIP field is malformed or outside its representable range.
    #[error("invalid SIP numeric field")]
    InvalidNumber,
    /// Input remained after a complete SIP production.
    #[error("trailing input in SIP production")]
    TrailingInput,
    /// Structured text was not valid UTF-8 where the SIP grammar requires text.
    #[error("invalid UTF-8 in {context}")]
    InvalidUtf8 {
        /// Component containing invalid UTF-8.
        context: &'static str,
    },
}

/// Convenient result alias used by this crate.
pub type Result<T> = std::result::Result<T, SipError>;

/// A non-fatal typed-header parse failure retained in upstream style.
///
/// Sofia-SIP keeps malformed known headers on an error list and continues
/// parsing the rest of a message. [`crate::message::SipMessage::parse`]
/// follows that model; [`crate::message::SipMessage::parse_strict`] turns
/// these entries into a hard error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderParseError {
    /// Canonical header name that failed typed parsing.
    pub name: String,
    /// Unfolded header value that could not be parsed.
    pub value: Vec<u8>,
    /// Underlying parser error.
    pub error: SipError,
}
