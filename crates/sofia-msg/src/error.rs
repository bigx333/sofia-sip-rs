//! Error type for message parsing and serialization.

use thiserror::Error;

/// Errors returned by the safe Sofia message parser port.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum MsgError {
    /// More input is required before a streaming message can be completed.
    #[error("incomplete message")]
    IncompleteMessage,
    /// The input ended before a complete message or body was received.
    #[error("truncated message: expected {expected} bytes, have {available}")]
    TruncatedMessage {
        /// Bytes required by the framing.
        expected: usize,
        /// Bytes available in the input.
        available: usize,
    },
    /// The request or status line is malformed.
    #[error("invalid start line")]
    InvalidStartLine,
    /// A header line is malformed.
    #[error("invalid header")]
    InvalidHeader,
    /// A header name is missing or contains non-token bytes.
    #[error("invalid header name")]
    InvalidHeaderName,
    /// A token production was expected.
    #[error("invalid token")]
    InvalidToken,
    /// A quoted string is malformed or unterminated.
    #[error("invalid quoted string")]
    InvalidQuotedString,
    /// A comment is malformed or unterminated.
    #[error("invalid comment")]
    InvalidComment,
    /// A parameter or parameter list is malformed.
    #[error("invalid parameter list")]
    InvalidParams,
    /// A numeric field is malformed or outside its representable range.
    #[error("invalid numeric field")]
    InvalidNumber,
    /// An HTTP/SIP date or delta-seconds field is malformed.
    #[error("invalid date")]
    InvalidDate,
    /// A media type is malformed.
    #[error("invalid media type")]
    InvalidMediaType,
    /// A multipart body is malformed or its closing delimiter is missing.
    #[error("invalid multipart body")]
    InvalidMultipart,
    /// Chunked transfer coding is malformed.
    #[error("invalid chunked body")]
    InvalidChunkedBody,
    /// Structured text was not valid UTF-8 where a UTF-8 string is required.
    #[error("invalid UTF-8 in {context}")]
    InvalidUtf8 {
        /// Component containing invalid UTF-8.
        context: &'static str,
    },
    /// Input remained after the end of a field that must be fully consumed.
    #[error("trailing input")]
    TrailingInput,
    /// A message exceeds the configured maximum size.
    #[error("message too large: {size} bytes exceeds limit {max}")]
    MessageTooLarge {
        /// Message size in bytes.
        size: usize,
        /// Configured maximum size in bytes.
        max: usize,
    },
}

/// Convenient result alias used by this crate.
pub type Result<T> = std::result::Result<T, MsgError>;
