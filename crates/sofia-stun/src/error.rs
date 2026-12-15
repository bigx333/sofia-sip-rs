//! Error type used by the STUN codec, discovery, client, and mini server.

use std::io;

use sofia_sresolv::SresError;
use thiserror::Error;

/// Error returned by STUN packet processing and asynchronous STUN operations.
#[derive(Debug, Error)]
pub enum StunError {
    /// A STUN packet or attribute could not be decoded.
    #[error("STUN packet decode error: {0}")]
    Decode(String),
    /// A STUN packet or attribute could not be encoded.
    #[error("STUN packet encode error: {0}")]
    Encode(String),
    /// A message requiring MESSAGE-INTEGRITY did not contain that attribute.
    #[error("MESSAGE-INTEGRITY attribute is missing")]
    IntegrityMissing,
    /// The received HMAC-SHA1 digest did not match the message contents.
    #[error("MESSAGE-INTEGRITY verification failed")]
    IntegrityMismatch,
    /// A message requiring FINGERPRINT did not contain that attribute.
    #[error("FINGERPRINT attribute is missing")]
    FingerprintMissing,
    /// The received CRC-32 fingerprint did not match the message contents.
    #[error("FINGERPRINT verification failed")]
    FingerprintMismatch,
    /// The STUN server returned a Binding Error Response.
    #[error("STUN server returned error {code} {reason:?}")]
    ErrorResponse {
        /// Numeric STUN error code.
        code: u16,
        /// UTF-8 reason phrase carried in ERROR-CODE.
        reason: String,
    },
    /// No matching response was received before retransmission was exhausted.
    #[error("STUN request timed out after {attempts} attempt(s)")]
    Timeout {
        /// Total number of transmissions attempted, including the first one.
        attempts: usize,
    },
    /// An asynchronous socket operation failed.
    #[error("network error while {context}: {source}")]
    Network {
        /// Operation being performed.
        context: &'static str,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// DNS-based STUN server discovery failed.
    #[error("STUN DNS discovery failed: {0}")]
    Dns(#[from] SresError),
    /// DNS completed but no usable STUN SRV target was found.
    #[error("no STUN server SRV records were found for {0:?}")]
    NoServer(String),
    /// A requested operation is not valid for the selected wire format or state.
    #[error("invalid STUN operation: {0}")]
    InvalidOperation(String),
}

/// Result type used throughout this crate.
pub type Result<T> = std::result::Result<T, StunError>;

impl StunError {
    pub(crate) fn decode(message: impl Into<String>) -> Self {
        Self::Decode(message.into())
    }

    pub(crate) fn encode(message: impl Into<String>) -> Self {
        Self::Encode(message.into())
    }

    pub(crate) fn network(context: &'static str, source: io::Error) -> Self {
        Self::Network { context, source }
    }
}
