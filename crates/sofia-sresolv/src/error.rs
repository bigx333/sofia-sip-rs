//! Error type used by the DNS and SIP resolvers.

use std::io;

use thiserror::Error;

/// Error returned by DNS packet processing, resolver operations, and SIP
/// resolution.
#[derive(Debug, Error)]
pub enum SresError {
    /// A domain name is syntactically invalid.
    #[error("invalid domain name {name:?}: {reason}")]
    InvalidDomain {
        /// Input name, truncated by the caller when necessary.
        name: String,
        /// Human-readable validation failure.
        reason: String,
    },
    /// A domain name exceeds the DNS wire-format limit.
    #[error("domain name is too long ({len} bytes, maximum 255)")]
    NameTooLong {
        /// Wire-format or input length in bytes.
        len: usize,
    },
    /// A SIP URI or target is invalid.
    #[error("invalid SIP target: {0}")]
    InvalidUri(String),
    /// The requested or parsed SIP transport is not supported.
    #[error("unsupported SIP transport: {0}")]
    InvalidTransport(String),
    /// The resolver has no usable nameservers.
    #[error("no DNS nameservers are configured")]
    NoNameservers,
    /// The DNS server returned NXDOMAIN.
    #[error("DNS name {0:?} does not exist")]
    NoSuchName(String),
    /// The DNS name exists but has no records of the requested type.
    #[error("DNS name {name:?} has no {record_type} records")]
    NoData {
        /// Queried absolute domain name.
        name: String,
        /// Requested record type.
        record_type: &'static str,
    },
    /// No requested or scheme-compatible SIP transport can be used.
    #[error("no supported SIP transport for {0:?}")]
    NoTransport(String),
    /// The server returned a DNS error response.
    #[error("DNS response for {name:?} failed with rcode {code}")]
    Response {
        /// Queried name.
        name: String,
        /// Numeric DNS response code.
        code: u8,
    },
    /// No response was received before all configured attempts elapsed.
    #[error("DNS query for {name:?} timed out after {attempts} attempt(s)")]
    Timeout {
        /// Queried name.
        name: String,
        /// Number of query attempts made.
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
    /// A DNS packet could not be decoded.
    #[error("DNS packet decode error: {0}")]
    Decode(String),
    /// A DNS packet or name could not be encoded.
    #[error("DNS packet encode error: {0}")]
    Encode(String),
    /// A resolver configuration file or hosts file is invalid.
    #[error("resolver configuration error: {0}")]
    Config(String),
}

impl SresError {
    pub(crate) fn invalid_domain(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::InvalidDomain {
            name: name.into(),
            reason: reason.into(),
        }
    }

    pub(crate) fn decode(message: impl Into<String>) -> Self {
        Self::Decode(message.into())
    }

    pub(crate) fn encode(message: impl Into<String>) -> Self {
        Self::Encode(message.into())
    }

    pub(crate) fn network(context: &'static str, source: io::Error) -> Self {
        Self::Network { context, source }
    }

    /// Returns true when this error represents an NXDOMAIN response.
    pub fn is_no_such_name(&self) -> bool {
        matches!(self, Self::NoSuchName(_))
    }

    /// Returns true when this error represents a NODATA response or cached
    /// negative answer.
    pub fn is_no_data(&self) -> bool {
        matches!(self, Self::NoData { .. })
    }
}
