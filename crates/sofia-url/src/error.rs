//! Error type for URL parsing and manipulation.

use thiserror::Error;

/// Errors returned when parsing or sanitizing a URL.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UrlError {
    /// A percent escape is truncated or does not contain two hexadecimal
    /// digits.
    #[error("invalid percent escape in URL {component}")]
    InvalidPercentEscape {
        /// Component in which the bad escape occurred.
        component: &'static str,
    },
    /// A component contains a character rejected by Sofia-SIP's canonical
    /// URL grammar.
    #[error("invalid character in URL {component}")]
    InvalidCharacter {
        /// Component containing the invalid character.
        component: &'static str,
    },
    /// SIP, SIPS, IM, and PRES URLs require a host part.
    #[error("URL scheme requires a host")]
    MissingHost,
    /// The host or authority part is malformed.
    #[error("malformed URL authority")]
    MalformedAuthority,
    /// A numeric or wildcard port was expected.
    #[error("invalid URL port")]
    InvalidPort,
    /// The URL suffix ordering is malformed.
    #[error("malformed URL suffix")]
    MalformedSuffix,
    /// Sanitization cannot infer a scheme without a host.
    #[error("cannot sanitize a URL without a host")]
    SanitizeWithoutHost,
}
