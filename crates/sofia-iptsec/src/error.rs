//! Error type for authentication parsing, generation, and verification.

/// Result type used by `sofia-iptsec`.
pub type Result<T> = std::result::Result<T, IptsecError>;

/// Errors returned by the IPTSEC authentication helpers.
#[derive(Debug, thiserror::Error)]
pub enum IptsecError {
    /// A required digest parameter was absent.
    #[error("missing digest parameter `{0}`")]
    MissingParameter(&'static str),
    /// The digest algorithm is not implemented by this crate.
    #[error("unsupported digest algorithm `{0}`")]
    UnsupportedAlgorithm(String),
    /// The quality-of-protection value is not implemented by this crate.
    #[error("unsupported digest qop `{0}`")]
    UnsupportedQop(String),
    /// A digest parameter had malformed contents.
    #[error("invalid digest parameter `{name}`")]
    InvalidParameter {
        /// Parameter name.
        name: &'static str,
    },
    /// An authentication header did not have the expected scheme or shape.
    #[error("invalid authentication header: {0}")]
    InvalidAuthHeader(String),
    /// Basic credentials could not be decoded as `user:password`.
    #[error("invalid Basic credentials")]
    InvalidBasicCredentials,
    /// Text required by an authentication operation was not valid UTF-8.
    #[error("invalid UTF-8 in {context}")]
    InvalidUtf8 {
        /// What was being decoded.
        context: &'static str,
    },
    /// The message did not contain a request line.
    #[error("message is not a request")]
    NotRequest,
    /// No stored credentials match the authentication challenge.
    #[error("missing credentials for authentication challenge")]
    MissingCredentials,
    /// The authentication scheme is not implemented by this crate.
    #[error("unsupported authentication scheme `{0}`")]
    UnsupportedScheme(String),
    /// The password database could not be read.
    #[error("password database `{path}`: {source}")]
    PasswordDatabaseIo {
        /// Database path.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A password database line was malformed.
    #[error("malformed password database entry `{0}`")]
    MalformedPasswordEntry(String),
}
