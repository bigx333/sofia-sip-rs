//! User-agent error type.

use thiserror::Error;

/// Errors returned by the high-level user agent.
#[derive(Debug, Error)]
pub enum NuaError {
    /// Configuration is internally inconsistent or contains invalid URIs.
    #[error("invalid configuration: {0}")]
    InvalidConfiguration(String),
    /// The requested operation is not valid in the handle's current state.
    #[error("invalid operation: {0}")]
    InvalidOperation(String),
    /// The handle identifier does not exist in this user agent.
    #[error("handle not found: {0}")]
    HandleNotFound(u64),
    /// The operation requires an established dialog.
    #[error("dialog not found")]
    DialogNotFound,
    /// There is no stored 401/407 challenge for `authenticate` to answer.
    #[error("no pending authentication challenge")]
    NoPendingAuthentication,
    /// SDP offer/answer processing failed.
    #[error("media negotiation failed: {0}")]
    MediaNegotiation(String),
    /// The user-agent actor stopped before accepting or completing the command.
    #[error("user agent is closed")]
    Closed,
    /// Transaction-layer failure.
    #[error(transparent)]
    Nta(#[from] sofia_nta::NtaError),
    /// SIP message or header failure.
    #[error(transparent)]
    Sip(#[from] sofia_sip::SipError),
    /// URL parsing failure.
    #[error(transparent)]
    Url(#[from] sofia_url::UrlError),
    /// SDP offer/answer engine failure.
    #[error(transparent)]
    Soa(#[from] sofia_soa::SoaError),
    /// Authentication failure.
    #[error(transparent)]
    Iptsec(#[from] sofia_iptsec::IptsecError),
    /// Transport binding failure.
    #[error(transparent)]
    Tport(#[from] sofia_tport::TportError),
}

/// Convenient result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, NuaError>;
