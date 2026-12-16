//! Error type used by the SIP transaction layer.

/// Result type used throughout this crate.
pub type Result<T> = std::result::Result<T, NtaError>;

/// Errors returned by the transaction agent and transaction handles.
#[derive(Debug, thiserror::Error)]
pub enum NtaError {
    /// SIP parsing or construction failed.
    #[error("SIP error: {0}")]
    Sip(#[from] sofia_sip::SipError),
    /// Transport operation failed.
    #[error("transport error: {0}")]
    Transport(#[from] sofia_tport::TportError),
    /// DNS/SIP resolution failed.
    #[error("resolution error: {0}")]
    Resolution(#[from] sofia_sresolv::SresError),
    /// A mandatory SIP header is missing.
    #[error("missing required `{0}` header")]
    MissingHeader(&'static str),
    /// The message is invalid for the requested transaction operation.
    #[error("invalid SIP message: {0}")]
    InvalidMessage(String),
    /// The request URI cannot be used for SIP server resolution.
    #[error("invalid target URI: {0}")]
    InvalidTarget(String),
    /// No usable transport or resolved target remains.
    #[error("no usable SIP target")]
    NoUsableTarget,
    /// The agent has been shut down.
    #[error("transaction agent is closed")]
    Closed,
    /// The transaction no longer exists or has already terminated.
    #[error("transaction is terminated")]
    TransactionTerminated,
    /// CANCEL is not valid for this transaction or state.
    #[error("transaction cannot be cancelled: {0}")]
    CannotCancel(&'static str),
    /// No dialog leg matched the request.
    #[error("no matching dialog leg")]
    NoSuchLeg,
    /// A response or event channel closed before a value was produced.
    #[error("channel closed")]
    ChannelClosed,
    /// An operation is not valid in the current state.
    #[error("invalid transaction state: {0}")]
    InvalidState(&'static str),
}
