//! Error types for the SIP event notification architecture.

use thiserror::Error;

/// Result type used by `sofia-nea`.
pub type Result<T> = std::result::Result<T, NeaError>;

/// Errors returned by event notifier and subscriber operations.
#[derive(Debug, Error)]
pub enum NeaError {
    /// Transaction-layer failure.
    #[error(transparent)]
    Nta(#[from] sofia_nta::NtaError),
    /// SIP header or message parsing failure.
    #[error(transparent)]
    Sip(#[from] sofia_sip::SipError),
    /// SIP URL parsing failure.
    #[error(transparent)]
    Url(#[from] sofia_url::UrlError),
    /// Generic message/MIME parsing failure.
    #[error(transparent)]
    Message(#[from] sofia_msg::MsgError),
    /// Event package configuration is inconsistent.
    #[error("invalid event package: {0}")]
    InvalidEventPackage(String),
    /// Event package has not been registered.
    #[error("unknown event package '{0}'")]
    UnknownEventPackage(String),
    /// Event package is already registered.
    #[error("duplicate event package '{0}'")]
    DuplicateEventPackage(String),
    /// No subscriber or subscription exists for the operation.
    #[error("subscription not found")]
    SubscriptionNotFound,
    /// Subscription is in a state that does not permit the operation.
    #[error("invalid subscription state: {0}")]
    InvalidState(String),
    /// A required SIP header is missing or malformed.
    #[error("invalid SIP message: {0}")]
    InvalidMessage(String),
    /// Server or client has been closed.
    #[error("event notification agent is closed")]
    Closed,
}
