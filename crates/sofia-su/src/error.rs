//! Error type shared by the utility modules.

use thiserror::Error;

/// Result type used throughout `sofia-su`.
pub type Result<T> = std::result::Result<T, SuError>;

/// Errors reported by safe Sofia utility APIs.
///
/// The upstream C library generally reports errors through integer return
/// codes and `errno`.  Rust APIs in this crate preserve the useful context
/// in typed variants instead.
#[derive(Debug, Error)]
pub enum SuError {
    /// A `SystemTime` or duration described a moment before 1900-01-01,
    /// the first instant representable by Sofia/NTP timestamps.
    #[error("timestamp is before the NTP epoch (1900-01-01T00:00:00Z)")]
    TimeBeforeEpoch,

    /// A timestamp cannot be represented by the target Rust time type or
    /// by Sofia's microsecond-based representation.
    #[error("timestamp is outside the representable range")]
    TimeOutOfRange,

    /// Conversion to a Unix duration was requested for an NTP or Sofia
    /// timestamp before 1970-01-01.
    #[error("timestamp is before the Unix epoch (1970-01-01T00:00:00Z)")]
    BeforeUnixEpoch,

    /// A service name or numeric port could not be interpreted.
    #[error("invalid service or port `{0}`")]
    InvalidService(String),

    /// Name or address resolution failed.
    #[error("address resolution failed: {0}")]
    Resolve(#[source] std::io::Error),

    /// Local interface information could not be obtained.
    #[error("local interface information is unavailable: {0}")]
    LocalInfo(String),

    /// A Tokio runtime could not be constructed.
    #[error("failed to create a Tokio runtime: {0}")]
    RuntimeBuild(#[source] std::io::Error),

    /// No Tokio runtime is active on the current thread.
    #[error("no Tokio runtime is active on the current thread")]
    NoRuntime,

    /// A periodic timer was created with a zero interval.  Such a timer
    /// would never yield usefully to the runtime.
    #[error("periodic timer interval must be non-zero")]
    ZeroTimerInterval,

    /// A timer wait completed because the timer was explicitly cancelled.
    #[error("timer was cancelled")]
    TimerCancelled,
}
