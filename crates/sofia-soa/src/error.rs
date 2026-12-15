//! Error type used by the SDP offer/answer engine.

use sofia_sdp::SdpError;
use thiserror::Error;

/// Error returned by fallible offer/answer operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SoaError {
    /// SDP text could not be parsed.
    #[error("bad session description: {0}")]
    BadSessionDescription(#[from] SdpError),
    /// An operation was invoked in a state forbidden by the RFC 3264
    /// offer/answer state machine.
    #[error("offer/answer protocol error: {0}")]
    Protocol(&'static str),
    /// A required user session description has not been configured.
    #[error("no session set by user")]
    MissingUserSdp,
    /// A required remote offer or answer has not been supplied.
    #[error("no remote SDP")]
    MissingRemoteSdp,
    /// No usable local address could be selected for generated SDP.
    #[error("cannot determine a local address for the session description")]
    NoLocalAddress,
    /// The generated session description could not be represented as valid
    /// SDP or another internal consistency error occurred.
    #[error("internal media error: {0}")]
    Internal(String),
}

impl SoaError {
    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    /// SIP-like status code corresponding to this error.
    ///
    /// This is provided for SIP-facing callers and mirrors the coarse
    /// upstream mapping: malformed remote descriptions are client errors,
    /// while local negotiation and state-machine failures are server-side
    /// media errors.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::BadSessionDescription(_) => 400,
            Self::Protocol(_) | Self::MissingUserSdp | Self::MissingRemoteSdp => 500,
            Self::NoLocalAddress | Self::Internal(_) => 500,
        }
    }
}
