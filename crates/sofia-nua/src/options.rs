//! Per-request options accepted by handle operations.

use bytes::Bytes;

/// Optional protocol controls for INVITE, UPDATE, REGISTER, and related
/// client requests.
///
/// The options are deliberately small and typed. Raw extension headers are
/// still available for application-specific parameters, but the user agent
/// owns dialog, transaction, authentication, and offer/answer headers.
#[derive(Clone, Debug, Default)]
pub struct RequestOptions {
    /// Requested expiration in seconds where the method uses one.
    pub expires: Option<u32>,
    /// Explicit SDP body. Normally the SOA engine generates the current offer.
    pub sdp: Option<String>,
    /// Hold all media (`true`) or resume media (`false`) before generating a
    /// re-INVITE/UPDATE offer.
    pub hold: Option<bool>,
    /// Content-Type and body for methods that carry application payloads.
    pub content_type: Option<String>,
    /// Application payload. Overrides `sdp` for non-session methods.
    pub body: Option<Bytes>,
    /// Additional raw extension headers as complete `Name: value` fields.
    /// Headers central to dialog and transaction correctness are ignored when
    /// they conflict with stack-generated values.
    pub extra_headers: Vec<String>,
    /// Whether a provisional INVITE response should be sent reliably using
    /// RFC 3262. This is meaningful only for `respond`.
    pub reliable_provisional: bool,
}

impl RequestOptions {
    /// Creates empty options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets an expiration value.
    #[must_use]
    pub fn with_expires(mut self, expires: u32) -> Self {
        self.expires = Some(expires);
        self
    }

    /// Sets explicit SDP text.
    #[must_use]
    pub fn with_sdp(mut self, sdp: impl Into<String>) -> Self {
        self.sdp = Some(sdp.into());
        self
    }

    /// Requests hold or resume before a session re-offer.
    #[must_use]
    pub fn with_hold(mut self, hold: bool) -> Self {
        self.hold = Some(hold);
        self
    }

    /// Sets an application payload and its content type.
    #[must_use]
    pub fn with_body(mut self, content_type: impl Into<String>, body: impl Into<Bytes>) -> Self {
        self.content_type = Some(content_type.into());
        self.body = Some(body.into());
        self
    }

    /// Adds one raw extension header.
    #[must_use]
    pub fn with_header(mut self, header: impl Into<String>) -> Self {
        self.extra_headers.push(header.into());
        self
    }

    /// Marks a provisional response as reliably transmitted.
    #[must_use]
    pub fn reliable(mut self) -> Self {
        self.reliable_provisional = true;
        self
    }
}
