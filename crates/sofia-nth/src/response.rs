//! Shared response wrapper used by the client and server APIs.

use bytes::Bytes;
use sofia_http::{HttpHeader, HttpMessage};

use crate::error::Result;

/// An HTTP response message with convenience accessors.
///
/// The wrapped [`HttpMessage`] remains fully editable. Server handlers may
/// construct this type directly or convert an `HttpMessage` with
/// [`NthResponse::from`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NthResponse {
    /// Typed HTTP response message.
    pub message: HttpMessage,
}

impl NthResponse {
    /// Builds a response using Sofia's canonical reason phrase for `status`.
    pub fn new(status: u16) -> Result<Self> {
        Ok(Self {
            message: HttpMessage::response(status)?,
        })
    }

    /// Builds a response and stores a fixed-length body.
    pub fn with_body(status: u16, body: impl Into<Bytes>) -> Result<Self> {
        let mut response = Self::new(status)?;
        response.message.set_body(body)?;
        Ok(response)
    }

    /// Builds a UTF-8 text response. This helper intentionally does not add a
    /// `Content-Type`; applications control representation headers explicitly.
    pub fn text(status: u16, body: impl Into<String>) -> Result<Self> {
        Self::with_body(status, Bytes::from(body.into()))
    }

    /// Returns the numeric status code when the wrapped message is a response.
    #[must_use]
    pub fn status(&self) -> Option<u32> {
        self.message.start_line.status().map(|status| status.status)
    }

    /// Returns the decoded response body.
    #[must_use]
    pub fn body(&self) -> &Bytes {
        &self.message.body
    }

    /// Returns the first header with a case-insensitive name.
    #[must_use]
    pub fn header(&self, name: &[u8]) -> Option<&HttpHeader> {
        self.message.header_named(name)
    }

    /// Consumes the wrapper and returns the typed HTTP message.
    #[must_use]
    pub fn into_message(self) -> HttpMessage {
        self.message
    }
}

impl From<HttpMessage> for NthResponse {
    fn from(message: HttpMessage) -> Self {
        Self { message }
    }
}

impl From<NthResponse> for HttpMessage {
    fn from(response: NthResponse) -> Self {
        response.message
    }
}
