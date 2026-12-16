//! Shared safe asynchronous byte-stream abstraction.

use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};

/// Object-safe stream trait implemented by TCP and TLS streams.
pub(crate) trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> AsyncIo for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// Boxed TCP or TLS byte stream.
pub(crate) type BoxIoStream = Pin<Box<dyn AsyncIo>>;

/// Removes the brackets retained around IPv6 literals by `sofia-url`.
pub(crate) fn numeric_host_text(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}
