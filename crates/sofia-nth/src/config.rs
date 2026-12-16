//! Client and server configuration for the HTTP transaction engine.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, ServerConfig};
use sofia_url::Url;

/// Configuration for [`crate::NthEngine`] and [`crate::NthClient`].
///
/// The defaults intentionally mirror upstream `nth_client.c` where the C API
/// exposes an equivalent knob: requests expire after 32 seconds, responses
/// are fully collected unless streaming is enabled, and HTTP/1.1 persistent
/// connections are reused.
#[derive(Clone)]
pub struct NthClientConfig {
    /// Whether reusable HTTP/1.1 connections are returned to the client pool.
    pub keep_alive: bool,
    /// Maximum number of simultaneous transactions per origin host. Because
    /// this engine does not pipeline, this is also the practical connection
    /// cap for an origin.
    pub max_connections_per_host: usize,
    /// Total timeout for one transaction, including connection setup,
    /// request upload, response download, and any redirects enabled by
    /// [`Self::max_redirects`].
    pub request_timeout: Duration,
    /// Default HTTP proxy. Plain `http` requests use absolute-form request
    /// targets through this proxy; `https` requests are tunneled with
    /// `CONNECT` when a proxy is configured.
    pub default_proxy: Option<Url>,
    /// Value automatically supplied in a `User-Agent` header when a request
    /// does not already contain one. An empty string disables the header.
    pub user_agent: String,
    /// rustls client configuration used for `https://` URLs. Certificate
    /// verification policy is deliberately the standard rustls policy
    /// represented by this configuration.
    pub tls_client_config: Option<Arc<ClientConfig>>,
    /// Number of redirects the high-level client follows automatically. The
    /// upstream-compatible default is zero (do not follow redirects).
    pub max_redirects: usize,
    /// Upstream streaming toggle. The current Rust API exposes completed
    /// messages rather than partial-body callbacks, so the flag is retained
    /// as configuration and wire framing remains correct in both modes.
    pub streaming: bool,
}

impl Default for NthClientConfig {
    fn default() -> Self {
        Self {
            keep_alive: true,
            max_connections_per_host: 4,
            request_timeout: Duration::from_millis(32_000),
            default_proxy: None,
            user_agent: "sofia-http-client/1.0".to_owned(),
            tls_client_config: Some(sofia_tport::webpki_client_config(Vec::new())),
            max_redirects: 0,
            streaming: false,
        }
    }
}

impl NthClientConfig {
    /// Returns a copy with keep-alive enabled or disabled.
    #[must_use]
    pub fn with_keep_alive(mut self, enabled: bool) -> Self {
        self.keep_alive = enabled;
        self
    }

    /// Returns a copy with a different per-origin transaction cap.
    #[must_use]
    pub fn with_max_connections_per_host(mut self, max: usize) -> Self {
        self.max_connections_per_host = max.max(1);
        self
    }

    /// Returns a copy with a different transaction timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Returns a copy using `proxy` as the default HTTP proxy.
    #[must_use]
    pub fn with_proxy(mut self, proxy: Url) -> Self {
        self.default_proxy = Some(proxy);
        self
    }

    /// Returns a copy with a different default `User-Agent` value.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    /// Returns a copy with a TLS client configuration installed.
    #[must_use]
    pub fn with_tls_client_config(mut self, config: Arc<ClientConfig>) -> Self {
        self.tls_client_config = Some(config);
        self
    }

    /// Returns a copy following at most `max` redirects per request.
    #[must_use]
    pub fn with_max_redirects(mut self, max: usize) -> Self {
        self.max_redirects = max;
        self
    }

    /// Returns a copy with the upstream streaming compatibility flag set.
    #[must_use]
    pub fn with_streaming(mut self, enabled: bool) -> Self {
        self.streaming = enabled;
        self
    }
}

/// Configuration for [`crate::NthServer`].
#[derive(Clone)]
pub struct NthServerConfig {
    /// TCP address on which the listener is bound.
    pub bind_address: SocketAddr,
    /// rustls server configuration. When present the listener accepts HTTPS;
    /// when absent it accepts plain HTTP.
    pub tls_server_config: Option<Arc<ServerConfig>>,
    /// Value automatically supplied in a `Server` header when a response
    /// does not already contain one. An empty string disables the header.
    pub server_header: String,
    /// Maximum total time spent reading one request head and body on a
    /// connection.
    pub request_timeout: Duration,
    /// Maximum accepted decoded request-body size.
    pub max_body_size: usize,
}

impl Default for NthServerConfig {
    fn default() -> Self {
        Self {
            bind_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 80),
            tls_server_config: None,
            server_header: "nth/1.0".to_owned(),
            request_timeout: Duration::from_secs(300),
            max_body_size: 1 << 30,
        }
    }
}

impl NthServerConfig {
    /// Returns a copy bound to `address`.
    #[must_use]
    pub fn with_bind_address(mut self, address: SocketAddr) -> Self {
        self.bind_address = address;
        self
    }

    /// Returns a copy that terminates TLS with `config`.
    #[must_use]
    pub fn with_tls_server_config(mut self, config: Arc<ServerConfig>) -> Self {
        self.tls_server_config = Some(config);
        self
    }

    /// Returns a copy with a different default `Server` header value.
    #[must_use]
    pub fn with_server_header(mut self, server_header: impl Into<String>) -> Self {
        self.server_header = server_header.into();
        self
    }

    /// Returns a copy with a different read timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Returns a copy with a different request-body size limit.
    #[must_use]
    pub fn with_max_body_size(mut self, max_body_size: usize) -> Self {
        self.max_body_size = max_body_size;
        self
    }
}
