//! Transport-layer configuration.
//!
//! The upstream C transport exposes these knobs through `TPTAG_*` tagged
//! arguments. Rust represents them as a typed, cloneable configuration object
//! while preserving the same transport responsibilities: packet size limits,
//! connection lifecycle timers, TLS verification material, STUN demuxing, and
//! SIP/HTTP framing selection.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sofia_msg::ProtocolMode;

use crate::error::Result;

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Message framing rules used on stream transports.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub enum MessageFraming {
    /// SIP framing, primarily `Content-Length` delimited streaming messages.
    #[default]
    Sip,
    /// HTTP framing, including HTTP transfer-coding and status no-body rules.
    Http,
}

impl MessageFraming {
    /// Converts to the parser mode exposed by `sofia-msg`.
    #[must_use]
    pub const fn protocol_mode(self) -> ProtocolMode {
        match self {
            Self::Sip => ProtocolMode::Sip,
            Self::Http => ProtocolMode::Http,
        }
    }
}

/// Shared transport configuration.
///
/// `tls_server_config` and `tls_client_config` are intentionally the native
/// `rustls` configuration types. Callers therefore control certificate
/// verification, client authentication, protocol versions, cipher suites, and
/// ALPN with the standard rustls builder API. The helper
/// [`SelfSignedTlsIdentity`] can generate loopback-test configurations.
#[derive(Clone)]
pub struct TportConfig {
    /// Maximum UDP payload size the transport will accept for sending.
    /// The default is the theoretical maximum UDP payload size.
    pub mtu: usize,
    /// Idle connection lifetime. `None` corresponds to upstream's `UINT_MAX`
    /// no-timeout default.
    pub idle_timeout: Option<Duration>,
    /// Interval after which an idle TCP/TLS connection receives the RFC 5626
    /// whitespace ping `\r\n\r\n`, or an idle WebSocket connection receives a
    /// protocol-level ping. `None` disables periodic pings.
    pub keepalive_interval: Option<Duration>,
    /// rustls server configuration for TLS and secure-WebSocket listeners.
    pub tls_server_config: Option<Arc<ServerConfig>>,
    /// rustls client configuration for outbound TLS and secure-WebSocket
    /// connections. Certificate verification policy is entirely controlled by
    /// this configuration.
    pub tls_client_config: Option<Arc<ClientConfig>>,
    /// Whether UDP packets that satisfy the STUN wire-format check are routed
    /// to the STUN channel/event instead of SIP message framing.
    pub stun_demux: bool,
    /// Maximum incomplete or framed message size accepted by stream parsers
    /// and WebSocket frames.
    pub max_message_size: usize,
    /// SIP or HTTP message framing rules.
    pub framing: MessageFraming,
    /// Whether a complete whitespace ping (`\r\n\r\n`) is answered with the
    /// RFC 5626 pong `\r\n` on TCP/TLS connections.
    pub respond_to_keepalive: bool,
    /// Bounded capacity of each transport event channel.
    pub channel_capacity: usize,
    /// Request-target path used in outbound WebSocket upgrade requests
    /// (RFC 7118 leaves the path application-specific; many gateways expect
    /// a path other than `/`).
    pub websocket_path: String,
}

impl Default for TportConfig {
    fn default() -> Self {
        Self {
            mtu: 65_535,
            idle_timeout: None,
            keepalive_interval: None,
            tls_server_config: None,
            tls_client_config: None,
            stun_demux: true,
            max_message_size: 128 * 1024,
            framing: MessageFraming::Sip,
            respond_to_keepalive: true,
            channel_capacity: 64,
            websocket_path: "/".to_owned(),
        }
    }
}

impl TportConfig {
    /// Returns a copy using HTTP rather than SIP framing.
    #[must_use]
    pub fn http_framing(mut self) -> Self {
        self.framing = MessageFraming::Http;
        self
    }

    /// Returns a copy with a TLS server configuration installed.
    #[must_use]
    pub fn with_tls_server_config(mut self, config: Arc<ServerConfig>) -> Self {
        self.tls_server_config = Some(config);
        self
    }

    /// Returns a copy with a TLS client configuration installed.
    #[must_use]
    pub fn with_tls_client_config(mut self, config: Arc<ClientConfig>) -> Self {
        self.tls_client_config = Some(config);
        self
    }

    /// Returns a copy with an idle timeout.
    #[must_use]
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = Some(timeout);
        self
    }

    /// Returns a copy with a keepalive interval.
    #[must_use]
    pub fn with_keepalive_interval(mut self, interval: Duration) -> Self {
        self.keepalive_interval = Some(interval);
        self
    }

    /// Returns a copy with STUN demuxing enabled or disabled.
    #[must_use]
    pub fn with_stun_demux(mut self, enabled: bool) -> Self {
        self.stun_demux = enabled;
        self
    }

    /// Returns a copy using `path` as the WebSocket upgrade request target.
    #[must_use]
    pub fn with_websocket_path(mut self, path: impl Into<String>) -> Self {
        self.websocket_path = path.into();
        self
    }
}

/// A generated self-signed certificate and matching private key.
///
/// This type is intended for tests and loopback deployments. It can produce a
/// server configuration presenting the certificate and a client configuration
/// trusting exactly that certificate as a root, avoiding insecure verifier
/// scaffolding in tests.
pub struct SelfSignedTlsIdentity {
    certificate_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
}

impl SelfSignedTlsIdentity {
    /// Generates a self-signed certificate for the supplied DNS names and/or
    /// IP addresses. For loopback tests pass `&["localhost", "127.0.0.1"]`.
    pub fn generate(subject_alt_names: &[&str]) -> Result<Self> {
        let names: Vec<String> = subject_alt_names
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        let certified = rcgen::generate_simple_self_signed(names)?;
        let certificate_chain = vec![certified.cert.der().clone()];
        let private_key = PrivateKeyDer::try_from(certified.key_pair.serialize_der())
            .map_err(|error| crate::error::TportError::Certificate(error.to_string()))?;
        Ok(Self {
            certificate_chain,
            private_key,
        })
    }

    /// Generates a loopback identity valid for `localhost` and `127.0.0.1`.
    pub fn loopback() -> Result<Self> {
        Self::generate(&["localhost", "127.0.0.1"])
    }

    /// Returns the leaf certificate.
    #[must_use]
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate_chain[0]
    }

    /// Builds a rustls server configuration with no client-certificate
    /// requirement and the supplied ALPN protocol list.
    pub fn server_config(&self, alpn_protocols: Vec<Vec<u8>>) -> Result<Arc<ServerConfig>> {
        let mut config = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(self.certificate_chain.clone(), self.private_key.clone_key())?;
        config.alpn_protocols = alpn_protocols;
        Ok(Arc::new(config))
    }

    /// Builds a rustls client configuration trusting exactly this identity's
    /// certificate and using the supplied ALPN protocol list.
    pub fn client_config(&self, alpn_protocols: Vec<Vec<u8>>) -> Result<Arc<ClientConfig>> {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate().clone())?;
        let mut config = ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = alpn_protocols;
        Ok(Arc::new(config))
    }

    /// Builds matching server and client configurations without ALPN.
    pub fn configs(&self) -> Result<(Arc<ServerConfig>, Arc<ClientConfig>)> {
        Ok((
            self.server_config(Vec::new())?,
            self.client_config(Vec::new())?,
        ))
    }
}

/// Builds a rustls client configuration using the WebPKI Mozilla root store.
pub fn webpki_client_config(alpn_protocols: Vec<Vec<u8>>) -> Arc<ClientConfig> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("default TLS versions are supported by the aws-lc-rs provider")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols;
    Arc::new(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_identity_builds_matching_rustls_configs() {
        let identity = SelfSignedTlsIdentity::loopback().unwrap();
        let (server, client) = identity.configs().unwrap();
        assert!(server.alpn_protocols.is_empty());
        assert!(client.alpn_protocols.is_empty());
    }

    #[test]
    fn config_defaults_match_upstream_lifetime_semantics() {
        let config = TportConfig::default();
        assert_eq!(config.idle_timeout, None);
        assert_eq!(config.keepalive_interval, None);
        assert!(config.stun_demux);
        assert_eq!(config.framing, MessageFraming::Sip);
    }
}
