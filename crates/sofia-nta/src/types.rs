//! Shared transport and target types used inside the transaction layer.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use sofia_sresolv::{SipResolvedTarget, SipTransport};
use sofia_tport::{TpName, TransportId, TransportProtocol};

/// Transport metadata accompanying one received SIP message.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct MessageTransport {
    /// Identifier assigned by the transport manager.
    pub transport_id: TransportId,
    /// Transport protocol over which the message arrived.
    pub protocol: TransportProtocol,
    /// Local address that received the message.
    pub local_addr: SocketAddr,
    /// Remote address that sent the message.
    pub remote_addr: SocketAddr,
}

impl MessageTransport {
    /// Returns true for reliable, ordered transports.
    #[must_use]
    pub const fn is_reliable(&self) -> bool {
        self.protocol.is_reliable()
    }
}

/// One concrete outbound target selected through RFC 3263 resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundTarget {
    /// Transport protocol to use.
    pub protocol: TransportProtocol,
    /// Concrete destination socket address.
    pub address: SocketAddr,
    /// Canonical host name when resolution produced one.
    pub canonical_name: Option<String>,
}

impl OutboundTarget {
    /// Converts an RFC 3263 target into the transport protocol representation.
    #[must_use]
    pub fn from_resolved(target: &SipResolvedTarget) -> Self {
        let protocol = match target.transport {
            SipTransport::Udp => TransportProtocol::Udp,
            SipTransport::Tcp => TransportProtocol::Tcp,
            SipTransport::Tls => TransportProtocol::Tls,
        };
        Self {
            protocol,
            address: target.address,
            canonical_name: target.canonical_name.clone(),
        }
    }

    /// Creates a concrete target directly.
    #[must_use]
    pub fn new(protocol: TransportProtocol, address: SocketAddr) -> Self {
        Self {
            protocol,
            address,
            canonical_name: None,
        }
    }

    /// Returns the transport name used by `sofia-tport` send operations.
    #[must_use]
    pub fn tp_name(&self) -> TpName {
        // TLS and WSS need the canonical host for certificate/SNI handling.
        // The numeric address is preferable for plaintext protocols because it
        // preserves the exact RFC 3263 address selection without a second DNS
        // lookup inside the transport layer.
        let host = if matches!(
            self.protocol,
            TransportProtocol::Tls | TransportProtocol::Wss
        ) {
            self.canonical_name
                .clone()
                .unwrap_or_else(|| self.address.ip().to_string())
        } else {
            self.address.ip().to_string()
        };
        TpName::new(self.protocol, host, Some(self.address.port()))
    }
}

static NEXT_TRANSACTION_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_transaction_id() -> u64 {
    NEXT_TRANSACTION_ID.fetch_add(1, Ordering::Relaxed)
}
