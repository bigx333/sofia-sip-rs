//! Asynchronous SIP/HTTP transport layer.
//!
//! `sofia-tport` is a safe Rust port of the transport responsibilities in
//! upstream `libsofia-sip-ua/tport`: UDP datagrams with STUN demuxing,
//! TCP/TLS stream framing and connection reuse, RFC 7118 WebSocket transport,
//! transport names, statistics, and a unified event-driven manager. The API
//! uses Tokio tasks and channels rather than upstream's `su_root` callback
//! event loop, while preserving the wire behavior of the original C
//! implementation.
//!
//! The implementation is based on `freeswitch/sofia-sip` commit
//! `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`.

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod manager;
pub mod name;
pub mod tcp;
pub mod tls;
mod types;
pub mod udp;
pub mod ws;

mod stream;

pub use config::{webpki_client_config, MessageFraming, SelfSignedTlsIdentity, TportConfig};
pub use error::{Result, TportError};
pub use manager::{IncomingMessage, TportManager, TransportHandle, TransportId};
pub use name::{TpName, TransportProtocol};
pub use tcp::TcpTransport;
pub use tls::TlsTransport;
pub use types::{TransportMessage, TransportStats};
pub use udp::{UdpDatagram, UdpEvent, UdpTransport};
pub use ws::WsTransport;
