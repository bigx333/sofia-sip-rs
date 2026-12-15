//! STUN protocol, server discovery, client, and lightweight server support.
//!
//! This crate is a safe Rust port of `libsofia-sip-ua/stun` from
//! `freeswitch/sofia-sip` at upstream commit
//! `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`. The wire codec handles both
//! legacy RFC 3489 messages and RFC 5389 messages carrying the magic cookie.
//! The asynchronous client and mini server use Tokio rather than upstream's
//! `su_root` event-loop callbacks.

#![forbid(unsafe_code)]

pub mod client;
pub mod dns;
pub mod error;
pub mod integrity;
pub mod message;
pub mod mini_server;

mod net;

pub use client::{
    BindingRequestOptions, LifetimeOptions, NatType, RetransmissionConfig, StunClient,
    StunClientConfig, StunCredentials, StunDiscovery, StunKeepalive, StunWireFormat,
};
pub use dns::{lookup_stun_server, StunServerDiscovery, StunServerTarget, StunTransport};
pub use error::{Result, StunError};
pub use integrity::{
    calculate_fingerprint, calculate_message_integrity, crc32_ieee, long_term_key,
    verify_fingerprint, verify_message_integrity, FINGERPRINT_XOR,
};
pub use message::{
    is_stun_message, stun_message_length, ChangeRequest, StunAttribute, StunErrorCode, StunMessage,
    StunMessageType, StunTransactionId, MAGIC_COOKIE, STUN_DEFAULT_PORT,
};
pub use mini_server::{StunMiniServer, StunMiniServerConfig};
