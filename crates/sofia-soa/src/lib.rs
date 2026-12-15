//! SDP offer/answer session logic.
//!
//! This crate is a safe Rust port of the static SDP offer/answer engine in
//! `libsofia-sip-ua/soa` (`soa.c` and `soa_static.c`) from
//! `freeswitch/sofia-sip` at upstream commit
//! `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`.
//!
//! It implements the RFC 3264 offer/answer state machine over the structured
//! SDP representation provided by [`sofia_sdp`]: media-slot preservation and
//! replacement, codec intersection and ordering, auxiliary audio codecs,
//! directional hold negotiation, rollback after rejected offers, connection
//! inheritance, and `o=` version management.

#![forbid(unsafe_code)]

mod config;
mod error;
mod session;

pub use config::{SoaAddressFamily, SoaConfig, SoaRtpSelect, SoaRtpSort, SoaSrtpConfig};
pub use error::SoaError;
pub use session::{SdpInput, SoaMediaActivity, SoaMediaStatus, SoaSession, SoaState};
