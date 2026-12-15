//! Asynchronous DNS and SIP resolution.
//!
//! This crate is a safe Rust port of `libsofia-sip-ua/sresolv` from
//! `freeswitch/sofia-sip` at upstream commit
//! `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`. It provides a strict DNS wire
//! codec, domain-name utilities, a TTL-aware cache, resolver configuration
//! parsing, an asynchronous UDP/TCP DNS resolver, and RFC 3263 SIP server
//! resolution.

#![forbid(unsafe_code)]

pub mod cache;
pub mod config;
pub mod domain;
pub mod error;
pub mod resolver;
pub mod sip;
pub mod wire;

pub use cache::{CacheLookup, NegativeKind, SresCache};
pub use config::{Hosts, SresConfig, SresConfigBuilder};
pub use error::SresError;
pub use resolver::SresResolver;
pub use sip::{
    SipResolutionOptions, SipResolutionSource, SipResolvedTarget, SipScheme, SipTarget,
    SipTransport, SresSipResolver,
};
pub use wire::{
    Header, Packet, Question, RData, RecordType, ResourceRecord, ResponseCode, CLASS_ANY, CLASS_IN,
};

/// Result type used throughout this crate.
pub type Result<T> = std::result::Result<T, SresError>;
