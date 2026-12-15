//! Encoding, charset, token, and cipher helpers ported from Sofia SIP's
//! `libsofia-sip-ua/ipt` module.
//!
//! The APIs preserve Sofia SIP's byte-oriented and NUL-terminated string
//! behavior where that behavior is observable, while exposing safe Rust types.

#![forbid(unsafe_code)]

pub mod base64;
pub mod error;
pub mod rc4;
pub mod token64;
pub mod utf8;

pub use error::IptError;
pub use rc4::Rc4;
