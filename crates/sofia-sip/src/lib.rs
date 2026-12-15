//! SIP messages, headers, tags, and parsing.
//!
//! This crate is a safe Rust port of the SIP layer in upstream
//! `libsofia-sip-ua/sip`. It builds on the wire framing in `sofia-msg`, the
//! URL parser in `sofia-url`, and the BNF character classes in `sofia-bnf`.

#![forbid(unsafe_code)]

pub mod addr;
pub mod core;
pub mod error;
pub mod ext;
pub mod feature;
pub mod headers;
pub mod message;
pub mod method;
pub mod prefs;
pub mod status;
mod syntax;
pub mod util;

pub use addr::{Addr, Contact, From, NameAddr, ReplyTo, RouteEntry, To, Via};
pub use core::*;
pub use error::{HeaderParseError, Result, SipError};
pub use ext::*;
pub use feature::*;
pub use headers::{
    canonical_header_name, compact_header_name, sip_header_as_string, SipHeader, SipHeaderValue,
};
pub use message::SipMessage;
pub use method::{RequestLine, SipMethod, SipStartLine, SipVersion, StatusLine};
pub use status::*;
pub use util::*;
