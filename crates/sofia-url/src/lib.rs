//! URI and SIP URL parsing, formatting, comparison, digesting, and mapping.
//!
//! This crate is a safe Rust port of `libsofia-sip-ua/url` from
//! `freeswitch/sofia-sip` at upstream commit
//! `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`. It preserves Sofia-SIP's wire
//! behavior, including permissive URL forms used by SIP endpoints, while
//! exposing owned strings and safe collections instead of the upstream C
//! home-allocated, in-place representation.
//!
//! Upstream `url_tag.c` integrates URLs with Sofia's C varargs tag system.
//! The Rust `sofia-su` tag representation is intentionally closed and typed,
//! so this crate exposes the substantive scanning/parsing behavior as
//! [`parse_url`] rather than emulating the C tag class machinery.

#![forbid(unsafe_code)]

mod error;
mod escape;
mod map;
mod ops;
mod parser;
mod scheme;
mod url;

pub use error::UrlError;
pub use escape::{
    url_escape, url_esclen, url_reserved_p, url_unescape, url_unescape_to, URL_RESERVED_CHARS,
};
pub use map::UrlMap;
pub use ops::{
    url_cmp, url_cmp_all, url_digest, url_digest_hex, url_has_param, url_have_param,
    url_have_transport, url_param, url_param_add, url_port, url_query_as_header_string,
    url_sanitize, url_string_digest, url_string_update, url_strip_param_string,
    url_strip_transport, url_update,
};
pub use parser::parse_url;
pub use scheme::{url_port_default, url_scheme, url_tport_default, UrlScheme};
pub use url::Url;
