//! HTTP messages, headers, methods, status lines, and parsing.
//!
//! `sofia-http` is a safe Rust port of `libsofia-sip-ua/http` from
//! `freeswitch/sofia-sip` at upstream commit
//! `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`. It preserves Sofia-SIP's wire
//! grammar and canonicalization while replacing the upstream C header-class,
//! memory-home, and tagged-varargs machinery with owned typed values.
//!
//! Body framing, chunked transfer decoding, and header unfolding are provided
//! by `sofia-msg`; this crate layers HTTP-specific request/status lines,
//! status phrases, typed headers, message builders, query parsing, and URL
//! helpers on top. All implementation code is safe Rust.
//!
//! The port is bug-compatible with upstream wherever that behavior is visible
//! in normal wire use. A few pathological C edge cases are deliberately
//! strictened or regularized rather than reproduced: malformed typed fields
//! become errors instead of entries on upstream's error-header list, trailing
//! junk after an `If-Range` date is rejected, invalid `Set-Cookie` expiration
//! dates are rejected, multi-cookie comma splitting follows the documented
//! grammar consistently, versions such as `HTTP/` with an empty second token
//! are rejected, chunked bodies must be terminated rather than ending
//! abruptly at end of stream, and completion of transfer-coded messages
//! removes `Content-Length` instead of emitting an inconsistent TE+CL wire
//! representation.

#![forbid(unsafe_code)]

pub mod error;
pub mod headers;
pub mod message;
pub mod method;
pub mod status;

pub use error::{HttpError, Result};
pub use headers::*;
pub use message::{
    http_query_params, http_query_parse, http_strip_hostport, http_url_cmp, HttpMessage,
    HttpQueryParameter, HttpStartLine,
};
pub use method::{HttpMethod, HttpRequestLine, HttpStatusLine, HttpVersion};
pub use status::*;
