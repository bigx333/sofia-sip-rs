//! Generic SIP/HTTP message parsing framework.
//!
//! `sofia-msg` is a safe Rust port of the protocol-neutral message layer in
//! Sofia-SIP's `libsofia-sip-ua/msg`. It provides wire-level token and
//! parameter parsers, HTTP/SIP dates, authentication header syntax, common
//! MIME headers and multipart bodies, and incremental message framing.
//!
//! The upstream C implementation mutates input buffers in place and stores
//! interior pointers into those buffers. This port instead returns owned
//! canonical byte strings plus explicit consumed lengths, while preserving
//! the upstream wire grammar and test-vector behavior. All parsing is safe
//! Rust; this crate forbids unsafe code.
//!
//! Upstream contains a few EOF- and delimiter-handling paths that accept
//! malformed truncated input as complete. This port is deliberately stricter
//! in those cases and reports an error instead; valid SIP, HTTP, and MIME
//! wire input retains upstream-compatible behavior.

#![forbid(unsafe_code)]

pub mod auth;
pub mod date;
pub mod error;
pub mod message;
pub mod mime;
pub mod parser_util;

pub use auth::{msg_auth_d, msg_auth_e, MsgAuth};
pub use date::{msg_date_d, msg_date_delta_d, msg_date_e, msg_delta_d, msg_delta_e, msg_now};
pub use error::{MsgError, Result};
pub use message::{
    sip_compact_header_name, BodyFraming, CompactHeaderExpander, MessageBatchError, MessageParser,
    MsgBytes, ProtocolMode, RawHeader, RawMessage, StartLine,
};
pub use mime::{
    mime_compact_header_name, Accept, AcceptAnyEntry, AcceptCharset, AcceptEncoding, AcceptEntry,
    AcceptLanguage, ContentBase, ContentDisposition, ContentEncoding, ContentId, ContentLanguage,
    ContentLength, ContentLocation, ContentMd5, ContentTransferEncoding, ContentType, MimeVersion,
    Multipart, MultipartPart, Warning, WarningValue,
};
pub use parser_util::*;
