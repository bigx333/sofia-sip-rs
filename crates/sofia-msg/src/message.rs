//! Streaming and datagram message framing for SIP- and HTTP-like messages.
//!
//! This module is the safe-Rust counterpart to the protocol-neutral portions
//! of upstream `msg_parser.c`, with SIP and HTTP body-framing behavior drawn
//! from `sip_parser.c` and `http_parser.c`. It keeps unknown headers, unfolds
//! continuation lines, supports incremental input, decodes chunked transfer
//! coding, and serializes messages into canonical CRLF wire form.

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use sofia_bnf::{is_digit, is_lws, is_token, is_unreserved, span_token};

use crate::auth::MsgAuth;
use crate::error::{MsgError, Result};
use crate::mime::{is_multipart_media_type, ContentLength, ContentType};
use crate::parser_util::{msg_numeric_d, trim_lws};

/// Hook used to expand compact header names to their long form.
///
/// The hook receives the header name exactly as it appeared on the wire and
/// returns the canonical long name when it recognizes it.
pub type CompactHeaderExpander = Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

/// Expands the compact header names in Sofia's SIP message class.
///
/// SIP-mode parsers install this mapping by default. Installing a custom
/// [`MessageParser::set_compact_header_expander`] hook replaces the default,
/// so custom hooks that extend rather than replace the SIP table can invoke
/// this function as their fallback.
pub fn sip_compact_header_name(name: &[u8]) -> Option<Vec<u8>> {
    let long = if name.eq_ignore_ascii_case(b"a") {
        b"Accept-Contact".as_slice()
    } else if name.eq_ignore_ascii_case(b"b") {
        b"Referred-By".as_slice()
    } else if name.eq_ignore_ascii_case(b"c") {
        b"Content-Type".as_slice()
    } else if name.eq_ignore_ascii_case(b"d") {
        b"Request-Disposition".as_slice()
    } else if name.eq_ignore_ascii_case(b"e") {
        b"Content-Encoding".as_slice()
    } else if name.eq_ignore_ascii_case(b"f") {
        b"From".as_slice()
    } else if name.eq_ignore_ascii_case(b"i") {
        b"Call-ID".as_slice()
    } else if name.eq_ignore_ascii_case(b"j") {
        b"Reject-Contact".as_slice()
    } else if name.eq_ignore_ascii_case(b"k") {
        b"Supported".as_slice()
    } else if name.eq_ignore_ascii_case(b"l") {
        b"Content-Length".as_slice()
    } else if name.eq_ignore_ascii_case(b"m") {
        b"Contact".as_slice()
    } else if name.eq_ignore_ascii_case(b"o") {
        b"Event".as_slice()
    } else if name.eq_ignore_ascii_case(b"r") {
        b"Refer-To".as_slice()
    } else if name.eq_ignore_ascii_case(b"s") {
        b"Subject".as_slice()
    } else if name.eq_ignore_ascii_case(b"t") {
        b"To".as_slice()
    } else if name.eq_ignore_ascii_case(b"u") {
        b"Allow-Events".as_slice()
    } else if name.eq_ignore_ascii_case(b"v") {
        b"Via".as_slice()
    } else if name.eq_ignore_ascii_case(b"x") {
        b"Session-Expires".as_slice()
    } else {
        return None;
    };
    Some(long.to_vec())
}

/// One raw header retained in wire order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawHeader {
    /// Canonical header name. If a compact-expansion hook recognized the
    /// wire name, this is the expanded long name.
    pub name: Vec<u8>,
    /// Unfolded header value with surrounding whitespace removed.
    pub value: Vec<u8>,
    /// Header name exactly as it appeared on the wire.
    pub wire_name: Vec<u8>,
}

impl RawHeader {
    /// Creates a raw header without validating its token or value bytes.
    pub fn new(name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        let name = name.into();
        Self {
            wire_name: name.clone(),
            name,
            value: value.into(),
        }
    }

    /// Creates a raw header after validating that its name is a token.
    pub fn try_new(name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Result<Self> {
        let name = name.into();
        if name.is_empty() || !name.iter().copied().all(is_token) {
            return Err(MsgError::InvalidHeaderName);
        }
        Ok(Self::new(name, value))
    }

    /// Writes `Name: value\r\n` into `out`.
    pub fn encode_into(&self, out: &mut BytesMut) {
        out.extend_from_slice(&self.name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(&self.value);
        out.extend_from_slice(b"\r\n");
    }

    /// Encodes the header in canonical form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = BytesMut::new();
        self.encode_into(&mut out);
        out.to_vec()
    }

    /// Returns the value as UTF-8 when valid.
    pub fn value_str(&self) -> Result<&str> {
        std::str::from_utf8(&self.value).map_err(|_| MsgError::InvalidUtf8 {
            context: "header value",
        })
    }
}

/// Message start line: either a request line or a status line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartLine {
    /// `method target version`
    Request {
        /// Method token.
        method: Vec<u8>,
        /// Request target bytes. Use [`StartLine::request_url`] to parse it
        /// with `sofia-url` when a typed URL is desired.
        target: Vec<u8>,
        /// Protocol version or trailing first-line token.
        version: Vec<u8>,
    },
    /// `version status reason`
    Status {
        /// Protocol version, normally `SIP/2.0` or `HTTP/1.x`.
        version: Vec<u8>,
        /// Numeric status code. Like upstream, values outside the RFC's
        /// three-digit range are representable; SIP serialization substitutes
        /// 000 for them while HTTP prints them with `%03u`.
        status: u32,
        /// Reason phrase, possibly empty.
        reason: Vec<u8>,
    },
}

impl StartLine {
    /// Encodes the start line without a line ending.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Request {
                method,
                target,
                version,
            } => {
                let mut out = Vec::with_capacity(method.len() + target.len() + version.len() + 2);
                out.extend_from_slice(method);
                out.push(b' ');
                out.extend_from_slice(target);
                out.push(b' ');
                out.extend_from_slice(version);
                out
            }
            Self::Status {
                version,
                status,
                reason,
            } => {
                let mut out = Vec::with_capacity(version.len() + reason.len() + 8);
                out.extend_from_slice(version);
                out.push(b' ');
                // HTTP uses %03u (a minimum width) for every status. SIP
                // substitutes 000 when the numeric status is outside the
                // 100..=999 range. This type is protocol-neutral, so infer
                // the SIP rule from the version token.
                let status = if version
                    .first()
                    .is_some_and(|byte| byte.eq_ignore_ascii_case(&b'S'))
                    && !(100..=999).contains(status)
                {
                    0
                } else {
                    *status
                };
                out.extend_from_slice(format!("{status:03}").as_bytes());
                out.push(b' ');
                out.extend_from_slice(reason);
                out
            }
        }
    }

    /// Parses a request target as a typed `sofia-url` URL.
    pub fn request_url(&self) -> Option<sofia_url::Url> {
        let Self::Request { target, .. } = self else {
            return None;
        };
        let target = std::str::from_utf8(target).ok()?;
        sofia_url::Url::parse(target).ok()
    }

    /// Returns true when this is a request line.
    pub fn is_request(&self) -> bool {
        matches!(self, Self::Request { .. })
    }

    /// Returns true when this is a status line.
    pub fn is_status(&self) -> bool {
        matches!(self, Self::Status { .. })
    }
}

/// How the parsed message body was framed on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    /// The message type or protocol rules do not permit a body.
    None,
    /// Body length came from `Content-Length`.
    ContentLength(u64),
    /// Body used chunked transfer coding and has been decoded.
    Chunked,
    /// Body is delimited by end of stream or datagram end.
    CloseDelimited,
}

/// Protocol framing rules used by [`MessageParser`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProtocolMode {
    /// SIP framing: `Content-Length` in streaming mode, end-of-input body in
    /// datagram/fragment completion mode.
    #[default]
    Sip,
    /// HTTP framing: status-code no-body rules, transfer coding, and
    /// close-delimited responses.
    Http,
    /// Standalone header/message-fragment mode: no body unless an explicit
    /// `Content-Length` says otherwise.
    Fragment,
}

/// Error returned by incremental feeding when extraction fails.
///
/// Complete messages that were already extracted before the malformed input
/// are preserved in [`MessageBatchError::messages`] instead of being lost.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{error}")]
pub struct MessageBatchError {
    /// Messages completed before the error. Their bytes have been consumed
    /// from the parser buffer.
    pub messages: Vec<RawMessage>,
    /// Underlying framing error.
    #[source]
    pub error: MsgError,
}

impl MessageBatchError {
    fn new(error: MsgError, messages: Vec<RawMessage>) -> Self {
        Self { messages, error }
    }

    /// Splits the error into completed messages and the underlying error.
    pub fn into_parts(self) -> (Vec<RawMessage>, MsgError) {
        (self.messages, self.error)
    }
}

/// A complete raw message with decoded body bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawMessage {
    /// Request or status line.
    pub start_line: StartLine,
    /// Headers in wire order, including unknown headers.
    pub headers: Vec<RawHeader>,
    /// Decoded body/payload bytes.
    pub body: Bytes,
    /// Chunked-message trailers, empty for non-chunked messages.
    pub trailers: Vec<RawHeader>,
    /// Framing used by the original wire representation.
    pub framing: BodyFraming,
}

impl RawMessage {
    /// Finds the first header with a case-insensitive name.
    pub fn header(&self, name: &[u8]) -> Option<&RawHeader> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
    }

    /// Returns all values for a case-insensitive header name.
    pub fn header_values<'a>(&'a self, name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers
            .iter()
            .filter(move |header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_slice())
    }

    /// Parses the first `Content-Type` header as a MIME content type.
    pub fn content_type(&self) -> Result<Option<ContentType>> {
        self.header(b"Content-Type")
            .map(|header| ContentType::parse(&header.value))
            .transpose()
    }

    /// Parses the first `Content-Length` header.
    pub fn content_length(&self) -> Result<Option<ContentLength>> {
        self.header(b"Content-Length")
            .map(|header| ContentLength::parse(&header.value))
            .transpose()
    }

    /// Parses the first `Authorization` header with the generic auth syntax.
    pub fn authorization(&self) -> Result<Option<MsgAuth>> {
        self.auth_header(b"Authorization")
    }

    /// Parses the first `Proxy-Authorization` header with the generic auth syntax.
    pub fn proxy_authorization(&self) -> Result<Option<MsgAuth>> {
        self.auth_header(b"Proxy-Authorization")
    }

    /// Parses the first `WWW-Authenticate` header with the generic auth syntax.
    pub fn www_authenticate(&self) -> Result<Option<MsgAuth>> {
        self.auth_header(b"WWW-Authenticate")
    }

    /// Parses the first `Proxy-Authenticate` header with the generic auth syntax.
    pub fn proxy_authenticate(&self) -> Result<Option<MsgAuth>> {
        self.auth_header(b"Proxy-Authenticate")
    }

    fn auth_header(&self, name: &[u8]) -> Result<Option<MsgAuth>> {
        self.header(name)
            .map(|header| MsgAuth::parse(&header.value))
            .transpose()
    }

    /// Serializes the message in canonical CRLF form.
    ///
    /// Chunked messages are re-encoded as one chunk plus a terminating zero
    /// chunk and any trailers. Header fields themselves are not recalculated;
    /// callers that mutate `body` should update `Content-Length` explicitly.
    pub fn encode(&self) -> BytesMut {
        let mut out = BytesMut::new();
        out.extend_from_slice(&self.start_line.encode());
        out.extend_from_slice(b"\r\n");
        for header in &self.headers {
            header.encode_into(&mut out);
        }
        out.extend_from_slice(b"\r\n");

        if self.framing == BodyFraming::Chunked {
            if !self.body.is_empty() {
                out.extend_from_slice(format!("{:x}\r\n", self.body.len()).as_bytes());
                out.extend_from_slice(&self.body);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n");
            for trailer in &self.trailers {
                trailer.encode_into(&mut out);
            }
            out.extend_from_slice(b"\r\n");
        } else {
            out.extend_from_slice(&self.body);
        }
        out
    }

    /// Parses one SIP-mode datagram or complete message.
    pub fn parse_sip(input: impl AsRef<[u8]>) -> Result<Self> {
        MessageParser::parse_datagram(ProtocolMode::Sip, input.as_ref())
    }

    /// Parses one HTTP-mode complete input. Because HTTP responses without
    /// `Content-Length` are close-delimited, this treats input end as EOF.
    pub fn parse_http(input: impl AsRef<[u8]>) -> Result<Self> {
        MessageParser::parse_datagram(ProtocolMode::Http, input.as_ref())
    }
}

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

/// Returns `(line_end, line_ending_len)`. At EOF, a final line may end at the
/// input end with ending length zero. A lone CR is accepted as a line ending,
/// matching upstream's CRLF test macro.
fn find_line_end(data: &[u8], pos: usize, eof: bool) -> Option<(usize, usize)> {
    if pos > data.len() {
        return None;
    }
    let mut index = pos;
    while index < data.len() {
        match data[index] {
            b'\n' => return Some((index, 1)),
            b'\r' => {
                if index + 1 < data.len() {
                    return Some((index, if data[index + 1] == b'\n' { 2 } else { 1 }));
                }
                if eof {
                    return Some((index, 1));
                }
                return None;
            }
            _ => index += 1,
        }
    }
    if eof {
        Some((data.len(), 0))
    } else {
        None
    }
}

fn unfold_headers(
    physical_lines: &[&[u8]],
    expander: Option<&CompactHeaderExpander>,
) -> Result<Vec<RawHeader>> {
    let mut headers = Vec::new();
    let mut current: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = None;

    fn trim_owned_lws(mut value: Vec<u8>) -> Vec<u8> {
        let mut start = 0usize;
        let mut end = value.len();
        while start < end && is_lws(value[start]) {
            start += 1;
        }
        while end > start && is_lws(value[end - 1]) {
            end -= 1;
        }
        if start > 0 {
            value.drain(..start);
            end -= start;
        }
        value.truncate(end);
        value
    }

    fn finish(headers: &mut Vec<RawHeader>, current: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>) {
        if let Some((name, value, wire_name)) = current {
            headers.push(RawHeader {
                name,
                value: trim_owned_lws(value),
                wire_name,
            });
        }
    }

    for &line in physical_lines {
        if matches!(line.first(), Some(b' ' | b'\t')) {
            let Some((_, value, _)) = current.as_mut() else {
                return Err(MsgError::InvalidHeader);
            };
            let continuation = trim_lws(line);
            if !continuation.is_empty() {
                if !value.is_empty() && !matches!(value.last(), Some(b' ' | b'\t')) {
                    value.push(b' ');
                }
                value.extend_from_slice(continuation);
            }
            continue;
        }

        finish(&mut headers, current.take());

        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return Err(MsgError::InvalidHeader);
        };
        let wire_name = trim_lws(&line[..colon]).to_vec();
        if wire_name.is_empty() || !wire_name.iter().copied().all(is_token) {
            return Err(MsgError::InvalidHeaderName);
        }
        let mut name = wire_name.clone();
        if let Some(expander) = expander {
            if let Some(expanded) = expander(&wire_name) {
                if !expanded.is_empty() && expanded.iter().copied().all(is_token) {
                    name = expanded;
                }
            }
        }
        let mut value_start = colon + 1;
        while matches!(byte_at(line, value_start), b' ' | b'\t') {
            value_start += 1;
        }
        let value = line[value_start..].to_vec();
        current = Some((name, value, wire_name));
    }

    finish(&mut headers, current);
    Ok(headers)
}

/// Parses headers starting at `pos` through the empty separator line.
///
/// The boolean result is true when an explicit empty separator line was
/// present. At EOF, end of input also terminates a bounded header section
/// (used for multipart parts), with the boolean false. Returns `Ok(None)`
/// when more non-EOF input is required.
pub(crate) fn parse_headers_at(
    data: &[u8],
    mut pos: usize,
    eof: bool,
    expander: Option<&CompactHeaderExpander>,
) -> Result<Option<(Vec<RawHeader>, usize, bool)>> {
    let mut physical_lines = Vec::new();

    loop {
        if eof && pos >= data.len() {
            let headers = unfold_headers(&physical_lines, expander)?;
            return Ok(Some((headers, pos, false)));
        }

        let Some((line_end, ending_len)) = find_line_end(data, pos, eof) else {
            return Ok(None);
        };
        let line = &data[pos..line_end];
        let next_pos = line_end + ending_len;

        if line.is_empty() && ending_len > 0 {
            let headers = unfold_headers(&physical_lines, expander)?;
            return Ok(Some((headers, next_pos, true)));
        }

        physical_lines.push(line);
        pos = next_pos;
    }
}

fn canonical_http_method(method: &[u8]) -> Vec<u8> {
    const KNOWN: &[&[u8]] = &[
        b"CONNECT", b"DELETE", b"GET", b"HEAD", b"OPTIONS", b"POST", b"PUT", b"TRACE",
    ];
    KNOWN
        .iter()
        .copied()
        .find(|known| method.eq_ignore_ascii_case(known))
        .unwrap_or(method)
        .to_vec()
}

fn canonical_version(input: &[u8], mode: ProtocolMode) -> Option<Vec<u8>> {
    let allow_empty = mode == ProtocolMode::Http;
    let require_slash = mode == ProtocolMode::Sip;
    if mode == ProtocolMode::Sip && input.eq_ignore_ascii_case(b"SIP/2.0") {
        return Some(b"SIP/2.0".to_vec());
    }
    if mode == ProtocolMode::Http && input.eq_ignore_ascii_case(b"HTTP/1.1") {
        return Some(b"HTTP/1.1".to_vec());
    }
    if mode == ProtocolMode::Http && input.eq_ignore_ascii_case(b"HTTP/1.0") {
        return Some(b"HTTP/1.0".to_vec());
    }
    if input.is_empty() {
        return allow_empty.then(Vec::new);
    }

    let first_len = span_token(input);
    if first_len == 0 {
        return None;
    }
    let mut pos = first_len;
    while matches!(byte_at(input, pos), b' ' | b'\t') {
        pos += 1;
    }

    let mut second = &input[0..0];
    if byte_at(input, pos) == b'/' {
        pos += 1;
        while matches!(byte_at(input, pos), b' ' | b'\t') {
            pos += 1;
        }
        let second_len = span_token(&input[pos.min(input.len())..]);
        if second_len == 0 {
            return None;
        }
        second = &input[pos..pos + second_len];
        pos += second_len;
    } else if require_slash {
        return None;
    }

    while matches!(byte_at(input, pos), b' ' | b'\t') {
        pos += 1;
    }
    if pos != input.len() {
        return None;
    }

    let mut canonical = input[..first_len].to_vec();
    if !second.is_empty() {
        canonical.push(b'/');
        canonical.extend_from_slice(second);
    }
    Some(canonical)
}

fn parse_start_line(line: &[u8], mode: ProtocolMode) -> Result<StartLine> {
    let first_len = span_token(line);
    if first_len == 0 {
        return Err(MsgError::InvalidStartLine);
    }
    let is_status = byte_at(line, first_len) == b'/';

    let first_end = line
        .iter()
        .position(|&byte| byte == b' ' || byte == b'\t')
        .ok_or(MsgError::InvalidStartLine)?;
    let first = &line[..first_end];
    let mut second_start = first_end;
    while matches!(byte_at(line, second_start), b' ' | b'\t') {
        second_start += 1;
    }
    let second_end = line[second_start..]
        .iter()
        .position(|&byte| byte == b' ' || byte == b'\t')
        .map(|pos| second_start + pos)
        .unwrap_or(line.len());
    let second = &line[second_start..second_end];
    let mut third_start = second_end;
    while matches!(byte_at(line, third_start), b' ' | b'\t') {
        third_start += 1;
    }
    let third = &line[third_start.min(line.len())..];

    if is_status {
        if second.is_empty() || !second.iter().copied().all(is_digit) {
            return Err(MsgError::InvalidStartLine);
        }
        let mut status = 0u32;
        let max_status = if mode == ProtocolMode::Sip {
            // sip_status_d() rejects strtoul() results >= INT_MAX.
            i32::MAX as u32 - 1
        } else {
            u32::MAX
        };
        for &digit in second {
            let digit = u32::from(digit - b'0');
            if status > (max_status - digit) / 10 {
                return Err(MsgError::InvalidStartLine);
            }
            status = status * 10 + digit;
        }
        let version = match mode {
            ProtocolMode::Fragment => Some(first.to_vec()),
            ProtocolMode::Sip => canonical_version(first, mode),
            ProtocolMode::Http => canonical_version(first, mode),
        }
        .ok_or(MsgError::InvalidStartLine)?;
        Ok(StartLine::Status {
            version,
            status,
            reason: third.to_vec(),
        })
    } else {
        if second.is_empty()
            || (mode != ProtocolMode::Fragment && !first.iter().copied().all(is_unreserved))
        {
            return Err(MsgError::InvalidStartLine);
        }
        // Upstream request-line parsing passes the target through url_d().
        // The version part may be empty because msg_firstline_d() only
        // guarantees three whitespace-separated segments when they exist.
        let target_str = std::str::from_utf8(second).map_err(|_| MsgError::InvalidStartLine)?;
        let target_url =
            sofia_url::Url::parse(target_str).map_err(|_| MsgError::InvalidStartLine)?;
        let target = target_url.to_string().into_bytes();
        let version = match mode {
            ProtocolMode::Fragment => Some(third.to_vec()),
            ProtocolMode::Sip => canonical_version(third, mode),
            ProtocolMode::Http => canonical_version(third, mode),
        }
        .ok_or(MsgError::InvalidStartLine)?;
        let method = if mode == ProtocolMode::Http {
            canonical_http_method(first)
        } else {
            first.to_vec()
        };
        Ok(StartLine::Request {
            method,
            target,
            version,
        })
    }
}

enum BodyPlan {
    None,
    Fixed(usize),
    Chunked,
    CloseDelimited,
}

fn transfer_encoding_items(value: &[u8]) -> Result<Vec<crate::parser_util::MsgParam>> {
    // Transfer-Encoding is critical. A malformed comma list invalidates the
    // complete message even though an empty valid list does not select
    // chunked framing.
    let (items, consumed) =
        crate::parser_util::msg_commalist_d(value).map_err(|_| MsgError::InvalidHeader)?;
    if consumed != value.len() {
        return Err(MsgError::InvalidHeader);
    }
    Ok(items)
}

fn first_transfer_encoding_is_identity(items: &[crate::parser_util::MsgParam]) -> bool {
    match items.first() {
        Some(first) => first.eq_ignore_ascii_case(b"identity"),
        None => true,
    }
}

fn body_plan(
    mode: ProtocolMode,
    start_line: &StartLine,
    headers: &[RawHeader],
) -> Result<BodyPlan> {
    let mut content_length_headers = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case(b"Content-Length"));
    let content_length = content_length_headers
        .next()
        .map(|header| msg_numeric_d(&header.value).map(|(value, _)| value))
        .transpose()
        .map_err(|_| MsgError::InvalidHeader)?;
    // Content-Length is a critical singleton in both SIP and HTTP. Upstream
    // moves duplicates to the error-header list and marks the message as
    // malformed; this safe API reports the framing error directly.
    if content_length_headers.next().is_some() {
        return Err(MsgError::InvalidHeader);
    }

    match mode {
        ProtocolMode::Fragment => Ok(content_length
            .map(|len| BodyPlan::Fixed(len as usize))
            .unwrap_or(BodyPlan::None)),
        ProtocolMode::Sip => {
            if let Some(len) = content_length {
                Ok(BodyPlan::Fixed(len as usize))
            } else {
                // SIP datagrams and end-of-stream message fragments may use
                // the remaining input as the body. Whether this is valid in a
                // persistent stream is decided by the caller using finish().
                Ok(BodyPlan::CloseDelimited)
            }
        }
        ProtocolMode::Http => {
            let mut transfer_encoding_headers = headers
                .iter()
                .filter(|header| header.name.eq_ignore_ascii_case(b"Transfer-Encoding"));
            let transfer_encoding = transfer_encoding_headers.next();
            // Transfer-Encoding is likewise a critical singleton in HTTP.
            // Duplicate detection happens even for statuses that cannot have
            // a body because upstream marks the complete message malformed.
            if transfer_encoding_headers.next().is_some() {
                return Err(MsgError::InvalidHeader);
            }

            // Transfer-Encoding is parsed as a critical header before the
            // no-body status exemptions, so malformed values invalidate even
            // 1xx/204/304 responses in upstream.
            let transfer_items = transfer_encoding
                .map(|te| transfer_encoding_items(&te.value))
                .transpose()?;

            if let StartLine::Status { status, .. } = start_line {
                if *status < 200 || *status == 204 || *status == 304 {
                    return Ok(BodyPlan::None);
                }
            }

            if let Some(items) = transfer_items {
                if !first_transfer_encoding_is_identity(&items) {
                    return Ok(BodyPlan::Chunked);
                }
            }

            if let Some(len) = content_length {
                return Ok(BodyPlan::Fixed(len as usize));
            }

            let multipart_byteranges = headers
                .iter()
                .find(|header| header.name.eq_ignore_ascii_case(b"Content-Type"))
                .and_then(|header| ContentType::parse(&header.value).ok())
                .is_some_and(|content_type| {
                    is_multipart_media_type(&content_type.media_type)
                        && content_type.subtype.eq_ignore_ascii_case(b"byteranges")
                });
            if multipart_byteranges {
                return Err(MsgError::InvalidHeader);
            }

            if start_line.is_request() {
                Ok(BodyPlan::None)
            } else {
                Ok(BodyPlan::CloseDelimited)
            }
        }
    }
}

fn parse_fixed_body(
    data: &[u8],
    pos: usize,
    len: usize,
    eof: bool,
) -> Result<Option<(Bytes, usize)>> {
    let available = data.len().saturating_sub(pos);
    if available >= len {
        Ok(Some((
            Bytes::copy_from_slice(&data[pos..pos + len]),
            pos + len,
        )))
    } else if eof {
        Err(MsgError::TruncatedMessage {
            expected: len,
            available,
        })
    } else {
        Ok(None)
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_chunked_body(
    data: &[u8],
    mut pos: usize,
    eof: bool,
    expander: Option<&CompactHeaderExpander>,
) -> Result<Option<(Bytes, Vec<RawHeader>, usize)>> {
    // Record chunk extents while scanning. Copying them into the decoded
    // body only after the final chunk avoids quadratic copy work when a
    // large chunked upload arrives in many TCP reads.
    let mut chunks: Vec<(usize, usize)> = Vec::new();

    loop {
        let Some((line_end, ending_len)) = find_line_end(data, pos, eof) else {
            return Ok(None);
        };
        if line_end == pos && ending_len == 0 {
            return Err(MsgError::InvalidChunkedBody);
        }
        let line = &data[pos..line_end];
        let next_pos = line_end + ending_len;

        // Upstream skips CRLF pairs before each chunk header. Empty physical
        // lines can therefore appear around chunk boundaries.
        if line.is_empty() {
            pos = next_pos;
            if eof && pos >= data.len() {
                return Err(MsgError::InvalidChunkedBody);
            }
            continue;
        }

        let mut cursor = 0usize;
        while matches!(byte_at(line, cursor), b' ' | b'\t') {
            cursor += 1;
        }
        let hex_start = cursor;
        let mut size = 0usize;
        while let Some(nibble) = hex_value(byte_at(line, cursor)) {
            size = size
                .checked_mul(16)
                .and_then(|value| value.checked_add(usize::from(nibble)))
                .ok_or(MsgError::InvalidChunkedBody)?;
            cursor += 1;
        }
        if cursor == hex_start {
            return Err(MsgError::InvalidChunkedBody);
        }
        while matches!(byte_at(line, cursor), b' ' | b'\t') {
            cursor += 1;
        }
        if cursor < line.len() && line[cursor] != b';' {
            return Err(MsgError::InvalidChunkedBody);
        }
        pos = next_pos;

        if size == 0 {
            let Some((trailers, end, trailer_separator)) =
                parse_headers_at(data, pos, eof, expander)?
            else {
                return Ok(None);
            };
            if !trailer_separator {
                return Ok(None);
            }
            let body_len = chunks.iter().map(|(_, len)| *len).sum();
            let mut body = Vec::with_capacity(body_len);
            for (start, len) in chunks {
                body.extend_from_slice(&data[start..start + len]);
            }
            return Ok(Some((Bytes::copy_from_slice(&body), trailers, end)));
        }

        let available = data.len().saturating_sub(pos);
        if available < size {
            if eof {
                return Err(MsgError::TruncatedMessage {
                    expected: size,
                    available,
                });
            }
            return Ok(None);
        }
        chunks.push((pos, size));
        pos += size;

        match byte_at(data, pos) {
            b'\r' if !eof && pos + 1 == data.len() => return Ok(None),
            b'\r' if byte_at(data, pos + 1) == b'\n' => pos += 2,
            b'\n' => pos += 1,
            b'\r' => pos += 1,
            _ if pos >= data.len() && !eof => return Ok(None),
            _ => return Err(MsgError::InvalidChunkedBody),
        }
    }
}

enum ParseOutcome {
    Incomplete,
    Complete {
        message: RawMessage,
        consumed: usize,
    },
}

fn parse_one(
    data: &[u8],
    eof: bool,
    mode: ProtocolMode,
    expander: Option<&CompactHeaderExpander>,
) -> Result<ParseOutcome> {
    // Upstream extract_first() skips arbitrary leading IS_LWS bytes before
    // the first line, including blank lines and whitespace-only lines.
    let mut start = 0usize;
    while start < data.len() && is_lws(data[start]) {
        start += 1;
    }
    if start == data.len() {
        return Ok(ParseOutcome::Incomplete);
    }

    let Some((first_end, first_ending_len)) = find_line_end(data, start, eof) else {
        return Ok(ParseOutcome::Incomplete);
    };
    if first_end == start {
        return Err(MsgError::InvalidStartLine);
    }
    let start_line = parse_start_line(&data[start..first_end], mode)?;
    let mut pos = first_end + first_ending_len;
    // extract_first() consumes horizontal whitespace at the start of the
    // first header line as first-line lookahead. Consequently Sofia accepts
    // an indented first header even though later continuation lines require
    // a preceding header.
    while matches!(byte_at(data, pos), b' ' | b'\t') {
        pos += 1;
    }

    let Some((headers, headers_end, header_separator)) =
        parse_headers_at(data, pos, eof, expander)?
    else {
        return Ok(ParseOutcome::Incomplete);
    };
    if !header_separator {
        return Ok(ParseOutcome::Incomplete);
    }
    pos = headers_end;

    match body_plan(mode, &start_line, &headers)? {
        BodyPlan::None => Ok(ParseOutcome::Complete {
            message: RawMessage {
                start_line,
                headers,
                body: Bytes::new(),
                trailers: Vec::new(),
                framing: BodyFraming::None,
            },
            consumed: pos,
        }),
        BodyPlan::Fixed(len) => {
            let Some((body, end)) = parse_fixed_body(data, pos, len, eof)? else {
                return Ok(ParseOutcome::Incomplete);
            };
            Ok(ParseOutcome::Complete {
                message: RawMessage {
                    start_line,
                    headers,
                    body,
                    trailers: Vec::new(),
                    framing: BodyFraming::ContentLength(len as u64),
                },
                consumed: end,
            })
        }
        BodyPlan::Chunked => {
            let Some((body, trailers, end)) = parse_chunked_body(data, pos, eof, expander)? else {
                return Ok(ParseOutcome::Incomplete);
            };
            Ok(ParseOutcome::Complete {
                message: RawMessage {
                    start_line,
                    headers,
                    body,
                    trailers,
                    framing: BodyFraming::Chunked,
                },
                consumed: end,
            })
        }
        BodyPlan::CloseDelimited => {
            if !eof {
                // In a persistent SIP stream a message without
                // Content-Length is malformed as soon as any byte follows
                // the header separator. With no byte available yet upstream
                // waits for more input or EOS.
                if mode == ProtocolMode::Sip && data.len() > pos {
                    return Err(MsgError::InvalidHeader);
                }
                return Ok(ParseOutcome::Incomplete);
            }
            Ok(ParseOutcome::Complete {
                message: RawMessage {
                    start_line,
                    headers,
                    body: Bytes::copy_from_slice(&data[pos..]),
                    trailers: Vec::new(),
                    framing: BodyFraming::CloseDelimited,
                },
                consumed: data.len(),
            })
        }
    }
}

/// Incremental stream/datagram message parser.
///
/// Feed TCP chunks with [`MessageParser::feed`]. Each call returns all
/// messages completed by the newly available bytes. Call
/// [`MessageParser::finish`] at end of stream to complete close-delimited
/// bodies and final header fragments. For datagrams, use
/// [`MessageParser::parse_datagram`].
pub struct MessageParser {
    mode: ProtocolMode,
    buffer: Vec<u8>,
    eof: bool,
    max_size: Option<usize>,
    compact_expander: Option<CompactHeaderExpander>,
}

impl MessageParser {
    /// Creates an incremental parser using the selected protocol rules.
    pub fn new(mode: ProtocolMode) -> Self {
        let compact_expander: Option<CompactHeaderExpander> = if mode == ProtocolMode::Sip {
            Some(Arc::new(sip_compact_header_name))
        } else {
            None
        };
        Self {
            mode,
            buffer: Vec::new(),
            eof: false,
            max_size: None,
            compact_expander,
        }
    }

    /// Creates a SIP-mode parser.
    pub fn sip() -> Self {
        Self::new(ProtocolMode::Sip)
    }

    /// Creates an HTTP-mode parser.
    pub fn http() -> Self {
        Self::new(ProtocolMode::Http)
    }

    /// Sets a maximum buffered incomplete-message size.
    pub fn with_max_size(mut self, max_size: usize) -> Self {
        self.max_size = Some(max_size);
        self
    }

    /// Installs the compact-header expansion hook.
    pub fn set_compact_header_expander<F>(&mut self, expander: F)
    where
        F: Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    {
        self.compact_expander = Some(Arc::new(expander));
    }

    /// Returns this parser with the compact-header expansion hook installed.
    pub fn with_compact_header_expander<F>(mut self, expander: F) -> Self
    where
        F: Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    {
        self.set_compact_header_expander(expander);
        self
    }

    /// Feeds one input chunk and returns every message completed by it.
    pub fn feed(
        &mut self,
        chunk: &[u8],
    ) -> std::result::Result<Vec<RawMessage>, MessageBatchError> {
        if self.eof {
            return Err(MessageBatchError::new(MsgError::TrailingInput, Vec::new()));
        }
        self.buffer.extend_from_slice(chunk);
        self.extract_available()
    }

    /// Marks end of stream and extracts final close-delimited or fragment
    /// messages. An incomplete fixed-length or chunked body is an error.
    pub fn finish(&mut self) -> std::result::Result<Vec<RawMessage>, MessageBatchError> {
        self.eof = true;
        let messages = self.extract_available()?;
        self.discard_leading_lws();
        if !self.buffer.is_empty() {
            return Err(MessageBatchError::new(
                MsgError::IncompleteMessage,
                messages,
            ));
        }
        Ok(messages)
    }

    /// Parses exactly one message from a datagram or complete byte slice.
    pub fn parse_datagram(mode: ProtocolMode, input: &[u8]) -> Result<RawMessage> {
        let mut parser = Self::new(mode);
        parser.buffer.extend_from_slice(input);
        parser.eof = true;
        let mut messages = parser.extract_available().map_err(|error| error.error)?;
        parser.discard_leading_lws();
        if !parser.buffer.is_empty() {
            return Err(MsgError::IncompleteMessage);
        }
        if messages.is_empty() {
            return Err(MsgError::IncompleteMessage);
        }
        if messages.len() != 1 {
            return Err(MsgError::TrailingInput);
        }
        Ok(messages.remove(0))
    }

    fn discard_leading_lws(&mut self) {
        let len = self.buffer.iter().take_while(|&&byte| is_lws(byte)).count();
        if len > 0 {
            self.buffer.drain(..len);
        }
    }

    fn extract_available(&mut self) -> std::result::Result<Vec<RawMessage>, MessageBatchError> {
        let mut messages = Vec::new();
        loop {
            self.discard_leading_lws();
            if self.buffer.is_empty() {
                break;
            }
            let outcome = match parse_one(
                &self.buffer,
                self.eof,
                self.mode,
                self.compact_expander.as_ref(),
            ) {
                Ok(outcome) => outcome,
                Err(error) => return Err(MessageBatchError::new(error, messages)),
            };
            match outcome {
                ParseOutcome::Incomplete => {
                    if let Some(max) = self.max_size {
                        if self.buffer.len() > max {
                            return Err(MessageBatchError::new(
                                MsgError::MessageTooLarge {
                                    size: self.buffer.len(),
                                    max,
                                },
                                messages,
                            ));
                        }
                    }
                    break;
                }
                ParseOutcome::Complete { message, consumed } => {
                    self.buffer.drain(..consumed);
                    messages.push(message);
                }
            }
        }
        Ok(messages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mime::mime_compact_header_name;

    #[test]
    fn parses_simple_sip_datagram() {
        let input = b"INVITE sip:alice@example.com SIP/2.0\r\nContent-Length: 5\r\nX-Unknown: yes\r\n\r\nhello";
        let msg = RawMessage::parse_sip(input).unwrap();
        assert!(msg.start_line.is_request());
        assert_eq!(msg.header(b"content-length").unwrap().value, b"5");
        assert_eq!(msg.header(b"X-Unknown").unwrap().value, b"yes");
        assert_eq!(msg.body.as_ref(), b"hello");
        assert_eq!(msg.framing, BodyFraming::ContentLength(5));
    }

    #[test]
    fn start_line_status_rules() {
        let msg =
            RawMessage::parse_http(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert!(matches!(
            msg.start_line,
            StartLine::Status { status: 404, .. }
        ));
        assert_eq!(msg.start_line.encode(), b"HTTP/1.1 404 Not Found");
    }

    #[test]
    fn incremental_fixed_length_streaming() {
        let bytes = b"MESSAGE sip:bob@example.com SIP/2.0\r\nContent-Length: 11\r\n\r\nhello world";
        let mut parser = MessageParser::sip();
        assert!(parser.feed(&bytes[..20]).unwrap().is_empty());
        assert!(parser.feed(&bytes[20..45]).unwrap().is_empty());
        let messages = parser.feed(&bytes[45..]).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].body.as_ref(), b"hello world");
    }

    #[test]
    fn parses_pipelined_messages() {
        let one = b"OPTIONS sip:a SIP/2.0\r\nContent-Length: 0\r\n\r\n";
        let two = b"OPTIONS sip:b SIP/2.0\r\nContent-Length: 0\r\n\r\n";
        let mut input = one.to_vec();
        input.extend_from_slice(two);
        let mut parser = MessageParser::sip();
        let messages = parser.feed(&input).unwrap();
        assert_eq!(messages.len(), 2);
    }

    #[test]
    fn unfolds_header_continuations_and_expands_compact_names() {
        let input = b"INVITE sip:a SIP/2.0\r\nc: text/plain;\r\n\tcharset=utf-8\r\nl: 3\r\n\r\nabc";
        let mut parser = MessageParser::sip();
        parser.set_compact_header_expander(mime_compact_header_name);
        let mut messages = parser.feed(input).unwrap();
        messages.extend(parser.finish().unwrap());
        let msg = messages.remove(0);
        assert_eq!(
            msg.header(b"Content-Type").unwrap().value,
            b"text/plain; charset=utf-8"
        );
        assert_eq!(msg.header(b"Content-Type").unwrap().wire_name, b"c");
        assert_eq!(msg.body.as_ref(), b"abc");
    }

    #[test]
    fn http_chunked_body_and_trailers() {
        let input = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;ext=yes\r\npedia\r\n0\r\nX-Trailer: done\r\n\r\n";
        let msg = RawMessage::parse_http(input).unwrap();
        assert_eq!(msg.body.as_ref(), b"Wikipedia");
        assert_eq!(msg.trailers[0].name, b"X-Trailer");
        assert_eq!(msg.framing, BodyFraming::Chunked);
        let encoded = msg.encode();
        let reparsed = RawMessage::parse_http(encoded.as_ref()).unwrap();
        assert_eq!(reparsed.body, msg.body);
    }

    #[test]
    fn http_no_body_status_rules() {
        let input = b"HTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        let mut parser = MessageParser::http();
        let messages = parser.feed(input).unwrap();
        assert_eq!(messages.len(), 2);
        assert!(messages.iter().all(|message| message.body.is_empty()));
        assert!(messages
            .iter()
            .all(|message| message.framing == BodyFraming::None));
    }

    #[test]
    fn close_delimited_http_response() {
        let msg = RawMessage::parse_http(b"HTTP/1.0 200 OK\r\n\r\nclose body").unwrap();
        assert_eq!(msg.body.as_ref(), b"close body");
        assert_eq!(msg.framing, BodyFraming::CloseDelimited);
    }

    #[test]
    fn round_trip_canonical_serialization() {
        let input = b"INVITE sip:a SIP/2.0\nX-Test: one\n\two\nContent-Length: 4\n\nbody";
        let msg = RawMessage::parse_sip(input).unwrap();
        assert_eq!(msg.header(b"X-Test").unwrap().value, b"one wo");
        let encoded = msg.encode();
        assert!(encoded.as_ref().starts_with(b"INVITE sip:a SIP/2.0\r\n"));
        let reparsed = RawMessage::parse_sip(encoded.as_ref()).unwrap();
        assert_eq!(reparsed.body.as_ref(), b"body");
    }
}
