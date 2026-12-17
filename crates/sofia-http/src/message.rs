//! HTTP message representation, parsing, serialization, and helpers.

use std::cmp::Ordering;

use bytes::{Bytes, BytesMut};
use sofia_bnf::is_lws;
use sofia_msg::{BodyFraming, RawHeader, RawMessage, StartLine};
use sofia_url::{url_cmp, url_unescape, Url, UrlScheme};

use crate::error::{invalid_url, HttpError, Result};
use crate::headers::{
    Connection, ContentLength, ContentType, Host, HttpHeader, SecWebSocketAccept, SecWebSocketKey,
    SecWebSocketProtocol, SecWebSocketVersion, TransferEncoding, Upgrade,
};
use crate::method::{HttpMethod, HttpRequestLine, HttpStatusLine, HttpVersion};
use crate::status::http_status_phrase;

/// HTTP start line: either a request line or a status line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpStartLine {
    /// Request line. Boxing keeps the substantially smaller status-line
    /// variant from paying for the URL representation in every message.
    Request(Box<HttpRequestLine>),
    /// Status line.
    Status(HttpStatusLine),
}

impl From<HttpRequestLine> for HttpStartLine {
    fn from(line: HttpRequestLine) -> Self {
        Self::Request(Box::new(line))
    }
}

impl From<HttpStatusLine> for HttpStartLine {
    fn from(line: HttpStatusLine) -> Self {
        Self::Status(line)
    }
}

impl HttpStartLine {
    /// Encodes the start line without a line ending.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Request(line) => line.encode(),
            Self::Status(line) => line.encode(),
        }
    }

    /// Returns true for a request line.
    #[must_use]
    pub fn is_request(&self) -> bool {
        matches!(self, Self::Request(_))
    }

    /// Returns true for a status line.
    #[must_use]
    pub fn is_status(&self) -> bool {
        matches!(self, Self::Status(_))
    }

    /// Returns the request line, if present.
    #[must_use]
    pub fn request(&self) -> Option<&HttpRequestLine> {
        match self {
            Self::Request(line) => Some(line),
            Self::Status(_) => None,
        }
    }

    /// Returns the status line, if present.
    #[must_use]
    pub fn status(&self) -> Option<&HttpStatusLine> {
        match self {
            Self::Request(_) => None,
            Self::Status(line) => Some(line),
        }
    }
}

/// Parsed HTTP message with typed headers and a decoded body.
///
/// `headers` preserves wire order and repeated headers. Unknown extension
/// headers are retained as raw values. Chunked bodies are decoded by
/// `sofia-msg`; re-serialization writes one canonical chunk plus the
/// terminating chunk when [`BodyFraming::Chunked`] is retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpMessage {
    /// Request or status line.
    pub start_line: HttpStartLine,
    /// Typed headers in wire order.
    pub headers: Vec<HttpHeader>,
    /// Decoded message body.
    pub body: Bytes,
    /// Typed chunked-message trailers.
    pub trailers: Vec<HttpHeader>,
    /// Framing used by the original wire representation.
    pub framing: BodyFraming,
}

fn transfer_encoding_items(headers: &[HttpHeader]) -> impl Iterator<Item = &[u8]> + '_ {
    headers
        .iter()
        .filter_map(|header| match header {
            HttpHeader::TransferEncoding(encoding) => Some(encoding.items.iter()),
            _ => None,
        })
        .flatten()
        .map(Vec::as_slice)
}

fn uses_nonidentity_transfer_encoding(headers: &[HttpHeader]) -> bool {
    transfer_encoding_items(headers)
        .next()
        .is_some_and(|item| !item.eq_ignore_ascii_case(b"identity"))
}

fn infer_body_framing(start_line: &HttpStartLine, headers: &[HttpHeader]) -> BodyFraming {
    let no_body_status = start_line
        .status()
        .is_some_and(|status| status.status < 200 || status.status == 204 || status.status == 304);
    let transfer_encoded = uses_nonidentity_transfer_encoding(headers);
    let content_length = headers.iter().find_map(|header| match header {
        HttpHeader::ContentLength(length) => Some(u64::from(length.0)),
        _ => None,
    });

    if no_body_status {
        BodyFraming::None
    } else if transfer_encoded {
        BodyFraming::Chunked
    } else if let Some(length) = content_length {
        BodyFraming::ContentLength(length)
    } else if start_line.is_status() {
        BodyFraming::CloseDelimited
    } else {
        BodyFraming::None
    }
}

fn trim_lws_bytes(value: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = value.len();
    while start < end && is_lws(value[start]) {
        start += 1;
    }
    while end > start && is_lws(value[end - 1]) {
        end -= 1;
    }
    &value[start..end]
}

fn line_end(data: &[u8], pos: usize) -> Option<(usize, usize)> {
    let mut index = pos;
    while index < data.len() {
        match data[index] {
            b'\n' => return Some((index, 1)),
            b'\r' => {
                return Some((
                    index,
                    if data.get(index + 1) == Some(&b'\n') {
                        2
                    } else {
                        1
                    },
                ))
            }
            _ => index += 1,
        }
    }
    None
}

/// Merges repeated Transfer-Encoding header fields before delegating to
/// `sofia-msg`.
///
/// Upstream HTTP classes treat Transfer-Encoding as an appendable critical
/// list, so repeated fields are combined. The shared framing crate currently
/// rejects duplicates as if the header were a singleton. This compatibility
/// shim is deliberately limited to the header block and preserves all other
/// bytes exactly.
fn merge_repeated_transfer_encoding(input: &[u8]) -> Option<Vec<u8>> {
    struct Line<'a> {
        start: usize,
        end: usize,
        next: usize,
        text: &'a [u8],
    }

    let mut start = 0usize;
    while start < input.len() && is_lws(input[start]) {
        start += 1;
    }
    let (first_end, first_ending) = line_end(input, start)?;
    let mut pos = first_end + first_ending;
    let mut lines = Vec::new();

    loop {
        let (end, ending) = line_end(input, pos)?;
        let next = end + ending;
        lines.push(Line {
            start: pos,
            end,
            next,
            text: &input[pos..end],
        });
        pos = next;
        if lines
            .last()
            .is_some_and(|line: &Line<'_>| line.text.is_empty())
            || pos >= input.len()
        {
            break;
        }
    }
    if !lines
        .last()
        .is_some_and(|line: &Line<'_>| line.text.is_empty())
    {
        return None;
    }

    let mut values: Vec<Vec<u8>> = Vec::new();
    let mut current_te: Option<usize> = None;
    for line in &lines {
        if matches!(line.text.first(), Some(b' ' | b'\t')) {
            if let Some(index) = current_te {
                let continuation = trim_lws_bytes(line.text);
                if !continuation.is_empty() {
                    if !values[index].is_empty() {
                        values[index].push(b' ');
                    }
                    values[index].extend_from_slice(continuation);
                }
            }
            continue;
        }

        let is_te = line
            .text
            .iter()
            .position(|&byte| byte == b':')
            .is_some_and(|colon| {
                trim_lws_bytes(&line.text[..colon]).eq_ignore_ascii_case(b"Transfer-Encoding")
            });
        if is_te {
            let colon = line.text.iter().position(|&byte| byte == b':')?;
            values.push(trim_lws_bytes(&line.text[colon + 1..]).to_vec());
            current_te = Some(values.len() - 1);
        } else {
            current_te = None;
        }
    }

    if values.len() < 2 {
        return None;
    }

    let mut merged = Vec::new();
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            merged.extend_from_slice(b", ");
        }
        merged.extend_from_slice(value);
    }

    let mut output = Vec::with_capacity(input.len());
    output.extend_from_slice(&input[..lines[0].start]);
    let mut wrote_merged = false;
    let mut skipping_te_continuation = false;

    for line in &lines {
        if matches!(line.text.first(), Some(b' ' | b'\t')) {
            if !skipping_te_continuation {
                output.extend_from_slice(&input[line.start..line.next]);
            }
            continue;
        }

        let is_te = line
            .text
            .iter()
            .position(|&byte| byte == b':')
            .is_some_and(|colon| {
                trim_lws_bytes(&line.text[..colon]).eq_ignore_ascii_case(b"Transfer-Encoding")
            });
        skipping_te_continuation = is_te;
        if is_te {
            if !wrote_merged {
                output.extend_from_slice(b"Transfer-Encoding: ");
                output.extend_from_slice(&merged);
                output.extend_from_slice(&input[line.end..line.next]);
                wrote_merged = true;
            }
            continue;
        }
        output.extend_from_slice(&input[line.start..line.next]);
    }
    output.extend_from_slice(&input[pos..]);
    Some(output)
}

/// Parses the HTTP/0.9 simple-request form, which ends after the request
/// line and has no header separator.
///
/// The generic message parser requires a blank line for HTTP/1.x header
/// blocks. Upstream's EOF completion path accepts this one-line form, so the
/// HTTP layer recognizes it locally rather than weakening `sofia-msg`'s
/// general framing rules.
fn parse_http09_simple_request(input: &[u8]) -> Option<RawMessage> {
    let mut start = 0usize;
    while start < input.len() && is_lws(input[start]) {
        start += 1;
    }
    let (first_end, first_ending) = line_end(input, start)?;
    if first_end == start {
        return None;
    }

    // extract_first() consumes horizontal whitespace after the first line as
    // lookahead. Anything else belongs to a header block or body and is not a
    // simple request.
    if !input[first_end + first_ending..]
        .iter()
        .all(|byte| matches!(byte, b' ' | b'\t'))
    {
        return None;
    }

    let line = &input[start..first_end];
    if line.contains(&0) {
        return None;
    }
    let parsed = HttpRequestLine::parse(line).ok()?;
    if parsed.version != HttpVersion::Http09 {
        return None;
    }
    let (method, target, version) = sofia_msg::msg_firstline_d(line).ok()?;

    Some(RawMessage {
        start_line: StartLine::Request {
            method: Bytes::copy_from_slice(method).into(),
            target: Bytes::copy_from_slice(target).into(),
            version: Bytes::copy_from_slice(version).into(),
        },
        headers: Vec::new(),
        body: Bytes::new().into(),
        trailers: Vec::new(),
        framing: BodyFraming::None,
    })
}

fn parse_raw_http(input: &[u8]) -> std::result::Result<RawMessage, sofia_msg::MsgError> {
    match RawMessage::parse_http(input) {
        Ok(raw) => Ok(raw),
        Err(error) => {
            if let Some(raw) = parse_http09_simple_request(input) {
                return Ok(raw);
            }
            match merge_repeated_transfer_encoding(input) {
                Some(normalized) => RawMessage::parse_http(&normalized),
                None => Err(error),
            }
        }
    }
}

impl TryFrom<&[u8]> for HttpMessage {
    type Error = HttpError;

    fn try_from(input: &[u8]) -> Result<Self> {
        Self::parse(input)
    }
}

impl TryFrom<&RawMessage> for HttpMessage {
    type Error = HttpError;

    fn try_from(raw: &RawMessage) -> Result<Self> {
        Self::from_raw_message(raw)
    }
}

impl TryFrom<RawMessage> for HttpMessage {
    type Error = HttpError;

    fn try_from(raw: RawMessage) -> Result<Self> {
        Self::from_raw_message(&raw)
    }
}

impl From<&HttpMessage> for RawMessage {
    fn from(message: &HttpMessage) -> Self {
        message.to_raw_message()
    }
}

impl From<HttpMessage> for RawMessage {
    fn from(message: HttpMessage) -> Self {
        message.to_raw_message()
    }
}

impl HttpMessage {
    /// Creates a message from explicit parts. Framing is inferred from typed
    /// `Transfer-Encoding` and `Content-Length` headers using upstream's
    /// first-transfer-coding test; 1xx, 204, and 304 responses have no body,
    /// and other responses without either header are close-delimited.
    #[must_use]
    pub fn new(start_line: HttpStartLine, headers: Vec<HttpHeader>, body: Bytes) -> Self {
        let framing = infer_body_framing(&start_line, &headers);
        Self {
            start_line,
            headers,
            body,
            trailers: Vec::new(),
            framing,
        }
    }

    /// Builds an HTTP/1.1 request message.
    pub fn request(method: HttpMethod, target: impl AsRef<str>) -> Result<Self> {
        Self::request_with_version(method, target, HttpVersion::Http11)
    }

    /// Builds a request message with an explicit HTTP version.
    pub fn request_with_version(
        method: HttpMethod,
        target: impl AsRef<str>,
        version: HttpVersion,
    ) -> Result<Self> {
        let url =
            Url::parse(target.as_ref()).map_err(|source| invalid_url("request target", source))?;
        Ok(Self::request_with_url(method, url, version))
    }

    /// Builds a request message from an already parsed URL.
    #[must_use]
    pub fn request_with_url(method: HttpMethod, url: Url, version: HttpVersion) -> Self {
        Self::new(
            HttpStartLine::Request(Box::new(HttpRequestLine::new(method, url, version))),
            Vec::new(),
            Bytes::new(),
        )
    }

    /// Builds an HTTP/1.1 response using the canonical upstream reason
    /// phrase. Unknown extension statuses in 100..=699 use upstream's
    /// single-space phrase; statuses outside that range are rejected.
    pub fn response(status: u16) -> Result<Self> {
        let phrase = http_status_phrase(status).ok_or(HttpError::UnknownStatus(status))?;
        Ok(Self::response_with_reason(
            u32::from(status),
            phrase,
            HttpVersion::Http11,
        ))
    }

    /// Builds a response with an explicit reason phrase and version.
    #[must_use]
    pub fn response_with_reason(
        status: u32,
        reason: impl Into<Vec<u8>>,
        version: HttpVersion,
    ) -> Self {
        Self::new(
            HttpStartLine::Status(HttpStatusLine::new(version, status, reason)),
            Vec::new(),
            Bytes::new(),
        )
    }

    /// Parses one complete HTTP message from bytes using `sofia-msg` framing.
    ///
    /// Because responses without `Content-Length` are close-delimited, the
    /// input end is treated as end of stream.
    pub fn parse(input: impl AsRef<[u8]>) -> Result<Self> {
        let raw = parse_raw_http(input.as_ref())?;
        Self::from_raw_message(&raw)
    }

    /// Converts a protocol-neutral [`RawMessage`] into typed HTTP form.
    pub fn from_raw_message(raw: &RawMessage) -> Result<Self> {
        let start_line = match &raw.start_line {
            StartLine::Request {
                method,
                target,
                version,
            } => {
                let method = HttpMethod::parse(method)?;
                let target =
                    std::str::from_utf8(target).map_err(|_| HttpError::InvalidRequestLine)?;
                let url =
                    Url::parse(target).map_err(|source| invalid_url("request target", source))?;
                let version = HttpVersion::parse(version)?;
                HttpStartLine::Request(Box::new(HttpRequestLine::new(method, url, version)))
            }
            StartLine::Status {
                version,
                status,
                reason,
            } => HttpStartLine::Status(HttpStatusLine::new(
                HttpVersion::parse(version)?,
                *status,
                reason.to_vec(),
            )),
        };

        let headers = raw
            .headers
            .iter()
            .map(|header| HttpHeader::parse(&header.name, &header.value))
            .collect::<Result<Vec<_>>>()?;
        let trailers = raw
            .trailers
            .iter()
            .map(|header| HttpHeader::parse(&header.name, &header.value))
            .collect::<Result<Vec<_>>>()?;

        Ok(Self {
            start_line,
            headers,
            body: raw.body.clone().into(),
            trailers,
            framing: raw.framing,
        })
    }

    /// Converts this typed message back to the protocol-neutral raw form.
    #[must_use]
    pub fn to_raw_message(&self) -> RawMessage {
        let start_line = match &self.start_line {
            HttpStartLine::Request(line) => StartLine::Request {
                method: Bytes::copy_from_slice(line.method.as_str().as_bytes()).into(),
                target: Bytes::from(line.url.to_string().into_bytes()).into(),
                version: Bytes::copy_from_slice(line.version.as_str().as_bytes()).into(),
            },
            HttpStartLine::Status(line) => StartLine::Status {
                version: Bytes::copy_from_slice(line.version.as_str().as_bytes()).into(),
                status: line.status,
                reason: Bytes::from(line.reason.clone()).into(),
            },
        };
        RawMessage {
            start_line,
            headers: self
                .headers
                .iter()
                .map(|header| RawHeader::new(header.name().to_vec(), header.encode_value()))
                .collect(),
            body: self.body.clone().into(),
            trailers: self
                .trailers
                .iter()
                .map(|header| RawHeader::new(header.name().to_vec(), header.encode_value()))
                .collect(),
            framing: self.framing,
        }
    }

    /// Serializes the message in canonical CRLF wire form.
    ///
    /// Header fields are not recalculated; use [`HttpMessage::set_body`] or
    /// [`HttpMessage::complete`] to synchronize `Content-Length` after changing
    /// the body.
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        let mut out = BytesMut::new();
        out.extend_from_slice(&self.start_line.encode());
        out.extend_from_slice(b"\r\n");
        for header in &self.headers {
            out.extend_from_slice(&header.encode());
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
                out.extend_from_slice(&trailer.encode());
            }
            out.extend_from_slice(b"\r\n");
        } else {
            out.extend_from_slice(&self.body);
        }
        out
    }

    /// Serializes and validates the complete wire representation as UTF-8.
    pub fn encode_string(&self) -> Result<String> {
        String::from_utf8(self.encode().to_vec()).map_err(|_| HttpError::InvalidUtf8)
    }

    /// Appends a header and returns the updated message for builder-style use.
    /// Adding `Transfer-Encoding` or `Content-Length` re-infers framing so a
    /// chunked builder receives the terminating chunk when encoded.
    #[must_use]
    pub fn with_header(mut self, header: HttpHeader) -> Self {
        self.push_header(header);
        self
    }

    /// Appends a header in wire order. Adding `Transfer-Encoding` or
    /// `Content-Length` re-infers framing with the same first-transfer-coding
    /// rules as construction; when chunked framing wins, conflicting
    /// `Content-Length` fields are removed.
    pub fn push_header(&mut self, header: HttpHeader) {
        let affects_framing = matches!(
            header,
            HttpHeader::TransferEncoding(_) | HttpHeader::ContentLength(_)
        );
        self.headers.push(header);
        if affects_framing {
            self.framing = infer_body_framing(&self.start_line, &self.headers);
            if self.framing == BodyFraming::Chunked {
                self.headers
                    .retain(|header| !matches!(header, HttpHeader::ContentLength(_)));
            }
        }
    }

    /// Returns typed headers with a case-insensitive canonical or wire name.
    pub fn headers_named<'a>(
        &'a self,
        name: &'a [u8],
    ) -> impl Iterator<Item = &'a HttpHeader> + 'a {
        self.headers
            .iter()
            .filter(move |header| header.name().eq_ignore_ascii_case(name))
    }

    /// Returns the first typed header with a case-insensitive name.
    #[must_use]
    pub fn header_named<'a>(&'a self, name: &[u8]) -> Option<&'a HttpHeader> {
        self.headers
            .iter()
            .find(|header| header.name().eq_ignore_ascii_case(name))
    }

    /// Replaces the body and synchronizes its framing. When upstream's
    /// first-transfer-coding rule selects chunked framing, existing
    /// `Content-Length` fields are removed and the transfer codings (including
    /// compression codings) are preserved. Otherwise the body is fixed-length
    /// and a single `Content-Length` header is synchronized.
    pub fn set_body(&mut self, body: impl Into<Bytes>) -> Result<()> {
        let body = body.into();
        if !uses_nonidentity_transfer_encoding(&self.headers) {
            u32::try_from(body.len()).map_err(|_| HttpError::BodyTooLarge(body.len()))?;
        }
        self.body = body;
        if self.complete_transfer_encoded_body() {
            return Ok(());
        }
        self.update_content_length()
    }

    fn complete_transfer_encoded_body(&mut self) -> bool {
        let transfer_encoded = uses_nonidentity_transfer_encoding(&self.headers);
        if !transfer_encoded {
            return false;
        }

        self.headers
            .retain(|header| !matches!(header, HttpHeader::ContentLength(_)));
        self.framing = if self.start_line.status().is_some_and(|status| {
            status.status < 200 || status.status == 204 || status.status == 304
        }) {
            BodyFraming::None
        } else {
            BodyFraming::Chunked
        };
        true
    }

    fn update_content_length(&mut self) -> Result<()> {
        let len =
            u32::try_from(self.body.len()).map_err(|_| HttpError::BodyTooLarge(self.body.len()))?;
        self.headers
            .retain(|header| !matches!(header, HttpHeader::TransferEncoding(_)));
        let typed = HttpHeader::ContentLength(ContentLength(len));
        if let Some(position) = self
            .headers
            .iter()
            .position(|header| matches!(header, HttpHeader::ContentLength(_)))
        {
            self.headers[position] = typed;
            let mut index = position + 1;
            while index < self.headers.len() {
                if matches!(self.headers[index], HttpHeader::ContentLength(_)) {
                    self.headers.remove(index);
                } else {
                    index += 1;
                }
            }
        } else {
            self.headers.push(typed);
        }
        self.framing = BodyFraming::ContentLength(u64::from(len));
        Ok(())
    }

    /// Returns this message after replacing the body and synchronizing
    /// `Content-Length`.
    pub fn with_body(mut self, body: impl Into<Bytes>) -> Result<Self> {
        self.set_body(body)?;
        Ok(self)
    }

    /// Ensures that the message has explicit self-delimiting framing. When
    /// upstream's first-transfer-coding rule selects chunked framing, the
    /// codings are preserved and any `Content-Length` fields are removed
    /// instead of emitting an inconsistent TE+CL representation. Otherwise a
    /// `Content-Length` header is present, matching upstream
    /// `http_message_complete()`; an existing value is preserved even when it
    /// differs from the body length. Use [`HttpMessage::set_body`] when a
    /// fixed-length header should instead be recalculated.
    pub fn complete(&mut self) -> Result<()> {
        if self.complete_transfer_encoded_body() {
            return Ok(());
        }
        if let Some(existing) = self.content_length() {
            self.headers
                .retain(|header| !matches!(header, HttpHeader::TransferEncoding(_)));
            self.framing = BodyFraming::ContentLength(u64::from(existing.0));
            return Ok(());
        }

        let len =
            u32::try_from(self.body.len()).map_err(|_| HttpError::BodyTooLarge(self.body.len()))?;
        self.headers
            .retain(|header| !matches!(header, HttpHeader::TransferEncoding(_)));
        self.headers
            .push(HttpHeader::ContentLength(ContentLength(len)));
        self.framing = BodyFraming::ContentLength(u64::from(len));
        Ok(())
    }

    /// Completes a request message using upstream `http_request_complete()`
    /// rules: the message must have a request line and a `Host` header.
    /// Unlike [`HttpMessage::complete`], upstream recalculates an existing
    /// `Content-Length` when it differs from the payload length.
    pub fn complete_request(&mut self) -> Result<()> {
        if !self.start_line.is_request() {
            return Err(HttpError::MissingRequestLine);
        }
        if self.host().is_none() {
            return Err(HttpError::MissingHostHeader);
        }
        if self.complete_transfer_encoded_body() {
            return Ok(());
        }
        self.update_content_length()
    }

    /// Returns true when this message carries the pair of upgrade tokens
    /// needed for a WebSocket opening handshake.
    #[must_use]
    pub fn is_websocket_upgrade(&self) -> bool {
        self.connection_requests_upgrade() && self.upgrades_to_websocket()
    }

    /// Marks the decoded body as chunked without changing the
    /// `Transfer-Encoding` header. This is primarily useful when constructing
    /// test or gateway messages explicitly.
    pub fn set_chunked_body(&mut self, body: impl Into<Bytes>) {
        self.body = body.into();
        self.framing = BodyFraming::Chunked;
    }

    /// Returns the first typed `Host` header.
    #[must_use]
    pub fn host(&self) -> Option<&Host> {
        self.headers.iter().find_map(|header| match header {
            HttpHeader::Host(host) => Some(host),
            _ => None,
        })
    }

    /// Returns the first typed `Connection` header.
    #[must_use]
    pub fn connection(&self) -> Option<&Connection> {
        self.headers.iter().find_map(|header| match header {
            HttpHeader::Connection(connection) => Some(connection),
            _ => None,
        })
    }

    /// Returns the first typed `Upgrade` header.
    #[must_use]
    pub fn upgrade(&self) -> Option<&Upgrade> {
        self.headers.iter().find_map(|header| match header {
            HttpHeader::Upgrade(upgrade) => Some(upgrade),
            _ => None,
        })
    }

    /// Returns the first typed `Transfer-Encoding` header.
    ///
    /// Use [`HttpMessage::transfer_encoding_items`] when the upstream logical
    /// list formed by repeated header fields is needed.
    #[must_use]
    pub fn transfer_encoding(&self) -> Option<&TransferEncoding> {
        self.headers.iter().find_map(|header| match header {
            HttpHeader::TransferEncoding(transfer_encoding) => Some(transfer_encoding),
            _ => None,
        })
    }

    /// Returns transfer codings from all `Transfer-Encoding` fields in wire
    /// order. This is the logical list upstream forms by appending repeated
    /// fields.
    pub fn transfer_encoding_items(&self) -> impl Iterator<Item = &[u8]> + '_ {
        transfer_encoding_items(&self.headers)
    }

    /// Returns the first typed `Content-Length` header.
    #[must_use]
    pub fn content_length(&self) -> Option<ContentLength> {
        self.headers.iter().find_map(|header| match header {
            HttpHeader::ContentLength(length) => Some(*length),
            _ => None,
        })
    }

    /// Returns the first typed `Content-Type` header.
    #[must_use]
    pub fn content_type(&self) -> Option<&ContentType> {
        self.headers.iter().find_map(|header| match header {
            HttpHeader::ContentType(content_type) => Some(content_type),
            _ => None,
        })
    }

    /// Returns the first typed `Sec-WebSocket-Key` header.
    #[must_use]
    pub fn sec_websocket_key(&self) -> Option<&SecWebSocketKey> {
        self.headers.iter().find_map(|header| match header {
            HttpHeader::SecWebSocketKey(key) => Some(key),
            _ => None,
        })
    }

    /// Returns the first typed `Sec-WebSocket-Accept` header.
    #[must_use]
    pub fn sec_websocket_accept(&self) -> Option<&SecWebSocketAccept> {
        self.headers.iter().find_map(|header| match header {
            HttpHeader::SecWebSocketAccept(accept) => Some(accept),
            _ => None,
        })
    }

    /// Returns the first typed `Sec-WebSocket-Protocol` header.
    #[must_use]
    pub fn sec_websocket_protocol(&self) -> Option<&SecWebSocketProtocol> {
        self.headers.iter().find_map(|header| match header {
            HttpHeader::SecWebSocketProtocol(protocol) => Some(protocol),
            _ => None,
        })
    }

    /// Returns the first typed `Sec-WebSocket-Version` header.
    #[must_use]
    pub fn sec_websocket_version(&self) -> Option<&SecWebSocketVersion> {
        self.headers.iter().find_map(|header| match header {
            HttpHeader::SecWebSocketVersion(version) => Some(version),
            _ => None,
        })
    }

    /// Returns true when `Connection` contains `upgrade` case-insensitively.
    #[must_use]
    pub fn connection_requests_upgrade(&self) -> bool {
        self.headers
            .iter()
            .filter_map(|header| match header {
                HttpHeader::Connection(connection) => Some(connection),
                _ => None,
            })
            .any(|connection| connection.contains_token(b"upgrade"))
    }

    /// Returns true when any `Upgrade` list contains `websocket` case-insensitively.
    #[must_use]
    pub fn upgrades_to_websocket(&self) -> bool {
        self.headers
            .iter()
            .filter_map(|header| match header {
                HttpHeader::Upgrade(upgrade) => Some(upgrade),
                _ => None,
            })
            .any(|upgrade| upgrade.contains_token(b"websocket"))
    }
}

/// Removes scheme, authority, and fragment components from an HTTP or HTTPS
/// URL, matching upstream `http_strip_hostport()`.
///
/// If the URL has no path, it becomes the root path `/`. For non-HTTP(S)
/// URLs only the fragment is removed, as upstream does.
pub fn http_strip_hostport(url: &mut Url) {
    if matches!(url.scheme, UrlScheme::Http | UrlScheme::Https) {
        url.scheme = UrlScheme::Unknown;
        url.scheme_text = None;
        url.user = None;
        url.password = None;
        url.host = None;
        url.port = None;
        if url.path.is_none() {
            url.root = true;
            url.path = Some(Default::default());
        }
    }
    url.fragment = None;
}

/// Compares two HTTP URLs using upstream `http_url_cmp()` ordering.
///
/// This is `url_cmp()` followed by exact path and query (`headers` in
/// Sofia's URL representation) comparisons. URL parameters are intentionally
/// ignored, as upstream does.
#[must_use]
pub fn http_url_cmp(a: &Url, b: &Url) -> Ordering {
    url_cmp(a, b)
        .then_with(|| a.path.cmp(&b.path))
        .then_with(|| a.headers.cmp(&b.headers))
}

/// Decoded query element.
pub type HttpQueryParameter = (Vec<u8>, Option<Vec<u8>>);

/// Parses a query string into percent-decoded `(name, value)` elements.
///
/// A bare element has `None` as its value. As in upstream `http_query_parse()`,
/// `%xx` sequences are decoded but `+` is not translated to a space.
#[must_use]
pub fn http_query_params(query: impl AsRef<[u8]>) -> Vec<HttpQueryParameter> {
    let query = query.as_ref();
    let mut params = Vec::new();
    for part in query.split(|&byte| byte == b'&') {
        if part.is_empty() {
            continue;
        }
        let (name, value) = match part.iter().position(|&byte| byte == b'=') {
            Some(equal) => (
                url_unescape(&part[..equal]),
                Some(url_unescape(&part[equal + 1..])),
            ),
            None => (url_unescape(part), None),
        };
        params.push((name, value));
    }
    params
}

/// Searches decoded query elements for key prefixes, preserving upstream
/// `http_query_parse()` semantics.
///
/// Each key is matched as a prefix of the decoded `name[=value]` element. In
/// particular, a key ending in `=` returns the value after that equals sign,
/// while the upstream key `baz` matches a valueless element `bazibazuki` and
/// returns `ibazuki`. Later duplicate matches overwrite earlier output slots,
/// as repeated assignments do in the upstream varargs API.
///
/// Returns `(match_count, values)` with one output slot per key.
#[must_use]
pub fn http_query_parse<K>(query: impl AsRef<[u8]>, keys: &[K]) -> (usize, Vec<Option<Vec<u8>>>)
where
    K: AsRef<[u8]>,
{
    let mut values = vec![None; keys.len()];
    let mut matches = 0usize;

    for (name, value) in http_query_params(query) {
        let mut element = name;
        if let Some(value) = value {
            element.push(b'=');
            element.extend_from_slice(&value);
        }

        for (index, key) in keys.iter().enumerate() {
            let key = key.as_ref();
            if element.len() >= key.len() && element[..key.len()] == *key {
                values[index] = Some(element[key.len()..].to_vec());
                matches += 1;
            }
        }
    }

    (matches, values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headers::{Connection, HttpHeader, Upgrade};

    #[test]
    fn parses_and_serializes_simple_request() {
        let message = HttpMessage::parse(
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
        )
        .unwrap();
        assert!(message.start_line.is_request());
        assert_eq!(message.host().unwrap().host, b"example.com");
        assert_eq!(message.body.as_ref(), b"hello");
        assert_eq!(message.content_length(), Some(ContentLength(5)));
        assert_eq!(
            message.encode().as_ref(),
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"
        );
    }

    #[test]
    fn builders_create_requests_and_responses() {
        let request = HttpMessage::request(HttpMethod::Get, "/foo?a=1")
            .unwrap()
            .with_header(HttpHeader::Host(Host::new(b"example.com".to_vec(), None)));
        assert_eq!(
            request.start_line.request().unwrap().url.to_string(),
            "/foo?a=1"
        );
        assert_eq!(request.host().unwrap().host, b"example.com");

        let response = HttpMessage::response(crate::status::HTTP_200_OK).unwrap();
        let status = response.start_line.status().unwrap();
        assert_eq!(status.status, 200);
        assert_eq!(status.reason, b"OK");

        let extension = HttpMessage::response(599).unwrap();
        assert_eq!(extension.start_line.status().unwrap().reason, b" ");
        assert!(HttpMessage::response(700).is_err());

        let mut missing_host = HttpMessage::request(HttpMethod::Get, "/").unwrap();
        assert!(matches!(
            missing_host.complete_request(),
            Err(HttpError::MissingHostHeader)
        ));
        let mut response = HttpMessage::response(200).unwrap();
        assert!(matches!(
            response.complete_request(),
            Err(HttpError::MissingRequestLine)
        ));
    }

    #[test]
    fn constructor_uses_first_transfer_coding_like_upstream() {
        let identity_first = HttpMessage::new(
            HttpStartLine::Request(Box::new(HttpRequestLine::new(
                HttpMethod::Get,
                Url::parse("/").unwrap(),
                HttpVersion::Http11,
            ))),
            vec![HttpHeader::TransferEncoding(TransferEncoding::new(vec![
                b"identity".to_vec(),
                b"chunked".to_vec(),
            ]))],
            Bytes::new(),
        );
        assert_eq!(identity_first.framing, BodyFraming::None);

        let chunked_first = HttpMessage::new(
            HttpStartLine::Request(Box::new(HttpRequestLine::new(
                HttpMethod::Get,
                Url::parse("/").unwrap(),
                HttpVersion::Http11,
            ))),
            vec![HttpHeader::TransferEncoding(TransferEncoding::new(vec![
                b"chunked".to_vec(),
                b"identity".to_vec(),
            ]))],
            Bytes::new(),
        );
        assert_eq!(chunked_first.framing, BodyFraming::Chunked);

        let no_body = HttpMessage::new(
            HttpStartLine::Status(HttpStatusLine::new(HttpVersion::Http11, 204, "No Content")),
            vec![
                HttpHeader::TransferEncoding(TransferEncoding::new(vec![b"chunked".to_vec()])),
                HttpHeader::ContentLength(ContentLength(10)),
            ],
            Bytes::new(),
        );
        assert_eq!(no_body.framing, BodyFraming::None);
    }

    #[test]
    fn strip_hostport_matches_upstream_rules() {
        let mut url = Url::parse("http://user@example.com:8080?x=1#frag").unwrap();
        http_strip_hostport(&mut url);
        assert_eq!(url.scheme, UrlScheme::Unknown);
        assert_eq!(url.host, None);
        assert_eq!(url.fragment, None);
        assert_eq!(url.to_string(), "/?x=1");

        let mut sip = Url::parse("sip:user@example.com#fragment").unwrap();
        http_strip_hostport(&mut sip);
        assert_eq!(sip.scheme, UrlScheme::Sip);
        assert_eq!(sip.host.as_deref(), Some("example.com"));
        assert_eq!(sip.fragment, None);
    }

    #[test]
    fn query_parser_upstream_vectors() {
        let (count, values) = http_query_parse("foo=bar&bar=baz", &["foo=", "bar=", "baz="]);
        assert_eq!(count, 2);
        assert_eq!(values[0].as_deref(), Some(&b"bar"[..]));
        assert_eq!(values[1].as_deref(), Some(&b"baz"[..]));
        assert_eq!(values[2], None);

        let (count, values) =
            http_query_parse("f%6fo=b%61r&bar=baz&bazibazuki", &["foo=", "bar=", "baz"]);
        assert_eq!(count, 3);
        assert_eq!(values[0].as_deref(), Some(&b"bar"[..]));
        assert_eq!(values[1].as_deref(), Some(&b"baz"[..]));
        assert_eq!(values[2].as_deref(), Some(&b"ibazuki"[..]));

        let (count, values) = http_query_parse("plus=a+b", &["plus="]);
        assert_eq!(count, 1);
        assert_eq!(values[0].as_deref(), Some(&b"a+b"[..]));
    }

    #[test]
    fn websocket_upgrade_helpers() {
        let message = HttpMessage::request(HttpMethod::Get, "/chat")
            .unwrap()
            .with_header(HttpHeader::Connection(Connection::new(vec![
                b"Upgrade".to_vec()
            ])))
            .with_header(HttpHeader::Upgrade(Upgrade::new(vec![
                b"websocket".to_vec()
            ])));
        assert!(message.connection_requests_upgrade());
        assert!(message.upgrades_to_websocket());
    }
}
