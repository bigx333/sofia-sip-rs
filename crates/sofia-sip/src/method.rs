//! SIP methods, protocol versions, and start-line types.

use std::fmt;
use std::str::FromStr;

use sofia_bnf::{is_lws, span_token};
use sofia_url::Url;

use crate::error::{Result, SipError};

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

fn skip_lws(bytes: &[u8], mut pos: usize) -> usize {
    while is_lws(byte_at(bytes, pos)) {
        pos += 1;
    }
    pos
}

/// SIP method token.
///
/// Well-known methods are represented as variants and serialize in their
/// canonical uppercase form. All other valid method tokens are extension
/// methods. Method matching is case-sensitive, as in RFC 3261 and upstream
/// Sofia-SIP: `invite` is an extension method distinct from `INVITE`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SipMethod {
    /// `INVITE`
    Invite,
    /// `ACK`
    Ack,
    /// `CANCEL`
    Cancel,
    /// `BYE`
    Bye,
    /// `OPTIONS`
    Options,
    /// `REGISTER`
    Register,
    /// `INFO`
    Info,
    /// `PRACK`
    Prack,
    /// `UPDATE`
    Update,
    /// `MESSAGE`
    Message,
    /// `SUBSCRIBE`
    Subscribe,
    /// `NOTIFY`
    Notify,
    /// `REFER`
    Refer,
    /// `PUBLISH`
    Publish,
    /// Extension method token preserving wire case.
    Extension(String),
}

impl SipMethod {
    /// All well-known methods in upstream `sip_method_names` order.
    pub const WELL_KNOWN: [SipMethod; 14] = [
        Self::Invite,
        Self::Ack,
        Self::Cancel,
        Self::Bye,
        Self::Options,
        Self::Register,
        Self::Info,
        Self::Prack,
        Self::Update,
        Self::Message,
        Self::Subscribe,
        Self::Notify,
        Self::Refer,
        Self::Publish,
    ];

    /// Returns the canonical method token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Invite => "INVITE",
            Self::Ack => "ACK",
            Self::Cancel => "CANCEL",
            Self::Bye => "BYE",
            Self::Options => "OPTIONS",
            Self::Register => "REGISTER",
            Self::Info => "INFO",
            Self::Prack => "PRACK",
            Self::Update => "UPDATE",
            Self::Message => "MESSAGE",
            Self::Subscribe => "SUBSCRIBE",
            Self::Notify => "NOTIFY",
            Self::Refer => "REFER",
            Self::Publish => "PUBLISH",
            Self::Extension(name) => name.as_str(),
        }
    }

    /// Classifies an exact method token. Matching is case-sensitive.
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        match token {
            "INVITE" => Self::Invite,
            "ACK" => Self::Ack,
            "CANCEL" => Self::Cancel,
            "BYE" => Self::Bye,
            "OPTIONS" => Self::Options,
            "REGISTER" => Self::Register,
            "INFO" => Self::Info,
            "PRACK" => Self::Prack,
            "UPDATE" => Self::Update,
            "MESSAGE" => Self::Message,
            "SUBSCRIBE" => Self::Subscribe,
            "NOTIFY" => Self::Notify,
            "REFER" => Self::Refer,
            "PUBLISH" => Self::Publish,
            _ => Self::Extension(token.to_owned()),
        }
    }

    pub(crate) fn from_token_bytes(token: &[u8]) -> Option<Self> {
        Some(match token {
            b"INVITE" => Self::Invite,
            b"ACK" => Self::Ack,
            b"CANCEL" => Self::Cancel,
            b"BYE" => Self::Bye,
            b"OPTIONS" => Self::Options,
            b"REGISTER" => Self::Register,
            b"INFO" => Self::Info,
            b"PRACK" => Self::Prack,
            b"UPDATE" => Self::Update,
            b"MESSAGE" => Self::Message,
            b"SUBSCRIBE" => Self::Subscribe,
            b"NOTIFY" => Self::Notify,
            b"REFER" => Self::Refer,
            b"PUBLISH" => Self::Publish,
            _ => Self::Extension(std::str::from_utf8(token).ok()?.to_owned()),
        })
    }

    /// Parses one method token and returns `(method, bytes_consumed)`.
    ///
    /// Linear whitespace following the token is included in the consumed
    /// count, matching upstream cursor-oriented parsers.
    pub fn parse_prefix(input: &[u8]) -> Result<(Self, usize)> {
        let len = span_token(input);
        if len == 0 {
            return Err(SipError::InvalidToken);
        }
        let method = Self::from_token_bytes(&input[..len])
            .ok_or(SipError::InvalidUtf8 { context: "method" })?;
        Ok((method, skip_lws(input, len)))
    }

    /// Parses a complete method token.
    pub fn parse(input: &str) -> Result<Self> {
        let (method, consumed) = Self::parse_prefix(input.as_bytes())?;
        if consumed != input.len() {
            return Err(SipError::TrailingInput);
        }
        Ok(method)
    }

    /// Returns true if this is an extension method rather than a well-known one.
    #[must_use]
    pub fn is_extension(&self) -> bool {
        matches!(self, Self::Extension(_))
    }
}

impl fmt::Display for SipMethod {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for SipMethod {
    type Err = SipError;

    fn from_str(input: &str) -> Result<Self> {
        Self::parse(input)
    }
}

/// SIP protocol version.
///
/// RFC 3261 uses `SIP/2.0`. Sofia-SIP accepts other `token/token` protocol
/// versions, canonicalizing whitespace around the slash, so those are retained
/// as [`SipVersion::Extension`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum SipVersion {
    /// `SIP/2.0`
    #[default]
    Sip20,
    /// Another syntactically valid `token/token` version.
    Extension(String),
}

impl SipVersion {
    /// Parses a complete version production, compacting whitespace around `/`.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (version, consumed) = Self::parse_prefix(input)?;
        if consumed != input.len() {
            return Err(SipError::TrailingInput);
        }
        Ok(version)
    }

    /// Parses a version prefix and consumes following linear whitespace.
    pub fn parse_prefix(input: &[u8]) -> Result<(Self, usize)> {
        let first_len = span_token(input);
        if first_len == 0 {
            return Err(SipError::InvalidToken);
        }
        let mut pos = skip_lws(input, first_len);
        if byte_at(input, pos) != b'/' {
            return Err(SipError::InvalidToken);
        }
        pos += 1;
        pos = skip_lws(input, pos);
        let second_len = span_token(&input[pos.min(input.len())..]);
        if second_len == 0 {
            return Err(SipError::InvalidToken);
        }

        let first = std::str::from_utf8(&input[..first_len])
            .map_err(|_| SipError::InvalidUtf8 { context: "version" })?;
        let second = std::str::from_utf8(&input[pos..pos + second_len])
            .map_err(|_| SipError::InvalidUtf8 { context: "version" })?;
        pos += second_len;
        pos = skip_lws(input, pos);

        let compact = format!("{first}/{second}");
        let version = if compact.eq_ignore_ascii_case("SIP/2.0") {
            Self::Sip20
        } else {
            Self::Extension(compact)
        };
        Ok((version, pos))
    }

    /// Returns the canonical version text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Sip20 => "SIP/2.0",
            Self::Extension(version) => version.as_str(),
        }
    }
}

impl fmt::Display for SipVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

fn trim_lws_len(input: &[u8]) -> usize {
    let mut end = input.len();
    while end > 0 && is_lws(input[end - 1]) {
        end -= 1;
    }
    end
}

/// SIP request line: method, request URI, and protocol version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestLine {
    /// Request method.
    pub method: SipMethod,
    /// Parsed request target.
    pub uri: Url,
    /// Protocol version.
    pub version: SipVersion,
}

impl RequestLine {
    /// Creates a SIP/2.0 request line.
    #[must_use]
    pub fn new(method: SipMethod, uri: Url) -> Self {
        Self {
            method,
            uri,
            version: SipVersion::Sip20,
        }
    }

    /// Parses a complete request line without its CRLF terminator.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (method, method_len) = SipMethod::parse_prefix(input)?;
        if method_len >= input.len() {
            return Err(SipError::InvalidStartLine);
        }
        let rest = &input[method_len..];
        let uri_end = rest
            .iter()
            .position(|byte| is_lws(*byte))
            .unwrap_or(rest.len());
        if uri_end == 0 {
            return Err(SipError::InvalidStartLine);
        }
        let uri_text =
            std::str::from_utf8(&rest[..uri_end]).map_err(|_| SipError::InvalidUtf8 {
                context: "request URI",
            })?;
        let uri = Url::parse(uri_text)?;
        let version_start = skip_lws(input, method_len + uri_end);
        if version_start >= input.len() {
            return Err(SipError::InvalidStartLine);
        }
        let version = SipVersion::parse(&input[version_start..])?;
        Ok(Self {
            method,
            uri,
            version,
        })
    }

    /// Encodes the request line without a CRLF terminator.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        format!("{} {} {}", self.method, self.uri, self.version).into_bytes()
    }
}

impl fmt::Display for RequestLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_fmt(format_args!(
            "{} {} {}",
            self.method, self.uri, self.version
        ))
    }
}

/// SIP status line: protocol version, numeric status, and reason phrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusLine {
    /// Protocol version.
    pub version: SipVersion,
    /// Three-digit status code. Values outside 100..=999 encode as `000`,
    /// matching upstream Sofia-SIP.
    pub status: u16,
    /// Reason phrase bytes. SIP reason text is UTF-8 on the wire, but this
    /// field is bytes so lossy-free round trips are possible for extension input.
    pub reason: Vec<u8>,
}

impl StatusLine {
    /// Creates a SIP/2.0 status line, using the canonical reason phrase when
    /// `reason` is `None` and one is known.
    #[must_use]
    pub fn new(status: u16, reason: Option<&str>) -> Self {
        let reason = reason
            .map(str::as_bytes)
            .or_else(|| crate::status::sip_status_phrase(status).map(str::as_bytes))
            .unwrap_or(b"")
            .to_vec();
        Self {
            version: SipVersion::Sip20,
            status,
            reason,
        }
    }

    /// Parses a complete status line without its CRLF terminator.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let first_end = input
            .iter()
            .position(|byte| is_lws(*byte))
            .ok_or(SipError::InvalidStartLine)?;
        let version = SipVersion::parse(&input[..first_end])?;
        let mut pos = skip_lws(input, first_end);
        if !byte_at(input, pos).is_ascii_digit() {
            return Err(SipError::InvalidStartLine);
        }
        let mut status = 0u32;
        let digits_start = pos;
        while byte_at(input, pos).is_ascii_digit() {
            status = status
                .saturating_mul(10)
                .saturating_add(u32::from(input[pos] - b'0'));
            pos += 1;
        }
        if pos == digits_start || status > u32::from(u16::MAX) {
            return Err(SipError::InvalidNumber);
        }
        pos = skip_lws(input, pos);
        let reason_end = trim_lws_len(input);
        let reason = input[pos.min(reason_end)..reason_end].to_vec();
        Ok(Self {
            version,
            status: status as u16,
            reason,
        })
    }

    /// Encodes the status line without a CRLF terminator.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let status = if (100..=999).contains(&self.status) {
            self.status
        } else {
            0
        };
        let mut out = format!("{} {status:03} ", self.version).into_bytes();
        out.extend_from_slice(&self.reason);
        out
    }

    /// Returns the reason phrase as UTF-8 when valid.
    pub fn reason_str(&self) -> Result<&str> {
        std::str::from_utf8(&self.reason).map_err(|_| SipError::InvalidUtf8 {
            context: "status reason",
        })
    }
}

impl fmt::Display for StatusLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", String::from_utf8_lossy(&self.encode()))
    }
}

/// First line of a SIP message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SipStartLine {
    /// Request line.
    Request(Box<RequestLine>),
    /// Status line.
    Status(StatusLine),
}

impl SipStartLine {
    /// Encodes the start line without CRLF.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Request(request) => request.encode(),
            Self::Status(status) => status.encode(),
        }
    }

    /// Returns the request line, if present.
    #[must_use]
    pub fn as_request(&self) -> Option<&RequestLine> {
        match self {
            Self::Request(request) => Some(request),
            Self::Status(_) => None,
        }
    }

    /// Returns the status line, if present.
    #[must_use]
    pub fn as_status(&self) -> Option<&StatusLine> {
        match self {
            Self::Request(_) => None,
            Self::Status(status) => Some(status),
        }
    }
}
