//! Typed HTTP header values.
//!
//! The parsers preserve Sofia-SIP's wire grammar, including its whitespace
//! canonicalization and tolerance for empty comma-list entries. Structured
//! values are owned Rust types rather than upstream's fragmented,
//! interior-pointer header objects.

use sofia_bnf::{is_digit, is_lws, span_quoted, span_token, span_unreserved};
use sofia_msg::parser_util::MsgParam;
use sofia_msg::{
    msg_attribute_value_scanner, msg_commalist_d, msg_comment_d, msg_date_d, msg_delta_d,
    msg_hostport_d, msg_numeric_d, msg_params_d, msg_params_e, msg_params_find, MsgAuth, MsgError,
};
use sofia_url::Url;

use crate::error::{invalid_header, invalid_url, HttpError, Result};
use crate::method::scan_http_version;

pub use sofia_msg::{
    Accept, AcceptCharset, AcceptEncoding, AcceptLanguage, ContentEncoding, ContentLanguage,
    ContentLength, ContentLocation, ContentMd5, ContentType, MimeVersion, Warning,
};

/// Authorization headers use the common upstream `msg_auth_t` representation.
pub type Authorization = MsgAuth;
/// Proxy-Authorization uses the common upstream `msg_auth_t` representation.
pub type ProxyAuthorization = MsgAuth;
/// WWW-Authenticate uses the common upstream `msg_auth_t` representation.
pub type WwwAuthenticate = MsgAuth;
/// Proxy-Authenticate uses the common upstream `msg_auth_t` representation.
pub type ProxyAuthenticate = MsgAuth;

fn c_prefix(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&byte| byte == 0) {
        Some(nul) => &bytes[..nul],
        None => bytes,
    }
}

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

fn skip_lws(bytes: &[u8], mut pos: usize) -> usize {
    while is_lws(byte_at(bytes, pos)) {
        pos += 1;
    }
    pos
}

fn trim_lws(value: &[u8]) -> &[u8] {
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

fn trim_end_lws(mut value: &[u8]) -> &[u8] {
    while matches!(value.last(), Some(byte) if is_lws(*byte)) {
        value = &value[..value.len() - 1];
    }
    value
}

fn invalid_trailing(name: &'static str) -> HttpError {
    invalid_header(name, MsgError::TrailingInput)
}

fn invalid_value(name: &'static str) -> HttpError {
    invalid_header(name, MsgError::InvalidHeader)
}

fn parse_comma_list(input: &[u8], name: &'static str) -> Result<Vec<Vec<u8>>> {
    let input = trim_lws(c_prefix(input));
    let (items, consumed) = msg_commalist_d(input).map_err(|error| invalid_header(name, error))?;
    if consumed != input.len() {
        return Err(invalid_trailing(name));
    }
    Ok(items.into_iter().map(|item| item.to_vec()).collect())
}

fn encode_comma_items(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(item);
    }
    out
}

fn encode_semicolon_params(params: &[MsgParam]) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, param) in params.iter().enumerate() {
        if index > 0 {
            out.push(b';');
        }
        out.extend_from_slice(param);
    }
    out
}

macro_rules! list_header {
    ($name:ident, $header:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            /// Canonical comma-list items in wire order.
            pub items: Vec<Vec<u8>>,
        }

        impl $name {
            /// Canonical header name.
            pub const NAME: &'static str = $header;

            /// Creates a list header from canonical items.
            #[must_use]
            pub fn new(items: Vec<Vec<u8>>) -> Self {
                Self { items }
            }

            /// Parses a complete header value.
            pub fn parse(input: &[u8]) -> Result<Self> {
                parse_comma_list(input, Self::NAME).map(|items| Self { items })
            }

            /// Encodes the value as a comma-space-separated list.
            #[must_use]
            pub fn encode(&self) -> Vec<u8> {
                encode_comma_items(&self.items)
            }

            /// Returns true when a list item matches `token` case-insensitively.
            #[must_use]
            pub fn contains_token(&self, token: &[u8]) -> bool {
                self.items
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(token))
            }
        }
    };
}

macro_rules! generic_header {
    ($name:ident, $header:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            /// Generic value with surrounding linear whitespace removed.
            pub value: Vec<u8>,
        }

        impl $name {
            /// Canonical header name.
            pub const NAME: &'static str = $header;

            /// Creates a generic header value.
            #[must_use]
            pub fn new(value: impl Into<Vec<u8>>) -> Self {
                Self {
                    value: value.into(),
                }
            }

            /// Parses a complete generic header value.
            pub fn parse(input: &[u8]) -> Result<Self> {
                Ok(Self::new(trim_lws(c_prefix(input)).to_vec()))
            }

            /// Encodes the value unchanged.
            #[must_use]
            pub fn encode(&self) -> Vec<u8> {
                self.value.clone()
            }
        }
    };
}

macro_rules! date_header {
    ($name:ident, $header:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name {
            /// Seconds since 1900-01-01 00:00:00 GMT, Sofia's NTP epoch.
            pub time: u64,
        }

        impl $name {
            /// Canonical header name.
            pub const NAME: &'static str = $header;

            /// Creates a date header from seconds since the 1900 epoch.
            #[must_use]
            pub fn new(time: u64) -> Self {
                Self { time }
            }

            /// Parses a complete HTTP-date value.
            pub fn parse(input: &[u8]) -> Result<Self> {
                let input = trim_lws(c_prefix(input));
                let (time, consumed) =
                    msg_date_d(input).map_err(|error| invalid_header(Self::NAME, error))?;
                if consumed != input.len() {
                    return Err(invalid_trailing(Self::NAME));
                }
                Ok(Self { time })
            }

            /// Encodes as an RFC 1123 GMT date.
            #[must_use]
            pub fn encode(&self) -> Vec<u8> {
                sofia_msg::msg_date_e(self.time)
            }
        }
    };
}

list_header!(
    AcceptRanges,
    "Accept-Ranges",
    "Parsed `Accept-Ranges` header."
);
list_header!(Allow, "Allow", "Parsed `Allow` header.");
list_header!(
    AuthenticationInfo,
    "Authentication-Info",
    "Parsed `Authentication-Info` header."
);
list_header!(
    CacheControl,
    "Cache-Control",
    "Parsed `Cache-Control` header."
);
list_header!(Connection, "Connection", "Parsed `Connection` header.");
list_header!(IfMatch, "If-Match", "Parsed `If-Match` header.");
list_header!(
    IfNoneMatch,
    "If-None-Match",
    "Parsed `If-None-Match` header."
);
list_header!(Pragma, "Pragma", "Parsed `Pragma` header.");
list_header!(
    ProxyConnection,
    "Proxy-Connection",
    "Parsed `Proxy-Connection` header."
);
list_header!(Trailer, "Trailer", "Parsed `Trailer` header.");
list_header!(
    TransferEncoding,
    "Transfer-Encoding",
    "Parsed `Transfer-Encoding` header."
);
list_header!(Upgrade, "Upgrade", "Parsed `Upgrade` header.");
list_header!(Vary, "Vary", "Parsed `Vary` header.");

generic_header!(ETag, "ETag", "Parsed `ETag` header.");
generic_header!(Expect, "Expect", "Parsed `Expect` header.");
generic_header!(From, "From", "Parsed `From` header.");
generic_header!(Origin, "Origin", "Parsed `Origin` header.");
generic_header!(Server, "Server", "Parsed `Server` header.");
generic_header!(UserAgent, "User-Agent", "Parsed `User-Agent` header.");
generic_header!(
    SecWebSocketKey,
    "Sec-WebSocket-Key",
    "Parsed `Sec-WebSocket-Key` header."
);
generic_header!(
    SecWebSocketAccept,
    "Sec-WebSocket-Accept",
    "Parsed `Sec-WebSocket-Accept` header. Sofia's C parser predates this standard response header; it is provided for WebSocket upgrade users."
);
generic_header!(
    SecWebSocketProtocol,
    "Sec-WebSocket-Protocol",
    "Parsed `Sec-WebSocket-Protocol` header."
);
generic_header!(
    SecWebSocketVersion,
    "Sec-WebSocket-Version",
    "Parsed `Sec-WebSocket-Version` header."
);

date_header!(Date, "Date", "Parsed `Date` header.");
date_header!(Expires, "Expires", "Parsed `Expires` header.");
date_header!(
    IfModifiedSince,
    "If-Modified-Since",
    "Parsed `If-Modified-Since` header."
);
date_header!(
    IfUnmodifiedSince,
    "If-Unmodified-Since",
    "Parsed `If-Unmodified-Since` header."
);
date_header!(
    LastModified,
    "Last-Modified",
    "Parsed `Last-Modified` header."
);

/// Numeric `Age` header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Age {
    /// Age in seconds.
    pub seconds: u32,
}

impl Age {
    /// Canonical header name.
    pub const NAME: &'static str = "Age";

    /// Creates an age value.
    #[must_use]
    pub fn new(seconds: u32) -> Self {
        Self { seconds }
    }

    /// Parses a complete numeric age value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        let (seconds, consumed) =
            msg_numeric_d(input).map_err(|error| invalid_header(Self::NAME, error))?;
        if consumed != input.len() {
            return Err(invalid_trailing(Self::NAME));
        }
        Ok(Self { seconds })
    }

    /// Encodes as decimal ASCII.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.seconds.to_string().into_bytes()
    }
}

/// Numeric `Max-Forwards` header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MaxForwards {
    /// Remaining forwarding count.
    pub count: u32,
}

impl MaxForwards {
    /// Canonical header name.
    pub const NAME: &'static str = "Max-Forwards";

    /// Creates a max-forwards value.
    #[must_use]
    pub fn new(count: u32) -> Self {
        Self { count }
    }

    /// Parses a complete numeric max-forwards value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        let (count, consumed) =
            msg_numeric_d(input).map_err(|error| invalid_header(Self::NAME, error))?;
        if consumed != input.len() {
            return Err(invalid_trailing(Self::NAME));
        }
        Ok(Self { count })
    }

    /// Encodes as decimal ASCII.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.count.to_string().into_bytes()
    }
}

/// Parsed `Host` header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Host {
    /// Host name or bracketed IP literal. Brackets are retained.
    pub host: Vec<u8>,
    /// Optional decimal port as written.
    pub port: Option<Vec<u8>>,
}

impl Host {
    /// Canonical header name.
    pub const NAME: &'static str = "Host";

    /// Creates a host value.
    #[must_use]
    pub fn new(host: impl Into<Vec<u8>>, port: Option<Vec<u8>>) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    /// Parses a complete host and optional port using Sofia's hostport scanner.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        let (host, port, consumed) =
            msg_hostport_d(input).map_err(|error| invalid_header(Self::NAME, error))?;
        if consumed != input.len() {
            return Err(invalid_trailing(Self::NAME));
        }
        Ok(Self {
            host: host.to_vec(),
            port: port.map(|port| port.to_vec()),
        })
    }

    /// Encodes as `host` or `host:port`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.host.clone();
        if let Some(port) = &self.port {
            out.push(b':');
            out.extend_from_slice(port);
        }
        out
    }
}

/// Byte-range response specification in a `Content-Range` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContentRangeBytes {
    /// The range is unspecified (`*`).
    Unsatisfied,
    /// An inclusive first-last byte range.
    Range {
        /// First byte position.
        first: u64,
        /// Last byte position.
        last: u64,
    },
}

/// Parsed `Content-Range` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentRange {
    /// Byte-range response specification.
    pub bytes: ContentRangeBytes,
    /// Instance length, or `None` for `*`.
    pub instance_length: Option<u64>,
}

impl ContentRange {
    /// Canonical header name.
    pub const NAME: &'static str = "Content-Range";

    /// Creates a byte-range content-range value.
    #[must_use]
    pub fn range(first: u64, last: u64, instance_length: Option<u64>) -> Self {
        Self {
            bytes: ContentRangeBytes::Range { first, last },
            instance_length,
        }
    }

    /// Creates an unsatisfied (`bytes */...`) content-range value.
    #[must_use]
    pub fn unsatisfied(instance_length: Option<u64>) -> Self {
        Self {
            bytes: ContentRangeBytes::Unsatisfied,
            instance_length,
        }
    }

    /// Parses a complete byte content-range value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        if input.len() < 5 || !input[..5].eq_ignore_ascii_case(b"bytes") {
            return Err(invalid_value(Self::NAME));
        }
        let mut pos = skip_lws(input, 5);

        let bytes = if byte_at(input, pos) == b'*' {
            pos += 1;
            pos = skip_lws(input, pos);
            ContentRangeBytes::Unsatisfied
        } else {
            let (first, used) =
                msg_delta_d(&input[pos..]).map_err(|error| invalid_header(Self::NAME, error))?;
            pos += used;
            if byte_at(input, pos) != b'-' {
                return Err(invalid_value(Self::NAME));
            }
            pos += 1;
            pos = skip_lws(input, pos);
            let (last, used) =
                msg_delta_d(&input[pos..]).map_err(|error| invalid_header(Self::NAME, error))?;
            pos += used;
            ContentRangeBytes::Range { first, last }
        };

        if byte_at(input, pos) != b'/' {
            return Err(invalid_value(Self::NAME));
        }
        pos += 1;
        pos = skip_lws(input, pos);

        let instance_length = if byte_at(input, pos) == b'*' {
            pos += 1;
            pos = skip_lws(input, pos);
            None
        } else {
            let (length, used) =
                msg_delta_d(&input[pos..]).map_err(|error| invalid_header(Self::NAME, error))?;
            pos += used;
            Some(length)
        };

        if pos != input.len() {
            return Err(invalid_trailing(Self::NAME));
        }

        Ok(Self {
            bytes,
            instance_length,
        })
    }

    /// Encodes in canonical `bytes first-last/length` form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"bytes ".to_vec();
        match self.bytes {
            ContentRangeBytes::Unsatisfied => out.push(b'*'),
            ContentRangeBytes::Range { first, last } => {
                out.extend_from_slice(first.to_string().as_bytes());
                out.push(b'-');
                out.extend_from_slice(last.to_string().as_bytes());
            }
        }
        out.push(b'/');
        match self.instance_length {
            Some(length) => out.extend_from_slice(length.to_string().as_bytes()),
            None => out.push(b'*'),
        }
        out
    }
}

/// One byte-range specifier in a `Range` header.
///
/// Upstream stores range bounds as canonicalized digit strings rather than
/// converting them to integers. Keeping the digits preserves leading zeros
/// and avoids imposing a machine-width limit that is absent from the wire
/// grammar.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RangeSpec {
    /// A range starting at `first`; `last` is absent for open-ended ranges.
    Range {
        /// Decimal first byte position as written after whitespace compaction.
        first: Vec<u8>,
        /// Optional inclusive decimal last byte position.
        last: Option<Vec<u8>>,
    },
    /// A suffix length (`-N`) as decimal digits.
    Suffix(Vec<u8>),
}

impl RangeSpec {
    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Range { first, last } => {
                out.extend_from_slice(first);
                out.push(b'-');
                if let Some(last) = last {
                    out.extend_from_slice(last);
                }
            }
            Self::Suffix(length) => {
                out.push(b'-');
                out.extend_from_slice(length);
            }
        }
    }
}

/// Parsed `Range` header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Range {
    /// Range unit, normally `bytes`.
    pub unit: Vec<u8>,
    /// Range specifiers in wire order. Empty comma entries are ignored, as in
    /// upstream.
    pub specs: Vec<RangeSpec>,
}

fn scan_digit_span(input: &[u8], mut pos: usize) -> Option<(usize, usize)> {
    if !is_digit(byte_at(input, pos)) {
        return None;
    }
    let start = pos;
    while is_digit(byte_at(input, pos)) {
        pos += 1;
    }
    Some((start, pos))
}

fn parse_range_spec(input: &[u8]) -> Result<Option<RangeSpec>> {
    let input = trim_lws(input);
    if input.is_empty() {
        return Ok(None);
    }

    let mut pos = skip_lws(input, 0);
    let first = scan_digit_span(input, pos);
    if let Some((_, end)) = first {
        pos = end;
    }
    pos = skip_lws(input, pos);

    if byte_at(input, pos) != b'-' {
        return Err(invalid_value(Range::NAME));
    }
    pos += 1;
    pos = skip_lws(input, pos);

    let last = scan_digit_span(input, pos);
    if let Some((_, end)) = last {
        pos = end;
    }
    pos = skip_lws(input, pos);
    if pos != input.len() {
        return Err(invalid_trailing(Range::NAME));
    }

    let digits = |(start, end): (usize, usize)| input[start..end].to_vec();
    match (first, last) {
        (Some(first), Some(last)) => Ok(Some(RangeSpec::Range {
            first: digits(first),
            last: Some(digits(last)),
        })),
        (Some(first), None) => Ok(Some(RangeSpec::Range {
            first: digits(first),
            last: None,
        })),
        (None, Some(last)) => Ok(Some(RangeSpec::Suffix(digits(last)))),
        (None, None) => Err(invalid_value(Range::NAME)),
    }
}

impl Range {
    /// Canonical header name.
    pub const NAME: &'static str = "Range";

    /// Creates a range value.
    #[must_use]
    pub fn new(unit: impl Into<Vec<u8>>, specs: Vec<RangeSpec>) -> Self {
        Self {
            unit: unit.into(),
            specs,
        }
    }

    /// Parses a complete range-specifier value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        let unit_len = span_token(input);
        if unit_len == 0 {
            return Err(invalid_value(Self::NAME));
        }
        let unit = input[..unit_len].to_vec();
        let mut pos = skip_lws(input, unit_len);
        if byte_at(input, pos) != b'=' {
            return Err(invalid_value(Self::NAME));
        }
        pos += 1;
        pos = skip_lws(input, pos);

        let mut specs = Vec::new();
        while pos < input.len() {
            if byte_at(input, pos) == b',' {
                pos += 1;
                pos = skip_lws(input, pos);
                continue;
            }
            let end = input[pos..]
                .iter()
                .position(|&byte| byte == b',')
                .map_or(input.len(), |offset| pos + offset);
            if let Some(spec) = parse_range_spec(&input[pos..end])? {
                specs.push(spec);
            }
            pos = end;
            if pos < input.len() {
                pos += 1;
                pos = skip_lws(input, pos);
            }
        }

        Ok(Self { unit, specs })
    }

    /// Encodes as `unit=spec, spec` with upstream's compacted range spacing.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.unit.clone();
        out.push(b'=');
        for (index, spec) in self.specs.iter().enumerate() {
            if index > 0 {
                out.extend_from_slice(b", ");
            }
            spec.encode_into(&mut out);
        }
        out
    }
}

/// Parsed `If-Range` value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfRange {
    /// Entity-tag form, preserved exactly as written.
    Tag(Vec<u8>),
    /// HTTP-date form as seconds since the 1900 epoch.
    Date(u64),
}

impl IfRange {
    /// Canonical header name.
    pub const NAME: &'static str = "If-Range";

    /// Parses a complete entity-tag or HTTP-date value.
    ///
    /// Upstream C forgets to check the cursor after `msg_date_d()` in this
    /// one parser, silently accepting junk after a valid date. The safe Rust
    /// API rejects such trailing input instead of discarding it.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        if input.first() == Some(&b'"')
            || (input.len() >= 3 && input[..3].eq_ignore_ascii_case(b"W/\""))
        {
            return Ok(Self::Tag(input.to_vec()));
        }
        let (time, consumed) =
            msg_date_d(input).map_err(|error| invalid_header(Self::NAME, error))?;
        if consumed != input.len() {
            return Err(invalid_trailing(Self::NAME));
        }
        Ok(Self::Date(time))
    }

    /// Encodes the entity tag or canonical RFC 1123 date.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Tag(tag) => tag.clone(),
            Self::Date(time) => sofia_msg::msg_date_e(*time),
        }
    }
}

macro_rules! url_header {
    ($name:ident, $header:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            /// Parsed URL value.
            pub url: Url,
        }

        impl $name {
            /// Canonical header name.
            pub const NAME: &'static str = $header;

            /// Creates a URL header value.
            #[must_use]
            pub fn new(url: Url) -> Self {
                Self { url }
            }

            /// Parses a complete URL value.
            pub fn parse(input: &[u8]) -> Result<Self> {
                let input = trim_lws(c_prefix(input));
                let text = std::str::from_utf8(input).map_err(|_| {
                    invalid_header(Self::NAME, MsgError::InvalidUtf8 { context: "URL" })
                })?;
                let url = Url::parse(text).map_err(|source| invalid_url(Self::NAME, source))?;
                Ok(Self { url })
            }

            /// Encodes the URL in Sofia's canonical form.
            #[must_use]
            pub fn encode(&self) -> Vec<u8> {
                self.url.to_string().into_bytes()
            }
        }
    };
}

url_header!(Location, "Location", "Parsed `Location` header.");
url_header!(Referer, "Referer", "Parsed `Referer` header.");

/// Parsed `Retry-After` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetryAfter {
    /// Delta-seconds form.
    Delta(u64),
    /// HTTP-date form as seconds since the 1900 epoch.
    Date(u64),
}

impl RetryAfter {
    /// Canonical header name.
    pub const NAME: &'static str = "Retry-After";

    /// Parses either delta-seconds or an HTTP date.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        if is_digit(byte_at(input, 0)) {
            let (delta, consumed) =
                msg_delta_d(input).map_err(|error| invalid_header(Self::NAME, error))?;
            if consumed != input.len() {
                return Err(invalid_trailing(Self::NAME));
            }
            Ok(Self::Delta(delta))
        } else {
            let (time, consumed) =
                msg_date_d(input).map_err(|error| invalid_header(Self::NAME, error))?;
            if consumed != input.len() {
                return Err(invalid_trailing(Self::NAME));
            }
            Ok(Self::Date(time))
        }
    }

    /// Encodes as delta-seconds or a canonical RFC 1123 date.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Delta(delta) => delta.to_string().into_bytes(),
            Self::Date(time) => sofia_msg::msg_date_e(*time),
        }
    }
}

/// One entry in a `Via` header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViaEntry {
    /// Received protocol token or protocol/version pair.
    pub version: Vec<u8>,
    /// Received host or pseudonym.
    pub host: Vec<u8>,
    /// Optional port as written.
    pub port: Option<Vec<u8>>,
    /// Optional comment contents without outer parentheses.
    pub comment: Option<Vec<u8>>,
}

/// Parsed comma-separated `Via` header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Via {
    /// Via entries in wire order.
    pub entries: Vec<ViaEntry>,
}

impl Via {
    /// Canonical header name.
    pub const NAME: &'static str = "Via";

    /// Creates a Via value.
    #[must_use]
    pub fn new(entries: Vec<ViaEntry>) -> Self {
        Self { entries }
    }

    /// Parses a complete comma-separated Via value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        let mut pos = 0usize;
        let mut entries = Vec::new();

        while pos < input.len() {
            if byte_at(input, pos) == b',' {
                pos += 1;
                pos = skip_lws(input, pos);
                continue;
            }

            let (version, version_len) = scan_http_version(&input[pos..], false)
                .map_err(|error| invalid_header(Self::NAME, error))?;
            pos += version_len;

            let (host, port, host_len) =
                msg_hostport_d(&input[pos..]).map_err(|error| invalid_header(Self::NAME, error))?;
            pos += host_len;

            let mut comment = None;
            if byte_at(input, pos) == b'(' {
                let (parsed, comment_len) = msg_comment_d(&input[pos..])
                    .map_err(|error| invalid_header(Self::NAME, error))?;
                comment = Some(parsed);
                pos += comment_len;
            }

            if pos < input.len() && input[pos] != b',' {
                return Err(invalid_trailing(Self::NAME));
            }
            entries.push(ViaEntry {
                version: version.as_str().as_bytes().to_vec(),
                host: host.to_vec(),
                port: port.map(|port| port.to_vec()),
                comment,
            });

            if pos < input.len() {
                pos += 1;
                pos = skip_lws(input, pos);
            }
        }

        if entries.is_empty() {
            return Err(invalid_value(Self::NAME));
        }
        Ok(Self { entries })
    }

    /// Encodes entries as a comma-space-separated list.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let items = self
            .entries
            .iter()
            .map(|entry| {
                let mut item = entry.version.clone();
                item.push(b' ');
                item.extend_from_slice(&entry.host);
                if let Some(port) = &entry.port {
                    item.push(b':');
                    item.extend_from_slice(port);
                }
                if let Some(comment) = &entry.comment {
                    item.extend_from_slice(b" (");
                    item.extend_from_slice(comment);
                    item.push(b')');
                }
                item
            })
            .collect::<Vec<_>>();
        encode_comma_items(&items)
    }
}

/// One entry in a `TE` header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeEntry {
    /// Transfer-extension token.
    pub extension: Vec<u8>,
    /// Canonical accept parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to the first `q` parameter, matching upstream
    /// `msg_header_find_param()`.
    pub q: Option<Vec<u8>>,
}

/// Parsed comma-separated `TE` header. Like upstream, an empty or comma-only
/// value is accepted and represented as an empty entry vector.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Te {
    /// Transfer-coding entries in wire order.
    pub entries: Vec<TeEntry>,
}

impl Te {
    /// Canonical header name.
    pub const NAME: &'static str = "TE";

    /// Creates a TE value.
    #[must_use]
    pub fn new(entries: Vec<TeEntry>) -> Self {
        Self { entries }
    }

    /// Parses a complete TE value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        let mut pos = 0usize;
        let mut entries = Vec::new();

        while pos < input.len() {
            if byte_at(input, pos) == b',' {
                pos += 1;
                pos = skip_lws(input, pos);
                continue;
            }

            let extension_len = span_token(&input[pos..]);
            if extension_len == 0 {
                return Err(invalid_header(Self::NAME, MsgError::InvalidToken));
            }
            let extension = input[pos..pos + extension_len].to_vec();
            pos += extension_len;
            pos = skip_lws(input, pos);

            let mut params = Vec::new();
            if byte_at(input, pos) == b';' {
                let (parsed, params_len) = msg_params_d(&input[pos..])
                    .map_err(|error| invalid_header(Self::NAME, error))?;
                params = parsed;
                pos += params_len;
            }
            if pos < input.len() && input[pos] != b',' {
                return Err(invalid_trailing(Self::NAME));
            }

            let q = msg_params_find(&params, b"q").map(<[u8]>::to_vec);
            entries.push(TeEntry {
                extension,
                params,
                q,
            });

            if pos < input.len() {
                pos += 1;
                pos = skip_lws(input, pos);
            }
        }

        Ok(Self { entries })
    }

    /// Encodes entries as a comma-space-separated list.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let items = self
            .entries
            .iter()
            .map(|entry| {
                let mut item = entry.extension.clone();
                item.extend_from_slice(&msg_params_e(&entry.params));
                item
            })
            .collect::<Vec<_>>();
        encode_comma_items(&items)
    }
}

fn param_value<'a>(param: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    if param.len() > name.len()
        && param[..name.len()].eq_ignore_ascii_case(name)
        && param[name.len()] == b'='
    {
        Some(&param[name.len() + 1..])
    } else {
        None
    }
}

fn param_presence(param: &[u8], name: &[u8]) -> bool {
    param.len() >= name.len()
        && param[..name.len()].eq_ignore_ascii_case(name)
        && (param.len() == name.len() || param[name.len()] == b'=')
}

/// Parsed `Cookie` header.
///
/// Like upstream, an empty or comma-only value is accepted and represented as
/// an empty parameter vector. Upstream merges comma-separated cookie values
/// into one parameter list; the shortcut fields expose the first `$Version`,
/// first cookie name, and that cookie's `$Domain`/`$Path` attributes exactly
/// as `http_cookie_update()` does. As in upstream, the name and attribute
/// shortcuts remain unset unless the first parameter is a `$Version`
/// assignment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cookie {
    /// Canonical cookie parameters in wire order.
    pub params: Vec<MsgParam>,
    /// `$Version` value, when the first parameter has one.
    pub version: Option<Vec<u8>>,
    /// First non-`$` cookie `NAME=VALUE` parameter.
    pub name: Option<Vec<u8>>,
    /// `$Domain` value, including quotes when present on the wire.
    pub domain: Option<Vec<u8>>,
    /// `$Path` value, including quotes when present on the wire.
    pub path: Option<Vec<u8>>,
}

fn scan_cookie_param(input: &[u8], pos: usize) -> Result<(MsgParam, usize)> {
    let mut pos = pos;
    let name_len = span_token(&input[pos..]);
    if name_len == 0 {
        return Err(invalid_header(Cookie::NAME, MsgError::InvalidParams));
    }
    let mut canonical = MsgParam::from_slice(&input[pos..pos + name_len]);
    pos += name_len;
    pos = skip_lws(input, pos);

    if byte_at(input, pos) == b'=' {
        canonical.push(b'=');
        pos += 1;
        pos = skip_lws(input, pos);
        if byte_at(input, pos) == b'"' {
            let quoted_len = span_quoted(&input[pos..]);
            if quoted_len == 0 {
                return Err(invalid_header(Cookie::NAME, MsgError::InvalidQuotedString));
            }
            canonical.extend_from_slice(&input[pos..pos + quoted_len]);
            pos += quoted_len;
        } else {
            let value_start = pos;
            while pos < input.len() && !matches!(input[pos], b',' | b';') && !is_lws(input[pos]) {
                pos += 1;
            }
            if pos == value_start {
                return Err(invalid_header(Cookie::NAME, MsgError::InvalidParams));
            }
            canonical.extend_from_slice(&input[value_start..pos]);
        }
    }

    pos = skip_lws(input, pos);
    Ok((canonical, pos))
}

impl Cookie {
    /// Canonical header name.
    pub const NAME: &'static str = "Cookie";

    /// Creates a cookie value and derives its shortcut fields.
    #[must_use]
    pub fn new(params: Vec<MsgParam>) -> Self {
        let mut cookie = Self {
            params,
            version: None,
            name: None,
            domain: None,
            path: None,
        };
        cookie.update_shortcuts();
        cookie
    }

    fn update_shortcuts(&mut self) {
        self.version = self
            .params
            .first()
            .and_then(|param| param_value(param, b"$Version"))
            .map(<[u8]>::to_vec);
        self.name = None;
        self.domain = None;
        self.path = None;

        // Upstream exposes the remaining shortcuts only when the first
        // parameter is a $Version assignment. An unversioned cookie therefore
        // has parameters but no c_name/c_domain/c_path shortcuts in C.
        if self.version.is_none() {
            return;
        }
        let Some(name) = self.params.get(1) else {
            return;
        };
        if name.starts_with(b"$") {
            return;
        }
        self.name = Some(name.to_vec());

        for param in self.params.iter().skip(2) {
            if !param.starts_with(b"$") {
                break;
            }
            if let Some(value) = param_value(param, b"$Domain") {
                self.domain = Some(value.to_vec());
            }
            if let Some(value) = param_value(param, b"$Path") {
                self.path = Some(value.to_vec());
            }
        }
    }

    /// Parses a complete Cookie value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        let mut pos = 0usize;
        let mut params = Vec::new();

        while pos < input.len() {
            // Upstream ignores empty comma entries at the outer cookie-value
            // level. Semicolons are list separators rather than empty entries.
            while byte_at(input, pos) == b',' {
                pos += 1;
                pos = skip_lws(input, pos);
            }
            if pos >= input.len() {
                break;
            }

            // This loop mirrors msg_any_list_d(..., cookie_scanner, ';'):
            // a comma terminates the semicolon list and is handled by the
            // outer loop, while empty semicolon entries are scanner errors.
            loop {
                let (param, end) = scan_cookie_param(input, pos)?;
                params.push(param);
                pos = end;

                if byte_at(input, pos) == b';' {
                    pos += 1;
                    pos = skip_lws(input, pos);
                    if pos >= input.len() {
                        break;
                    }
                } else {
                    break;
                }
            }

            if pos < input.len() && input[pos] != b',' {
                return Err(invalid_trailing(Self::NAME));
            }
        }

        Ok(Self::new(params))
    }

    /// Encodes parameters in upstream's compact semicolon-separated form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_semicolon_params(&self.params)
    }
}

/// One parsed cookie in a `Set-Cookie` header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetCookieValue {
    /// Canonical cookie parameters in wire order. The first entry is the
    /// cookie `NAME=VALUE` pair.
    pub params: Vec<MsgParam>,
    /// First `NAME=VALUE` pair.
    pub name: Vec<u8>,
    /// `Version` value, including quotes when present.
    pub version: Option<Vec<u8>>,
    /// `Domain` value, including quotes when present.
    pub domain: Option<Vec<u8>>,
    /// `Path` value, including quotes when present.
    pub path: Option<Vec<u8>>,
    /// `Comment` value, including quotes when present.
    pub comment: Option<Vec<u8>>,
    /// `Max-Age` value as written.
    pub max_age: Option<Vec<u8>>,
    /// Whether the `Secure` attribute is present.
    pub secure: bool,
}

impl SetCookieValue {
    /// Creates a value from canonical parameters and derives shortcut fields.
    #[must_use]
    pub fn new(params: Vec<MsgParam>) -> Option<Self> {
        let name = params.first()?.to_vec();
        let mut value = Self {
            params,
            name,
            version: None,
            domain: None,
            path: None,
            comment: None,
            max_age: None,
            secure: false,
        };
        value.update_shortcuts();
        Some(value)
    }

    fn update_shortcuts(&mut self) {
        for param in self.params.iter().skip(1) {
            if let Some(comment) = param_value(param, b"Comment") {
                self.comment = Some(comment.to_vec());
            }
            if let Some(domain) = param_value(param, b"Domain") {
                self.domain = Some(domain.to_vec());
            }
            if let Some(max_age) = param_value(param, b"Max-Age") {
                self.max_age = Some(max_age.to_vec());
            }
            if let Some(path) = param_value(param, b"Path") {
                self.path = Some(path.to_vec());
            }
            if param_presence(param, b"Secure") {
                self.secure = true;
            }
            if let Some(version) = param_value(param, b"Version") {
                self.version = Some(version.to_vec());
            }
        }
    }

    fn encode(&self) -> Vec<u8> {
        encode_semicolon_params(&self.params)
    }
}

/// Parsed `Set-Cookie` header.
///
/// Like upstream, an empty or comma-only value is accepted and represented as
/// an empty cookie vector. The upstream C representation chains one
/// `http_set_cookie_t` per cookie.
/// This Rust type keeps that chain as a vector while preserving wire order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetCookie {
    /// Cookies in wire order.
    pub cookies: Vec<SetCookieValue>,
}

fn starts_with_ci(input: &[u8], prefix: &[u8]) -> bool {
    input.len() >= prefix.len() && input[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn scan_set_cookie_param(input: &[u8], pos: usize) -> Result<(MsgParam, usize)> {
    let rest = &input[pos..];
    if starts_with_ci(rest, b"expires=") {
        let value_start = pos + b"expires=".len();
        // Upstream ignores msg_date_d()'s return value here and can consume a
        // partially scanned invalid date. Rejecting the invalid date is the
        // safe counterpart of that cursor behavior.
        let (_, date_len) = msg_date_d(&input[value_start..])
            .map_err(|error| invalid_header(SetCookie::NAME, error))?;
        let end = value_start + date_len;
        if end < input.len() && !matches!(input[end], b',' | b';') {
            return Err(invalid_trailing(SetCookie::NAME));
        }
        return Ok((MsgParam::from_slice(trim_end_lws(&input[pos..end])), end));
    }

    if starts_with_ci(rest, b"path=/") {
        let mut end = pos + b"path=/".len();
        loop {
            end += span_unreserved(&input[end.min(input.len())..]);
            if byte_at(input, end) == b'/' {
                end += 1;
            } else {
                break;
            }
        }
        end = skip_lws(input, end);
        if end < input.len() && !matches!(input[end], b',' | b';') {
            return Err(invalid_trailing(SetCookie::NAME));
        }
        return Ok((MsgParam::from_slice(trim_end_lws(&input[pos..end])), end));
    }

    let (param, len) = msg_attribute_value_scanner(rest)
        .map_err(|error| invalid_header(SetCookie::NAME, error))?;
    Ok((param, pos + len))
}

impl SetCookie {
    /// Canonical header name.
    pub const NAME: &'static str = "Set-Cookie";

    /// Creates a Set-Cookie value.
    #[must_use]
    pub fn new(cookies: Vec<SetCookieValue>) -> Self {
        Self { cookies }
    }

    /// Parses a complete Set-Cookie value. Commas inside valid `expires`
    /// dates are consumed as part of the date.
    ///
    /// Upstream C has an inconsistent edge case in which a comma directly
    /// after the first cookie pair is accidentally consumed before attribute
    /// parsing, merging a following attributeless cookie into the first one.
    /// This safe representation consistently implements the documented
    /// `1#cookie` grammar instead of reproducing that state-dependent split.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(c_prefix(input));
        let mut pos = 0usize;
        let mut cookies = Vec::new();

        while pos < input.len() {
            while byte_at(input, pos) == b',' {
                pos += 1;
                pos = skip_lws(input, pos);
            }
            if pos >= input.len() {
                break;
            }

            let name_start = pos;
            while pos < input.len() && !matches!(input[pos], b',' | b';') && !is_lws(input[pos]) {
                pos += 1;
            }
            if pos == name_start {
                return Err(invalid_header(Self::NAME, MsgError::InvalidParams));
            }
            let mut params = vec![MsgParam::from_slice(&input[name_start..pos])];
            pos = skip_lws(input, pos);

            if byte_at(input, pos) == b';' {
                pos += 1;
                pos = skip_lws(input, pos);
                while pos < input.len() {
                    let (param, end) = scan_set_cookie_param(input, pos)?;
                    params.push(param);
                    pos = end;
                    if byte_at(input, pos) == b';' {
                        pos += 1;
                        pos = skip_lws(input, pos);
                    } else {
                        break;
                    }
                }
            }

            if pos < input.len() && input[pos] != b',' {
                return Err(invalid_trailing(Self::NAME));
            }
            let value = SetCookieValue::new(params).ok_or_else(|| invalid_value(Self::NAME))?;
            cookies.push(value);

            if pos < input.len() {
                pos += 1;
                pos = skip_lws(input, pos);
            }
        }

        Ok(Self { cookies })
    }

    /// Encodes cookies as a comma-separated Set-Cookie value.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let items = self
            .cookies
            .iter()
            .map(SetCookieValue::encode)
            .collect::<Vec<_>>();
        encode_comma_items(&items)
    }

    /// Returns the first cookie, mirroring upstream's first linked object.
    #[must_use]
    pub fn first(&self) -> Option<&SetCookieValue> {
        self.cookies.first()
    }
}

fn parse_auth(input: &[u8], name: &'static str) -> Result<MsgAuth> {
    MsgAuth::parse(trim_lws(c_prefix(input))).map_err(|error| invalid_header(name, error))
}

fn parse_mime<T>(
    input: &[u8],
    name: &'static str,
    parse: fn(&[u8]) -> sofia_msg::Result<T>,
) -> Result<T> {
    parse(trim_lws(c_prefix(input))).map_err(|error| invalid_header(name, error))
}

/// Unknown or extension header retained without interpretation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnknownHeader {
    /// Header name as it appeared on the wire.
    pub name: Vec<u8>,
    /// Unfolded value with surrounding whitespace removed.
    pub value: Vec<u8>,
}

/// A typed HTTP header, or an unknown header preserved in raw form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpHeader {
    /// `Accept`.
    Accept(Accept),
    /// `Accept-Charset`.
    AcceptCharset(AcceptCharset),
    /// `Accept-Encoding`.
    AcceptEncoding(AcceptEncoding),
    /// `Accept-Language`.
    AcceptLanguage(AcceptLanguage),
    /// `Accept-Ranges`.
    AcceptRanges(AcceptRanges),
    /// `Age`.
    Age(Age),
    /// `Allow`.
    Allow(Allow),
    /// `Authentication-Info`.
    AuthenticationInfo(AuthenticationInfo),
    /// `Authorization`.
    Authorization(Authorization),
    /// `Cache-Control`.
    CacheControl(CacheControl),
    /// `Connection`.
    Connection(Connection),
    /// `Content-Encoding`.
    ContentEncoding(ContentEncoding),
    /// `Content-Language`.
    ContentLanguage(ContentLanguage),
    /// `Content-Length`.
    ContentLength(ContentLength),
    /// `Content-Location`.
    ContentLocation(ContentLocation),
    /// `Content-MD5`.
    ContentMd5(ContentMd5),
    /// `Content-Range`.
    ContentRange(ContentRange),
    /// `Content-Type`.
    ContentType(ContentType),
    /// `Cookie`.
    Cookie(Cookie),
    /// `Date`.
    Date(Date),
    /// `ETag`.
    ETag(ETag),
    /// `Expect`.
    Expect(Expect),
    /// `Expires`.
    Expires(Expires),
    /// `From`.
    From(From),
    /// `Host`.
    Host(Host),
    /// `If-Match`.
    IfMatch(IfMatch),
    /// `If-Modified-Since`.
    IfModifiedSince(IfModifiedSince),
    /// `If-None-Match`.
    IfNoneMatch(IfNoneMatch),
    /// `If-Range`.
    IfRange(IfRange),
    /// `If-Unmodified-Since`.
    IfUnmodifiedSince(IfUnmodifiedSince),
    /// `Last-Modified`.
    LastModified(LastModified),
    /// `Location`.
    Location(Location),
    /// `Max-Forwards`.
    MaxForwards(MaxForwards),
    /// `MIME-Version`.
    MimeVersion(MimeVersion),
    /// `Origin`.
    Origin(Origin),
    /// `Pragma`.
    Pragma(Pragma),
    /// `Proxy-Authenticate`.
    ProxyAuthenticate(ProxyAuthenticate),
    /// `Proxy-Authorization`.
    ProxyAuthorization(ProxyAuthorization),
    /// `Proxy-Connection`.
    ProxyConnection(ProxyConnection),
    /// `Range`.
    Range(Range),
    /// `Referer`.
    Referer(Referer),
    /// `Retry-After`.
    RetryAfter(RetryAfter),
    /// `Sec-WebSocket-Accept`.
    SecWebSocketAccept(SecWebSocketAccept),
    /// `Sec-WebSocket-Key`.
    SecWebSocketKey(SecWebSocketKey),
    /// `Sec-WebSocket-Protocol`.
    SecWebSocketProtocol(SecWebSocketProtocol),
    /// `Sec-WebSocket-Version`.
    SecWebSocketVersion(SecWebSocketVersion),
    /// `Server`.
    Server(Server),
    /// `Set-Cookie`.
    SetCookie(SetCookie),
    /// `TE`.
    Te(Te),
    /// `Trailer`.
    Trailer(Trailer),
    /// `Transfer-Encoding`.
    TransferEncoding(TransferEncoding),
    /// `Upgrade`.
    Upgrade(Upgrade),
    /// `User-Agent`.
    UserAgent(UserAgent),
    /// `Vary`.
    Vary(Vary),
    /// `Via`.
    Via(Via),
    /// `Warning`.
    Warning(Warning),
    /// `WWW-Authenticate`.
    WwwAuthenticate(WwwAuthenticate),
    /// Unknown or extension header.
    Unknown(UnknownHeader),
}

impl HttpHeader {
    /// Parses a header name and unfolded value. Unknown names are preserved
    /// as [`HttpHeader::Unknown`] rather than rejected.
    pub fn parse(name: &[u8], value: &[u8]) -> Result<Self> {
        let value = trim_lws(c_prefix(value));
        if name.eq_ignore_ascii_case(b"Accept") {
            parse_mime(value, "Accept", Accept::parse).map(Self::Accept)
        } else if name.eq_ignore_ascii_case(b"Accept-Charset") {
            parse_mime(value, "Accept-Charset", AcceptCharset::parse).map(Self::AcceptCharset)
        } else if name.eq_ignore_ascii_case(b"Accept-Encoding") {
            parse_mime(value, "Accept-Encoding", AcceptEncoding::parse).map(Self::AcceptEncoding)
        } else if name.eq_ignore_ascii_case(b"Accept-Language") {
            parse_mime(value, "Accept-Language", AcceptLanguage::parse).map(Self::AcceptLanguage)
        } else if name.eq_ignore_ascii_case(b"Accept-Ranges") {
            AcceptRanges::parse(value).map(Self::AcceptRanges)
        } else if name.eq_ignore_ascii_case(b"Age") {
            Age::parse(value).map(Self::Age)
        } else if name.eq_ignore_ascii_case(b"Allow") {
            Allow::parse(value).map(Self::Allow)
        } else if name.eq_ignore_ascii_case(b"Authentication-Info") {
            AuthenticationInfo::parse(value).map(Self::AuthenticationInfo)
        } else if name.eq_ignore_ascii_case(b"Authorization") {
            parse_auth(value, "Authorization").map(Self::Authorization)
        } else if name.eq_ignore_ascii_case(b"Cache-Control") {
            CacheControl::parse(value).map(Self::CacheControl)
        } else if name.eq_ignore_ascii_case(b"Connection") {
            Connection::parse(value).map(Self::Connection)
        } else if name.eq_ignore_ascii_case(b"Content-Encoding") {
            parse_mime(value, "Content-Encoding", ContentEncoding::parse).map(Self::ContentEncoding)
        } else if name.eq_ignore_ascii_case(b"Content-Language") {
            parse_mime(value, "Content-Language", ContentLanguage::parse).map(Self::ContentLanguage)
        } else if name.eq_ignore_ascii_case(b"Content-Length") {
            parse_mime(value, "Content-Length", ContentLength::parse).map(Self::ContentLength)
        } else if name.eq_ignore_ascii_case(b"Content-Location") {
            parse_mime(value, "Content-Location", ContentLocation::parse).map(Self::ContentLocation)
        } else if name.eq_ignore_ascii_case(b"Content-MD5") {
            parse_mime(value, "Content-MD5", ContentMd5::parse).map(Self::ContentMd5)
        } else if name.eq_ignore_ascii_case(b"Content-Range") {
            ContentRange::parse(value).map(Self::ContentRange)
        } else if name.eq_ignore_ascii_case(b"Content-Type") {
            parse_mime(value, "Content-Type", ContentType::parse).map(Self::ContentType)
        } else if name.eq_ignore_ascii_case(b"Cookie") {
            Cookie::parse(value).map(Self::Cookie)
        } else if name.eq_ignore_ascii_case(b"Date") {
            Date::parse(value).map(Self::Date)
        } else if name.eq_ignore_ascii_case(b"ETag") {
            ETag::parse(value).map(Self::ETag)
        } else if name.eq_ignore_ascii_case(b"Expect") {
            Expect::parse(value).map(Self::Expect)
        } else if name.eq_ignore_ascii_case(b"Expires") {
            Expires::parse(value).map(Self::Expires)
        } else if name.eq_ignore_ascii_case(b"From") {
            From::parse(value).map(Self::From)
        } else if name.eq_ignore_ascii_case(b"Host") {
            Host::parse(value).map(Self::Host)
        } else if name.eq_ignore_ascii_case(b"If-Match") {
            IfMatch::parse(value).map(Self::IfMatch)
        } else if name.eq_ignore_ascii_case(b"If-Modified-Since") {
            IfModifiedSince::parse(value).map(Self::IfModifiedSince)
        } else if name.eq_ignore_ascii_case(b"If-None-Match") {
            IfNoneMatch::parse(value).map(Self::IfNoneMatch)
        } else if name.eq_ignore_ascii_case(b"If-Range") {
            IfRange::parse(value).map(Self::IfRange)
        } else if name.eq_ignore_ascii_case(b"If-Unmodified-Since") {
            IfUnmodifiedSince::parse(value).map(Self::IfUnmodifiedSince)
        } else if name.eq_ignore_ascii_case(b"Last-Modified") {
            LastModified::parse(value).map(Self::LastModified)
        } else if name.eq_ignore_ascii_case(b"Location") {
            Location::parse(value).map(Self::Location)
        } else if name.eq_ignore_ascii_case(b"Max-Forwards") {
            MaxForwards::parse(value).map(Self::MaxForwards)
        } else if name.eq_ignore_ascii_case(b"MIME-Version") {
            parse_mime(value, "MIME-Version", MimeVersion::parse).map(Self::MimeVersion)
        } else if name.eq_ignore_ascii_case(b"Origin") {
            Origin::parse(value).map(Self::Origin)
        } else if name.eq_ignore_ascii_case(b"Pragma") {
            Pragma::parse(value).map(Self::Pragma)
        } else if name.eq_ignore_ascii_case(b"Proxy-Authenticate") {
            parse_auth(value, "Proxy-Authenticate").map(Self::ProxyAuthenticate)
        } else if name.eq_ignore_ascii_case(b"Proxy-Authorization") {
            parse_auth(value, "Proxy-Authorization").map(Self::ProxyAuthorization)
        } else if name.eq_ignore_ascii_case(b"Proxy-Connection") {
            ProxyConnection::parse(value).map(Self::ProxyConnection)
        } else if name.eq_ignore_ascii_case(b"Range") {
            Range::parse(value).map(Self::Range)
        } else if name.eq_ignore_ascii_case(b"Referer") {
            Referer::parse(value).map(Self::Referer)
        } else if name.eq_ignore_ascii_case(b"Retry-After") {
            RetryAfter::parse(value).map(Self::RetryAfter)
        } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Accept") {
            SecWebSocketAccept::parse(value).map(Self::SecWebSocketAccept)
        } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Key") {
            SecWebSocketKey::parse(value).map(Self::SecWebSocketKey)
        } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Protocol") {
            SecWebSocketProtocol::parse(value).map(Self::SecWebSocketProtocol)
        } else if name.eq_ignore_ascii_case(b"Sec-WebSocket-Version") {
            SecWebSocketVersion::parse(value).map(Self::SecWebSocketVersion)
        } else if name.eq_ignore_ascii_case(b"Server") {
            Server::parse(value).map(Self::Server)
        } else if name.eq_ignore_ascii_case(b"Set-Cookie") {
            SetCookie::parse(value).map(Self::SetCookie)
        } else if name.eq_ignore_ascii_case(b"TE") {
            Te::parse(value).map(Self::Te)
        } else if name.eq_ignore_ascii_case(b"Trailer") {
            Trailer::parse(value).map(Self::Trailer)
        } else if name.eq_ignore_ascii_case(b"Transfer-Encoding") {
            TransferEncoding::parse(value).map(Self::TransferEncoding)
        } else if name.eq_ignore_ascii_case(b"Upgrade") {
            Upgrade::parse(value).map(Self::Upgrade)
        } else if name.eq_ignore_ascii_case(b"User-Agent") {
            UserAgent::parse(value).map(Self::UserAgent)
        } else if name.eq_ignore_ascii_case(b"Vary") {
            Vary::parse(value).map(Self::Vary)
        } else if name.eq_ignore_ascii_case(b"Via") {
            Via::parse(value).map(Self::Via)
        } else if name.eq_ignore_ascii_case(b"Warning") {
            parse_mime(value, "Warning", Warning::parse).map(Self::Warning)
        } else if name.eq_ignore_ascii_case(b"WWW-Authenticate") {
            parse_auth(value, "WWW-Authenticate").map(Self::WwwAuthenticate)
        } else {
            Ok(Self::Unknown(UnknownHeader {
                name: name.to_vec(),
                value: value.to_vec(),
            }))
        }
    }

    /// Returns the canonical typed header name, or the original wire name for
    /// an unknown header.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        match self {
            Self::Accept(_) => b"Accept",
            Self::AcceptCharset(_) => b"Accept-Charset",
            Self::AcceptEncoding(_) => b"Accept-Encoding",
            Self::AcceptLanguage(_) => b"Accept-Language",
            Self::AcceptRanges(_) => b"Accept-Ranges",
            Self::Age(_) => b"Age",
            Self::Allow(_) => b"Allow",
            Self::AuthenticationInfo(_) => b"Authentication-Info",
            Self::Authorization(_) => b"Authorization",
            Self::CacheControl(_) => b"Cache-Control",
            Self::Connection(_) => b"Connection",
            Self::ContentEncoding(_) => b"Content-Encoding",
            Self::ContentLanguage(_) => b"Content-Language",
            Self::ContentLength(_) => b"Content-Length",
            Self::ContentLocation(_) => b"Content-Location",
            Self::ContentMd5(_) => b"Content-MD5",
            Self::ContentRange(_) => b"Content-Range",
            Self::ContentType(_) => b"Content-Type",
            Self::Cookie(_) => b"Cookie",
            Self::Date(_) => b"Date",
            Self::ETag(_) => b"ETag",
            Self::Expect(_) => b"Expect",
            Self::Expires(_) => b"Expires",
            Self::From(_) => b"From",
            Self::Host(_) => b"Host",
            Self::IfMatch(_) => b"If-Match",
            Self::IfModifiedSince(_) => b"If-Modified-Since",
            Self::IfNoneMatch(_) => b"If-None-Match",
            Self::IfRange(_) => b"If-Range",
            Self::IfUnmodifiedSince(_) => b"If-Unmodified-Since",
            Self::LastModified(_) => b"Last-Modified",
            Self::Location(_) => b"Location",
            Self::MaxForwards(_) => b"Max-Forwards",
            Self::MimeVersion(_) => b"MIME-Version",
            Self::Origin(_) => b"Origin",
            Self::Pragma(_) => b"Pragma",
            Self::ProxyAuthenticate(_) => b"Proxy-Authenticate",
            Self::ProxyAuthorization(_) => b"Proxy-Authorization",
            Self::ProxyConnection(_) => b"Proxy-Connection",
            Self::Range(_) => b"Range",
            Self::Referer(_) => b"Referer",
            Self::RetryAfter(_) => b"Retry-After",
            Self::SecWebSocketAccept(_) => b"Sec-WebSocket-Accept",
            Self::SecWebSocketKey(_) => b"Sec-WebSocket-Key",
            Self::SecWebSocketProtocol(_) => b"Sec-WebSocket-Protocol",
            Self::SecWebSocketVersion(_) => b"Sec-WebSocket-Version",
            Self::Server(_) => b"Server",
            Self::SetCookie(_) => b"Set-Cookie",
            Self::Te(_) => b"TE",
            Self::Trailer(_) => b"Trailer",
            Self::TransferEncoding(_) => b"Transfer-Encoding",
            Self::Upgrade(_) => b"Upgrade",
            Self::UserAgent(_) => b"User-Agent",
            Self::Vary(_) => b"Vary",
            Self::Via(_) => b"Via",
            Self::Warning(_) => b"Warning",
            Self::WwwAuthenticate(_) => b"WWW-Authenticate",
            Self::Unknown(header) => &header.name,
        }
    }

    /// Encodes only the header value.
    #[must_use]
    pub fn encode_value(&self) -> Vec<u8> {
        match self {
            Self::Accept(header) => header.encode(),
            Self::AcceptCharset(header) => header.encode(),
            Self::AcceptEncoding(header) => header.encode(),
            Self::AcceptLanguage(header) => header.encode(),
            Self::AcceptRanges(header) => header.encode(),
            Self::Age(header) => header.encode(),
            Self::Allow(header) => header.encode(),
            Self::AuthenticationInfo(header) => header.encode(),
            Self::Authorization(header) => header.encode(),
            Self::CacheControl(header) => header.encode(),
            Self::Connection(header) => header.encode(),
            Self::ContentEncoding(header) => header.encode(),
            Self::ContentLanguage(header) => header.encode(),
            Self::ContentLength(header) => header.encode(),
            Self::ContentLocation(header) => header.encode(),
            Self::ContentMd5(header) => header.encode(),
            Self::ContentRange(header) => header.encode(),
            Self::ContentType(header) => header.encode(),
            Self::Cookie(header) => header.encode(),
            Self::Date(header) => header.encode(),
            Self::ETag(header) => header.encode(),
            Self::Expect(header) => header.encode(),
            Self::Expires(header) => header.encode(),
            Self::From(header) => header.encode(),
            Self::Host(header) => header.encode(),
            Self::IfMatch(header) => header.encode(),
            Self::IfModifiedSince(header) => header.encode(),
            Self::IfNoneMatch(header) => header.encode(),
            Self::IfRange(header) => header.encode(),
            Self::IfUnmodifiedSince(header) => header.encode(),
            Self::LastModified(header) => header.encode(),
            Self::Location(header) => header.encode(),
            Self::MaxForwards(header) => header.encode(),
            Self::MimeVersion(header) => header.encode(),
            Self::Origin(header) => header.encode(),
            Self::Pragma(header) => header.encode(),
            Self::ProxyAuthenticate(header) => header.encode(),
            Self::ProxyAuthorization(header) => header.encode(),
            Self::ProxyConnection(header) => header.encode(),
            Self::Range(header) => header.encode(),
            Self::Referer(header) => header.encode(),
            Self::RetryAfter(header) => header.encode(),
            Self::SecWebSocketAccept(header) => header.encode(),
            Self::SecWebSocketKey(header) => header.encode(),
            Self::SecWebSocketProtocol(header) => header.encode(),
            Self::SecWebSocketVersion(header) => header.encode(),
            Self::Server(header) => header.encode(),
            Self::SetCookie(header) => header.encode(),
            Self::Te(header) => header.encode(),
            Self::Trailer(header) => header.encode(),
            Self::TransferEncoding(header) => header.encode(),
            Self::Upgrade(header) => header.encode(),
            Self::UserAgent(header) => header.encode(),
            Self::Vary(header) => header.encode(),
            Self::Via(header) => header.encode(),
            Self::Warning(header) => header.encode(),
            Self::WwwAuthenticate(header) => header.encode(),
            Self::Unknown(header) => header.value.clone(),
        }
    }

    /// Encodes the complete header line including its trailing CRLF.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.name().to_vec();
        out.extend_from_slice(b": ");
        out.extend_from_slice(&self.encode_value());
        out.extend_from_slice(b"\r\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_accepts_bracketed_ipv6_and_port() {
        let host = Host::parse(b"[::1]:8080").unwrap();
        assert_eq!(host.host, b"[::1]");
        assert_eq!(host.port.as_deref(), Some(&b"8080"[..]));
        assert_eq!(host.encode(), b"[::1]:8080");
    }

    #[test]
    fn content_range_upstream_vectors() {
        let range = ContentRange::parse(b"bytes 0 - 499 / *").unwrap();
        assert_eq!(
            range.bytes,
            ContentRangeBytes::Range {
                first: 0,
                last: 499
            }
        );
        assert_eq!(range.instance_length, None);
        assert_eq!(range.encode(), b"bytes 0-499/*");

        let range = ContentRange::parse(b"bytes 500-999/9913133").unwrap();
        assert_eq!(range.instance_length, Some(9_913_133));
        assert!(ContentRange::parse(b"bytes = 0 - 499 / *,").is_err());
    }

    #[test]
    fn range_upstream_vectors() {
        for (input, encoded) in [
            ("bytes = 0 - 499", "bytes=0-499"),
            ("bytes=,500 - 999", "bytes=500-999"),
            ("bytes= - 500", "bytes=-500"),
            ("bytes=9500-", "bytes=9500-"),
            ("bytes=0- 0 , -  1", "bytes=0-0, -1"),
            ("bytes=500-600 , 601 - 999 ,,", "bytes=500-600, 601-999"),
        ] {
            let range = Range::parse(input.as_bytes()).unwrap();
            assert_eq!(range.unit, b"bytes");
            assert_eq!(range.encode(), encoded.as_bytes());
        }
    }

    #[test]
    fn via_upstream_vector() {
        let via = Via::parse(b"1.0 fred, 1.1 nowhere.com (Apache/1.1)").unwrap();
        assert_eq!(via.entries.len(), 2);
        assert_eq!(via.entries[0].version, b"1.0");
        assert_eq!(via.entries[0].host, b"fred");
        assert_eq!(via.entries[1].comment.as_deref(), Some(&b"Apache/1.1"[..]));
        assert_eq!(via.encode(), b"1.0 fred, 1.1 nowhere.com (Apache/1.1)");
    }

    #[test]
    fn te_uses_first_q_parameter_like_upstream() {
        let te = Te::parse(b"gzip;q=0.1;q=0.9, trailers").unwrap();
        assert_eq!(te.entries[0].q.as_deref(), Some(&b"0.1"[..]));
        assert_eq!(te.entries[1].extension, b"trailers");
    }

    #[test]
    fn cookie_upstream_shortcuts() {
        let cookie = Cookie::parse(b"$Version=1;foo=bar;$Domain=.nokia.com;$Path=\"\"").unwrap();
        assert_eq!(cookie.version.as_deref(), Some(&b"1"[..]));
        assert_eq!(cookie.name.as_deref(), Some(&b"foo=bar"[..]));
        assert_eq!(cookie.domain.as_deref(), Some(&b".nokia.com"[..]));
        assert_eq!(cookie.path.as_deref(), Some(&b"\"\""[..]));

        let multi = Cookie::parse(
            b"$Version=1;foo=bar;$Domain=.nokia.com;$Path=\"\",  , bar=bazzz;$Domain=.research.nokia.com;$Path=\"\";hum=ham;$Domain=.nokia.fi;$Path=\"/sofia\"",
        )
        .unwrap();
        assert_eq!(multi.version.as_deref(), Some(&b"1"[..]));
        assert_eq!(multi.name.as_deref(), Some(&b"foo=bar"[..]));
        assert_eq!(multi.domain.as_deref(), Some(&b".nokia.com"[..]));
        assert!(multi
            .params
            .iter()
            .any(|param| param.as_slice() == b"hum=ham"));

        let unversioned = Cookie::parse(b"foo=bar=baz1").unwrap();
        assert_eq!(unversioned.params[0], b"foo=bar=baz1");
        assert_eq!(unversioned.version, None);
        assert_eq!(unversioned.name, None);
    }

    #[test]
    fn cookie_list_edges_match_upstream() {
        assert!(Cookie::parse(b"").unwrap().params.is_empty());
        assert!(Cookie::parse(b",, ").unwrap().params.is_empty());
        assert!(Te::parse(b"").unwrap().entries.is_empty());
        assert!(Te::parse(b",, ").unwrap().entries.is_empty());
        assert!(Cookie::parse(b"a=1;").is_ok());
        assert!(Cookie::parse(b"a=1;;b=2").is_err());
        assert!(Cookie::parse(b";a=1").is_err());
        assert!(Cookie::parse(b"a=1;, b=2").is_err());

        let cookie = Cookie::parse(b"a=1,, b=2").unwrap();
        assert_eq!(cookie.params, vec![b"a=1".to_vec(), b"b=2".to_vec()]);
    }

    #[test]
    fn set_cookie_upstream_shortcuts() {
        let set_cookie = SetCookie::parse(
            b"foo=bar;Domain=.nokia.com;Path=\"\";Foo=bar;Version=1;Secure;Max-age=1212;Comment=\"Jummi Jammmi\"",
        )
        .unwrap();
        let cookie = set_cookie.first().unwrap();
        assert_eq!(cookie.name, b"foo=bar");
        assert_eq!(cookie.version.as_deref(), Some(&b"1"[..]));
        assert_eq!(cookie.domain.as_deref(), Some(&b".nokia.com"[..]));
        assert_eq!(cookie.max_age.as_deref(), Some(&b"1212"[..]));
        assert_eq!(cookie.path.as_deref(), Some(&b"\"\""[..]));
        assert_eq!(cookie.comment.as_deref(), Some(&b"\"Jummi Jammmi\""[..]));
        assert!(cookie.secure);
    }

    #[test]
    fn set_cookie_netscape_expires_and_path() {
        let set_cookie = SetCookie::parse(
            b"CUSTOMER=WILE_E_COYOTE; path=/; expires=Wednesday, 09-Nov-99 23:12:40 GMT",
        )
        .unwrap();
        let cookie = set_cookie.first().unwrap();
        assert_eq!(cookie.name, b"CUSTOMER=WILE_E_COYOTE");
        assert_eq!(cookie.path.as_deref(), Some(&b"/"[..]));
        assert!(cookie
            .params
            .iter()
            .any(|param| starts_with_ci(param, b"expires=Wednesday, 09-Nov-99")));
    }

    #[test]
    fn set_cookie_list_edges_and_multi_cookie_split() {
        assert!(SetCookie::parse(b"").unwrap().cookies.is_empty());
        assert!(SetCookie::parse(b",, ").unwrap().cookies.is_empty());
        assert!(SetCookie::parse(b"a=1;").is_ok());
        assert!(SetCookie::parse(b"a=1;;b=2").is_err());
        assert!(SetCookie::parse(b"a=1;, b=2").is_err());

        let set_cookie = SetCookie::parse(b"a=1, b=2").unwrap();
        assert_eq!(set_cookie.cookies.len(), 2);
        assert_eq!(set_cookie.cookies[1].name, b"b=2");
    }

    #[test]
    fn if_range_rejects_trailing_junk_after_date() {
        assert!(IfRange::parse(b"Tue, 11 Jul 2000 18:23:51 GMT trailing-junk").is_err());
    }

    #[test]
    fn typed_header_dispatches_case_insensitively() {
        let header = HttpHeader::parse(b"host", b"example.com:80").unwrap();
        assert!(matches!(header, HttpHeader::Host(_)));
        assert_eq!(header.name(), b"Host");
        assert_eq!(header.encode(), b"Host: example.com:80\r\n");

        let date = b"Tue, 11 Jul 2000 18:23:51 GMT".as_slice();
        let cases: &[(&[u8], &[u8])] = &[
            (b"Connection", b"close"),
            (b"Upgrade", b"websocket"),
            (b"Transfer-Encoding", b"chunked"),
            (b"Content-Length", b"0"),
            (b"Content-Type", b"text/plain"),
            (b"Content-Range", b"bytes 0-1/2"),
            (b"Range", b"bytes=0-1"),
            (b"Date", date),
            (b"Expires", date),
            (b"Age", b"1"),
            (b"Cache-Control", b"no-cache"),
            (b"ETag", b"\"tag\""),
            (b"If-Match", b"*"),
            (b"If-None-Match", b"\"tag\""),
            (b"If-Modified-Since", date),
            (b"If-Unmodified-Since", date),
            (b"If-Range", b"\"tag\""),
            (b"Last-Modified", date),
            (b"Location", b"/"),
            (b"Referer", b"http://example.com/"),
            (b"User-Agent", b"agent"),
            (b"Server", b"server"),
            (b"Allow", b"GET"),
            (b"Via", b"HTTP/1.1 example.com"),
            (b"Max-Forwards", b"1"),
            (b"Proxy-Connection", b"keep-alive"),
            (b"Authorization", b"Basic cmVzaXB0aW9u"),
            (b"Proxy-Authorization", b"Basic cmVzaXB0aW9u"),
            (b"WWW-Authenticate", b"Basic realm=\"x\""),
            (b"Proxy-Authenticate", b"Basic realm=\"x\""),
            (b"Cookie", b"a=1"),
            (b"Set-Cookie", b"a=1"),
            (b"TE", b"trailers"),
            (b"Trailer", b"Date"),
            (b"Vary", b"Accept"),
            (b"Warning", b"199 isi.edu \"Miscellaneous warning\""),
            (b"Sec-WebSocket-Key", b"key"),
            (b"Sec-WebSocket-Accept", b"accept"),
            (b"Sec-WebSocket-Protocol", b"sip"),
            (b"Sec-WebSocket-Version", b"13"),
        ];
        for (name, value) in cases {
            let header = HttpHeader::parse(name, value).unwrap();
            assert!(
                !matches!(header, HttpHeader::Unknown(_))
                    && header.name().eq_ignore_ascii_case(name),
                "{} did not dispatch to its typed variant",
                String::from_utf8_lossy(name)
            );
        }
    }
}
