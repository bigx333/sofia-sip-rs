//! MIME header values and multipart bodies shared by SIP and HTTP.
//!
//! The parsers in this module follow upstream `msg_mime.c`. Header values
//! are canonicalized when parsed: whitespace around media-type slashes and
//! parameter separators is removed, while quoted strings retain their wire
//! quoting and escapes.

use bytes::{Bytes, BytesMut};
use sofia_bnf::{is_lws, span_lws, span_token};

use crate::error::{MsgError, Result};
use crate::message::{self, RawHeader};
use crate::parser_util::{
    ascii_case_prefix_eq_bytes, msg_commalist_d, msg_hostport_d, msg_params_d_truncated,
    msg_params_e, msg_params_find, msg_params_find_last, msg_quote, msg_quoted_d, msg_random_token,
    msg_token_d, msg_unquote, trim_lws, MsgParam,
};

fn c_prefix(bytes: &[u8]) -> &[u8] {
    match memchr::memchr(0, bytes) {
        Some(nul) => &bytes[..nul],
        None => bytes,
    }
}

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

fn skip_plain_ws(bytes: &[u8], mut pos: usize) -> usize {
    while matches!(byte_at(bytes, pos), b' ' | b'\t') {
        pos += 1;
    }
    pos
}

fn skip_all_lws(bytes: &[u8], mut pos: usize) -> usize {
    while is_lws(byte_at(bytes, pos)) {
        pos += 1;
    }
    pos
}

fn require_end(input: &[u8], consumed: usize, error: MsgError) -> Result<()> {
    let len = c_prefix(input).len();
    if consumed == len {
        Ok(())
    } else {
        Err(error)
    }
}

/// Parses a media type and compacts whitespace around the slash.
///
/// Returns canonical `type/subtype` bytes and the consumed input length.
pub fn msg_mediatype_d(input: &[u8]) -> Result<(MsgParam, usize)> {
    msg_mediatype_d_truncated(c_prefix(input))
}

fn msg_mediatype_d_truncated(input: &[u8]) -> Result<(MsgParam, usize)> {
    let type_len = span_token(input);
    if type_len == 0 {
        return Err(MsgError::InvalidMediaType);
    }
    let main_type = &input[..type_len];
    let mut pos = skip_all_lws(input, type_len);
    if byte_at(input, pos) != b'/' {
        return Err(MsgError::InvalidMediaType);
    }
    pos += 1;
    pos = skip_all_lws(input, pos);

    let subtype_len = span_token(&input[pos..]);
    if subtype_len == 0 {
        return Err(MsgError::InvalidMediaType);
    }
    let subtype = &input[pos..pos + subtype_len];
    pos += subtype_len;
    pos = skip_plain_ws(input, pos);

    let mut out = MsgParam::with_capacity(main_type.len() + subtype.len() + 1);
    out.extend_from_slice(main_type);
    out.push(b'/');
    out.extend_from_slice(subtype);
    Ok((out, pos))
}

fn split_media_type(media_type: &[u8]) -> (&[u8], &[u8]) {
    let slash = media_type
        .iter()
        .position(|&b| b == b'/')
        .unwrap_or(media_type.len());
    (
        &media_type[..slash],
        &media_type[slash
            .min(media_type.len())
            .saturating_add(1)
            .min(media_type.len())..],
    )
}

fn parse_params_and_end(
    input: &[u8],
    pos: usize,
    error: MsgError,
) -> Result<(Vec<MsgParam>, usize)> {
    // Upstream callers invoke msg_params_d() only when a semicolon is
    // present. In particular, CRLF whitespace after the main value is not
    // silently consumed when there is no parameter list.
    if byte_at(input, pos) != b';' {
        require_end(input, pos, error)?;
        return Ok((Vec::new(), pos));
    }
    let (params, params_len) = msg_params_d_truncated(&input[pos..])?;
    let consumed = pos + params_len;
    require_end(input, consumed, error)?;
    Ok((params, consumed))
}

/// Parsed `Content-Type` header value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContentType {
    /// Canonical media type in `type/subtype` form.
    pub media_type: MsgParam,
    /// Media type before the slash.
    pub main_type: MsgParam,
    /// Media subtype after the slash.
    pub subtype: MsgParam,
    /// Canonical parameters.
    pub params: Vec<MsgParam>,
}

impl ContentType {
    /// Parses a complete `Content-Type` header body.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = c_prefix(input);
        let (media_type, pos) = msg_mediatype_d_truncated(input)?;
        let (params, _) = parse_params_and_end(input, pos, MsgError::InvalidMediaType)?;
        let (main_type, subtype) = split_media_type(&media_type);
        Ok(Self {
            main_type: MsgParam::from_slice(main_type),
            subtype: MsgParam::from_slice(subtype),
            media_type,
            params,
        })
    }

    /// Encodes the value in canonical form.
    pub fn encode(&self) -> Vec<u8> {
        let params = msg_params_e(&self.params);
        let mut out = Vec::with_capacity(self.media_type.len() + params.len());
        out.extend_from_slice(&self.media_type);
        out.extend_from_slice(&params);
        out
    }

    /// Returns the unquoted `boundary` parameter, if present.
    pub fn boundary(&self) -> Option<Vec<u8>> {
        let value = msg_params_find(&self.params, b"boundary")?;
        if value.first() == Some(&b'"') {
            msg_unquote(value).ok().map(|(unquoted, _)| unquoted)
        } else {
            Some(value.to_vec())
        }
    }
}

/// Numeric `Content-Length` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentLength(pub u32);

impl ContentLength {
    /// Parses a complete numeric content-length header body.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (value, consumed) = crate::parser_util::msg_numeric_d(input)?;
        require_end(input, consumed, MsgError::InvalidNumber)?;
        Ok(Self(value))
    }

    /// Encodes the value as decimal ASCII.
    pub fn encode(self) -> Vec<u8> {
        self.0.to_string().into_bytes()
    }
}

/// Parsed `Content-Disposition` value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContentDisposition {
    /// Disposition type token.
    pub disposition_type: Vec<u8>,
    /// Canonical parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to the `handling` parameter value.
    pub handling: Option<Vec<u8>>,
    /// Whether `handling` is `required` case-insensitively.
    pub required: bool,
    /// Whether `handling` is `optional` case-insensitively.
    pub optional: bool,
}

impl ContentDisposition {
    /// Parses a complete `Content-Disposition` header body.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = c_prefix(input);
        let (disposition_type, pos) = msg_token_d(input)?;
        let (params, _) = parse_params_and_end(input, pos, MsgError::InvalidMediaType)?;
        let handling = msg_params_find_last(&params, b"handling").map(<[u8]>::to_vec);
        let required = handling
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(b"required"));
        let optional = handling
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(b"optional"));
        Ok(Self {
            disposition_type: disposition_type.to_vec(),
            params,
            handling,
            required,
            optional,
        })
    }

    /// Encodes the value in canonical form.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.disposition_type.clone();
        out.extend_from_slice(&msg_params_e(&self.params));
        out
    }
}

macro_rules! comma_list_header {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            /// Canonical list items in wire order.
            pub items: Vec<MsgParam>,
        }

        impl $name {
            /// Parses a complete comma-separated header body.
            pub fn parse(input: &[u8]) -> Result<Self> {
                let input = c_prefix(input);
                let (items, consumed) = msg_commalist_d(input)?;
                require_end(input, consumed, MsgError::InvalidToken)?;
                Ok(Self { items })
            }

            /// Encodes as a comma-space-separated token list.
            pub fn encode(&self) -> Vec<u8> {
                encode_comma_items(&self.items, false)
            }
        }
    };
}

comma_list_header!(
    ContentEncoding,
    "Parsed `Content-Encoding` comma-list value."
);
comma_list_header!(
    ContentLanguage,
    "Parsed `Content-Language` comma-list value."
);

macro_rules! generic_string_header {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            /// Header value with surrounding linear whitespace removed.
            pub value: Vec<u8>,
        }

        impl $name {
            /// Parses the value using upstream generic-header semantics.
            pub fn parse(input: &[u8]) -> Result<Self> {
                Ok(Self {
                    value: trim_lws(c_prefix(input)).to_vec(),
                })
            }

            /// Encodes the generic value unchanged.
            pub fn encode(&self) -> Vec<u8> {
                self.value.clone()
            }
        }
    };
}

generic_string_header!(ContentLocation, "Parsed `Content-Location` generic value.");
generic_string_header!(ContentBase, "Parsed `Content-Base` generic value.");
generic_string_header!(ContentId, "Parsed `Content-ID` generic value.");
generic_string_header!(MimeVersion, "Parsed `MIME-Version` generic value.");
generic_string_header!(ContentMd5, "Parsed `Content-MD5` generic value.");
generic_string_header!(
    ContentTransferEncoding,
    "Parsed `Content-Transfer-Encoding` generic value."
);

fn encode_comma_items<T: AsRef<[u8]>>(items: &[T], compact: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(b',');
            if !compact {
                out.push(b' ');
            }
        }
        out.extend_from_slice(item.as_ref());
    }
    out
}

fn q_value(params: &[MsgParam]) -> Option<MsgParam> {
    msg_params_find_last(params, b"q").map(MsgParam::from_slice)
}

/// Converts a q-value string to the integer scale used by upstream
/// `msg_q_value()`. Invalid or absent values yield the default 500.
pub fn msg_q_value(q: Option<&[u8]>) -> u32 {
    let Some(mut q) = q else { return 500 };
    if !matches!(q.first(), Some(b'0' | b'.' | b'1')) {
        return 500;
    }
    while q.first() == Some(&b'0') {
        q = &q[1..];
    }
    if q.first().is_some_and(|b| (b'1'..=b'9').contains(b)) {
        return 1000;
    }
    if q.is_empty() {
        return 0;
    }
    if q[0] != b'.' {
        return 500;
    }

    let digit = |index: usize| q.get(index).copied().filter(u8::is_ascii_digit);
    let mut value = 0u32;
    if let Some(d1) = digit(1) {
        value = u32::from(d1 - b'0') * 100;
        if let Some(d2) = digit(2) {
            value += u32::from(d2 - b'0') * 10;
            if let Some(d3) = digit(3) {
                value += u32::from(d3 - b'0');
                match q.get(4).copied() {
                    Some(b'6'..=b'9') => value += 1,
                    Some(b'5') => value += value & 1,
                    _ => {}
                }
            }
        }
    }
    value
}

/// One media-range entry in an `Accept` header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptEntry {
    /// Canonical media range in `type/subtype` form.
    pub media_type: MsgParam,
    /// Type before the slash.
    pub main_type: MsgParam,
    /// Subtype after the slash.
    pub subtype: MsgParam,
    /// Accept parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to the last `q` parameter value, as in upstream.
    pub q: Option<MsgParam>,
}

/// Parsed `Accept` header. An empty value is represented by an empty list,
/// matching upstream's special acceptance of empty `Accept` headers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Accept {
    /// Media-range entries in wire order.
    pub entries: Vec<AcceptEntry>,
}

/// One token entry in an accept-any list (`Accept-Encoding`,
/// `Accept-Language`, or `Accept-Charset`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcceptAnyEntry {
    /// Token value.
    pub token: MsgParam,
    /// Accept parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to the last `q` parameter value, as in upstream.
    pub q: Option<MsgParam>,
}

fn skip_list_ws(input: &[u8], pos: usize) -> usize {
    // Comma-list separators use LWS rather than merely horizontal
    // whitespace, so direct callers can pass still-folded header fragments.
    pos + span_lws(&input[pos.min(input.len())..])
}

fn parse_accept(input: &[u8]) -> Result<Vec<AcceptEntry>> {
    let input = c_prefix(input);
    let mut pos = skip_list_ws(input, 0);
    let mut entries = Vec::new();

    loop {
        while byte_at(input, pos) == b',' {
            pos += 1;
            pos = skip_list_ws(input, pos);
        }
        if pos >= input.len() {
            break;
        }

        let (media_type, media_len) = msg_mediatype_d_truncated(&input[pos..])?;
        pos += media_len;
        let mut params = Vec::new();
        if byte_at(input, pos) == b';' {
            let (parsed, params_len) = msg_params_d_truncated(&input[pos..])?;
            params = parsed;
            pos += params_len;
        }
        if pos < input.len() && input[pos] != b',' {
            return Err(MsgError::InvalidMediaType);
        }
        let (main_type, subtype) = split_media_type(&media_type);
        entries.push(AcceptEntry {
            main_type: MsgParam::from_slice(main_type),
            subtype: MsgParam::from_slice(subtype),
            media_type,
            q: q_value(&params),
            params,
        });

        if pos >= input.len() {
            break;
        }
        pos += 1;
        pos = skip_list_ws(input, pos);
    }

    Ok(entries)
}

impl Accept {
    /// Parses a complete `Accept` header body.
    pub fn parse(input: &[u8]) -> Result<Self> {
        Ok(Self {
            entries: parse_accept(input)?,
        })
    }

    /// Encodes entries as a comma-space-separated list.
    pub fn encode(&self) -> Vec<u8> {
        let items = self
            .entries
            .iter()
            .map(|entry| {
                let mut item = entry.media_type.clone();
                item.extend_from_slice(&msg_params_e(&entry.params));
                item
            })
            .collect::<Vec<_>>();
        encode_comma_items(&items, false)
    }
}

fn parse_accept_any(input: &[u8]) -> Result<Vec<AcceptAnyEntry>> {
    let input = c_prefix(input);
    let mut pos = skip_list_ws(input, 0);
    let mut entries = Vec::new();

    while byte_at(input, pos) == b',' {
        pos += 1;
        pos = skip_list_ws(input, pos);
    }

    if pos >= input.len() {
        return Err(MsgError::InvalidToken);
    }

    loop {
        if pos >= input.len() {
            break;
        }
        let (token, token_len) = msg_token_d(&input[pos..])?;
        pos += token_len;
        let mut params = Vec::new();
        if byte_at(input, pos) == b';' {
            let (parsed, params_len) = msg_params_d_truncated(&input[pos..])?;
            params = parsed;
            pos += params_len;
        }
        if pos < input.len() && input[pos] != b',' {
            return Err(MsgError::InvalidToken);
        }
        entries.push(AcceptAnyEntry {
            token: MsgParam::from_slice(token),
            q: q_value(&params),
            params,
        });
        if pos >= input.len() {
            break;
        }
        pos += 1;
        pos = skip_list_ws(input, pos);
        while byte_at(input, pos) == b',' {
            pos += 1;
            pos = skip_list_ws(input, pos);
        }
    }

    Ok(entries)
}

macro_rules! accept_any_header {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            /// Entries in wire order.
            pub entries: Vec<AcceptAnyEntry>,
        }

        impl $name {
            /// Parses a complete header body.
            pub fn parse(input: &[u8]) -> Result<Self> {
                Ok(Self {
                    entries: parse_accept_any(input)?,
                })
            }

            /// Encodes entries as a comma-space-separated list.
            pub fn encode(&self) -> Vec<u8> {
                let items = self
                    .entries
                    .iter()
                    .map(|entry| {
                        let mut item = entry.token.clone();
                        item.extend_from_slice(&msg_params_e(&entry.params));
                        item
                    })
                    .collect::<Vec<_>>();
                encode_comma_items(&items, false)
            }
        }
    };
}

accept_any_header!(AcceptEncoding, "Parsed `Accept-Encoding` header.");
accept_any_header!(AcceptLanguage, "Parsed `Accept-Language` header.");
accept_any_header!(AcceptCharset, "Parsed `Accept-Charset` header.");

/// One entry in a `Warning` header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WarningValue {
    /// Numeric warning code. Encoded with at least three decimal digits.
    pub code: u32,
    /// Warning agent host or pseudonym. Bracketed host literals retain brackets.
    pub host: MsgParam,
    /// Optional warning agent port in decimal ASCII.
    pub port: Option<MsgParam>,
    /// Unquoted warning text.
    pub text: MsgParam,
}

/// Parsed comma-separated `Warning` header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Warning {
    /// Warning entries in wire order.
    pub entries: Vec<WarningValue>,
}

fn skip_horizontal_ws(input: &[u8], pos: usize) -> usize {
    pos + span_lws(&input[pos.min(input.len())..])
}

impl Warning {
    /// Parses a complete `Warning` header body, including upstream's
    /// tolerance for empty comma-separated entries.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = c_prefix(input);
        let mut pos = skip_horizontal_ws(input, 0);
        let mut entries = Vec::new();

        loop {
            while byte_at(input, pos) == b',' {
                pos += 1;
                pos = skip_horizontal_ws(input, pos);
            }
            if pos >= input.len() {
                break;
            }
            if !byte_at(input, pos).is_ascii_digit() {
                return Err(MsgError::InvalidNumber);
            }

            let mut code = 0u32;
            while byte_at(input, pos).is_ascii_digit() {
                code = code
                    .saturating_mul(10)
                    .saturating_add(u32::from(input[pos] - b'0'));
                pos += 1;
            }
            pos = skip_horizontal_ws(input, pos);

            let (host, port, host_len) = msg_hostport_d(&input[pos..])?;
            pos += host_len;

            let (quoted, quoted_len) = msg_quoted_d(&input[pos..])?;
            pos += quoted_len;
            let (text, _) = msg_unquote(quoted)?;
            entries.push(WarningValue {
                code,
                host,
                port,
                text: MsgParam::from_slice(&text),
            });

            if pos >= input.len() {
                break;
            }
            if input[pos] != b',' {
                return Err(MsgError::InvalidHeader);
            }
            pos += 1;
            pos = skip_horizontal_ws(input, pos);
        }

        if entries.is_empty() {
            return Err(MsgError::InvalidHeader);
        }
        Ok(Self { entries })
    }

    /// Encodes entries as a comma-space-separated warning-value list.
    pub fn encode(&self) -> Vec<u8> {
        let items = self
            .entries
            .iter()
            .map(|entry| {
                let mut item = format!("{:03} ", entry.code).into_bytes();
                item.extend_from_slice(&entry.host);
                if let Some(port) = &entry.port {
                    item.push(b':');
                    item.extend_from_slice(port);
                }
                item.push(b' ');
                item.extend_from_slice(&msg_quote(&entry.text));
                item
            })
            .collect::<Vec<_>>();
        encode_comma_items(&items, false)
    }
}

/// One MIME multipart body part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultipartPart {
    /// Part headers, in wire order.
    pub headers: Vec<RawHeader>,
    /// Part payload, excluding the newline that introduces the following
    /// boundary delimiter.
    pub body: Bytes,
}

impl MultipartPart {
    /// Parses the part's first `Content-Type` header, if present.
    pub fn content_type(&self) -> Result<Option<ContentType>> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(b"Content-Type"))
            .map(|header| ContentType::parse(&header.value))
            .transpose()
    }

    /// Parses this part's body as a nested multipart entity when its
    /// content type is `multipart/*`. Boundary inference is used when the
    /// content type has no explicit boundary parameter, as in upstream.
    pub fn nested_multipart(&self) -> Result<Option<Multipart>> {
        let Some(content_type) = self.content_type()? else {
            return Ok(None);
        };
        if !is_multipart_media_type(&content_type.media_type) {
            return Ok(None);
        }
        let boundary = content_type.boundary();
        Multipart::parse(&self.body, boundary.as_deref()).map(Some)
    }

    /// Parses a nested multipart entity with compact-header expansion.
    pub fn nested_multipart_with_expander(
        &self,
        expander: Option<&crate::message::CompactHeaderExpander>,
    ) -> Result<Option<Multipart>> {
        let Some(content_type) = self.content_type()? else {
            return Ok(None);
        };
        if !is_multipart_media_type(&content_type.media_type) {
            return Ok(None);
        }
        let boundary = content_type.boundary();
        Multipart::parse_with_header_expander(&self.body, boundary.as_deref(), expander).map(Some)
    }
}

/// Parsed MIME multipart body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Multipart {
    /// Boundary text without the leading `--` delimiter prefix.
    pub boundary: Vec<u8>,
    /// Bytes before the first boundary delimiter.
    pub preamble: Bytes,
    /// Multipart body parts.
    pub parts: Vec<MultipartPart>,
    /// Bytes after the closing delimiter line.
    pub epilogue: Bytes,
}

impl Multipart {
    /// Creates an empty multipart value with a random 21-character boundary
    /// generated using Sofia's random-token alphabet, matching the boundary
    /// length selected by upstream `msg_multipart_complete()`.
    pub fn new() -> Self {
        Self {
            boundary: msg_random_token(21),
            preamble: Bytes::new(),
            parts: Vec::new(),
            epilogue: Bytes::new(),
        }
    }

    /// Appends a body part.
    pub fn add_part(&mut self, headers: Vec<RawHeader>, body: impl Into<Bytes>) {
        self.parts.push(MultipartPart {
            headers,
            body: body.into(),
        });
    }

    /// Parses a multipart body, using an explicit boundary when supplied and
    /// otherwise inferring a boundary-looking delimiter as upstream does.
    pub fn parse(body: impl AsRef<[u8]>, boundary: Option<&[u8]>) -> Result<Self> {
        Self::parse_with_header_expander(body, boundary, None)
    }

    /// Parses a multipart body with a compact-header expansion hook applied
    /// to part headers.
    pub fn parse_with_header_expander(
        body: impl AsRef<[u8]>,
        boundary: Option<&[u8]>,
        expander: Option<&crate::message::CompactHeaderExpander>,
    ) -> Result<Self> {
        let body = Bytes::copy_from_slice(body.as_ref());
        let boundary = match boundary {
            Some(boundary) => boundary.to_vec(),
            None => infer_boundary(&body).ok_or(MsgError::InvalidMultipart)?,
        };
        parse_multipart_with_boundary(&body, &boundary, expander)
    }

    /// Parses a multipart body using the `boundary` parameter of a parsed
    /// content type. If the parameter is absent, boundary inference is used,
    /// matching upstream's boundary-less compatibility behavior.
    pub fn parse_with_content_type(
        body: impl AsRef<[u8]>,
        content_type: Option<&ContentType>,
    ) -> Result<Self> {
        let boundary = content_type.and_then(ContentType::boundary);
        Self::parse(body, boundary.as_deref())
    }

    /// Serializes the multipart body. The first delimiter is emitted without
    /// a leading CRLF and subsequent delimiters with a leading CRLF, matching
    /// upstream `msg_multipart_prepare()` serialization.
    pub fn encode(&self) -> BytesMut {
        let mut out = BytesMut::new();
        out.extend_from_slice(&self.preamble);
        for (index, part) in self.parts.iter().enumerate() {
            if index > 0 || !self.preamble.is_empty() {
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"--");
            out.extend_from_slice(&self.boundary);
            out.extend_from_slice(b"\r\n");
            for header in &part.headers {
                header.encode_into(&mut out);
            }
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(&part.body);
        }
        if !self.parts.is_empty() {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"--");
        out.extend_from_slice(&self.boundary);
        out.extend_from_slice(b"--\r\n");
        out.extend_from_slice(&self.epilogue);
        out
    }
}

impl Default for Multipart {
    fn default() -> Self {
        Self::new()
    }
}

fn valid_boundary_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'\''
                | b'('
                | b')'
                | b'+'
                | b'_'
                | b','
                | b'-'
                | b'.'
                | b'/'
                | b':'
                | b'='
                | b'?'
                | b' '
        )
}

fn infer_boundary(data: &[u8]) -> Option<Vec<u8>> {
    for pos in 0..data.len().saturating_sub(1) {
        if pos != 0 && data[pos - 1] != b'\n' {
            continue;
        }
        if data[pos] != b'-' || data.get(pos + 1) != Some(&b'-') {
            continue;
        }
        let mut end = pos + 2;
        while end < data.len() && valid_boundary_byte(data[end]) {
            end += 1;
        }
        let mut trimmed_end = end;
        while trimmed_end > pos + 2 && matches!(data[trimmed_end - 1], b' ' | b'\t') {
            trimmed_end -= 1;
        }
        if trimmed_end == pos + 2 {
            continue;
        }
        if byte_at(data, end) == b'\n'
            || (byte_at(data, end) == b'\r' && byte_at(data, end + 1) == b'\n')
        {
            return Some(data[pos + 2..trimmed_end].to_vec());
        }
    }
    None
}

fn delimiter_marker(boundary: &[u8]) -> Vec<u8> {
    let mut marker = Vec::with_capacity(boundary.len() + 2);
    marker.extend_from_slice(b"--");
    marker.extend_from_slice(boundary);
    marker
}

fn line_ending_len(data: &[u8], pos: usize) -> usize {
    match byte_at(data, pos) {
        b'\r' if byte_at(data, pos + 1) == b'\n' => 2,
        // Upstream consumes CR and LF independently in multipart delimiter
        // lines, so a lone CR is also a delimiter-line ending there.
        b'\r' | b'\n' => 1,
        _ => 0,
    }
}

/// Finds a delimiter marker. Returns `(delimiter_start, marker_start,
/// after_marker)`. `delimiter_start` includes the CRLF/LF delimiter prefix
/// except for a delimiter at the very beginning of the body.
fn find_delimiter(data: &[u8], marker: &[u8], from: usize) -> Option<(usize, usize, usize)> {
    if marker.is_empty() || data.len() < marker.len() {
        return None;
    }
    let mut search = from;
    while search + marker.len() <= data.len() {
        let relative = data[search..]
            .windows(marker.len())
            .position(|window| window == marker)?;
        let marker_start = search + relative;
        let delimiter_start = if marker_start == 0 {
            0
        } else if data[marker_start - 1] == b'\n' {
            if marker_start >= 2 && data[marker_start - 2] == b'\r' {
                marker_start - 2
            } else {
                marker_start - 1
            }
        } else {
            search = marker_start + 1;
            continue;
        };
        let after_marker = marker_start + marker.len();
        return Some((delimiter_start, marker_start, after_marker));
    }
    None
}

fn parse_delimiter_line(
    data: &[u8],
    marker_start: usize,
    after_marker: usize,
) -> Option<(bool, usize)> {
    let mut pos = after_marker;
    let close = byte_at(data, pos) == b'-' && byte_at(data, pos + 1) == b'-';
    if close {
        pos += 2;
    }
    while matches!(byte_at(data, pos), b' ' | b'\t') {
        pos += 1;
    }
    let ending = line_ending_len(data, pos);
    if ending == 0 {
        // The closing delimiter may end exactly at end-of-body. Upstream
        // includes any remaining bytes after it in the close-delimiter
        // fragment (the epilogue), but does not require a final newline.
        if close && pos == data.len() {
            return Some((true, pos));
        }
        let _ = marker_start;
        return None;
    }
    Some((close, pos + ending))
}

fn parse_multipart_with_boundary(
    body: &[u8],
    boundary: &[u8],
    expander: Option<&crate::message::CompactHeaderExpander>,
) -> Result<Multipart> {
    if boundary.is_empty() {
        return Err(MsgError::InvalidMultipart);
    }
    let marker = delimiter_marker(boundary);
    let Some((first_start, first_marker_start, first_after_marker)) =
        find_delimiter(body, &marker, 0)
    else {
        return Err(MsgError::InvalidMultipart);
    };
    let Some((first_close, mut pos)) =
        parse_delimiter_line(body, first_marker_start, first_after_marker)
    else {
        return Err(MsgError::InvalidMultipart);
    };
    if first_close {
        // Upstream multipart parsing requires at least one body part before
        // the close delimiter.
        return Err(MsgError::InvalidMultipart);
    }

    let preamble = Bytes::copy_from_slice(&body[..first_start]);
    let mut parts = Vec::new();

    loop {
        // Upstream NUL-terminates each body-part at its following delimiter
        // before extracting headers. Do the same with a slice: header parsing
        // must never look beyond the delimiter into the next part.
        let Some((delimiter_start, marker_start, after_marker)) =
            find_delimiter(body, &marker, pos)
        else {
            return Err(MsgError::InvalidMultipart);
        };
        let Some((close, after_line)) = parse_delimiter_line(body, marker_start, after_marker)
        else {
            return Err(MsgError::InvalidMultipart);
        };

        // A delimiter at the current position cannot reuse the previous
        // delimiter line's ending as its delimiter prefix: that would make
        // the part end before it starts. Upstream avoids this because its
        // search includes the newline after the current position; reject the
        // malformed adjacent-delimiter body explicitly.
        if delimiter_start < pos {
            return Err(MsgError::InvalidMultipart);
        }
        let part_slice = &body[pos..delimiter_start];
        let (headers, headers_end, _) =
            message::parse_headers_at(part_slice, 0, true, expander, None)?
                .ok_or(MsgError::InvalidMultipart)?;

        parts.push(MultipartPart {
            headers,
            body: Bytes::copy_from_slice(&part_slice[headers_end..]),
        });

        if close {
            return Ok(Multipart {
                boundary: boundary.to_vec(),
                preamble,
                parts,
                epilogue: Bytes::copy_from_slice(&body[after_line..]),
            });
        }
        pos = after_line;
    }
}

/// Expands the three MIME-related compact header names used by SIP.
///
/// This is useful as the compact-expansion hook when parsing multipart
/// bodies in SIP messages: `c` -> `Content-Type`, `e` ->
/// `Content-Encoding`, and `l` -> `Content-Length`.
pub fn mime_compact_header_name(name: &[u8]) -> Option<Vec<u8>> {
    // Sofia's one-letter compact-name table is indexed after ASCII case
    // folding, so uppercase compact names are recognized as well.
    if name.eq_ignore_ascii_case(b"c") {
        Some(b"Content-Type".to_vec())
    } else if name.eq_ignore_ascii_case(b"e") {
        Some(b"Content-Encoding".to_vec())
    } else if name.eq_ignore_ascii_case(b"l") {
        Some(b"Content-Length".to_vec())
    } else {
        None
    }
}

/// Returns whether the media type starts with the `multipart/` type prefix.
pub fn is_multipart_media_type(media_type: &[u8]) -> bool {
    ascii_case_prefix_eq_bytes(media_type, b"multipart/")
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_BODY: &str = "--LaGqGt4BI6Ho  \r\n\r\npart 1\r\n\r\n--LaGqGt4BI6Ho\r\nContent-Type: text/plain;charset=iso-8859-1\r\nContent-ID: <part2@example.com>\r\nContent-Transfer-Encoding: quoted-unreadable\r\n\r\npart 2\r\n--LaGqGt4BI6Ho\r\nContent-Type: text/html\r\nContent-ID: <part3@example.com>\r\n\r\n<html><body>part 3</body></html>\r\n\r\n--LaGqGt4BI6Ho\r\nc: text/html\r\nl: 9\r\ne: identity\r\n\r\n<html/>\r\n\r\n--LaGqGt4BI6Ho--\r\n";

    #[test]
    fn content_type_parse_and_encode() {
        let ct = ContentType::parse(b"text / plain ; charset = \"utf-8\" ").unwrap();
        assert_eq!(ct.media_type.as_slice(), b"text/plain");
        assert_eq!(ct.main_type.as_slice(), b"text");
        assert_eq!(ct.subtype.as_slice(), b"plain");
        assert_eq!(ct.params, vec![MsgParam::from_slice(b"charset=\"utf-8\"")]);
        assert_eq!(ct.encode(), b"text/plain;charset=\"utf-8\"");
    }

    #[test]
    fn content_disposition_handling_shortcuts() {
        let cd = ContentDisposition::parse(b"session; handling=required").unwrap();
        assert!(cd.required);
        assert!(!cd.optional);
        assert_eq!(cd.handling.as_deref(), Some(&b"required"[..]));
    }

    #[test]
    fn accept_parsing() {
        let accept = Accept::parse(b"text/html, application / json;q=0.8, */*;q=0.1").unwrap();
        assert_eq!(accept.entries.len(), 3);
        assert_eq!(accept.entries[1].media_type.as_slice(), b"application/json");
        assert_eq!(accept.entries[1].q.as_deref(), Some(&b"0.8"[..]));
        assert!(Accept::parse(b"").unwrap().entries.is_empty());
    }

    #[test]
    fn accept_any_parsing() {
        let encoding = AcceptEncoding::parse(b"gzip, br;q=0.5,").unwrap();
        assert_eq!(encoding.entries.len(), 2);
        assert_eq!(encoding.entries[1].q.as_deref(), Some(&b"0.5"[..]));
        assert!(AcceptEncoding::parse(b"").is_err());
    }

    #[test]
    fn parses_upstream_multipart_vector() {
        let mp = Multipart::parse(TEST_BODY.as_bytes(), Some(b"LaGqGt4BI6Ho")).unwrap();
        assert_eq!(mp.parts.len(), 4);
        assert_eq!(mp.parts[0].body.as_ref(), b"part 1\r\n");
        assert_eq!(mp.parts[1].body.as_ref(), b"part 2");
        assert_eq!(
            mp.parts[2].body.as_ref(),
            b"<html><body>part 3</body></html>\r\n"
        );
        assert_eq!(mp.parts[3].body.as_ref(), b"<html/>\r\n");
        assert!(mp.epilogue.is_empty());
    }

    #[test]
    fn infers_multipart_boundary() {
        let mp = Multipart::parse(TEST_BODY.as_bytes(), None).unwrap();
        assert_eq!(mp.boundary, b"LaGqGt4BI6Ho");
        assert_eq!(mp.parts.len(), 4);
    }

    #[test]
    fn multipart_round_trip_has_expected_shape() {
        let mp = Multipart::parse(TEST_BODY.as_bytes(), Some(b"LaGqGt4BI6Ho")).unwrap();
        let encoded = mp.encode();
        let reparsed = Multipart::parse(encoded.as_ref(), Some(b"LaGqGt4BI6Ho")).unwrap();
        assert_eq!(reparsed.parts.len(), mp.parts.len());
        assert_eq!(reparsed.parts[0].body, mp.parts[0].body);
        assert!(encoded.as_ref().ends_with(b"\r\n--LaGqGt4BI6Ho--\r\n"));
    }

    #[test]
    fn multipart_rejects_missing_close() {
        assert!(Multipart::parse(b"--abc\r\n\r\nx\r\n--abc\r\n\r\ny", Some(b"abc")).is_err());
    }
}
