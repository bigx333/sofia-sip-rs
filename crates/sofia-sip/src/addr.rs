//! SIP name-addr/addr-spec, Contact, and Via types.

use sofia_bnf::{is_lws, span_token, span_token_lws};
use sofia_msg::{msg_comment_d, msg_hostport_d, msg_quoted_d, MsgParam};
use sofia_url::{Url, UrlScheme};

use crate::error::{Result, SipError};
use crate::syntax::{
    byte_at, encode_list, encode_params, param_vec, parse_comma_list, parse_params, require_end,
    skip_lws,
};

fn utf8<'a>(input: &'a [u8], context: &'static str) -> Result<&'a str> {
    std::str::from_utf8(input).map_err(|_| SipError::InvalidUtf8 { context })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NameAddrOptions {
    pub allow_params: bool,
    pub allow_comment: bool,
}

/// Common parsed representation of SIP `name-addr / addr-spec` plus header
/// parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameAddr {
    /// Display name exactly as written. Quoted display names retain their
    /// quotes, matching upstream. An explicitly empty display before `<...>`
    /// is `Some("")`; an addr-spec without a display is `None`.
    pub display: Option<Vec<u8>>,
    /// Address URL.
    pub url: Url,
    /// Header parameters following the address.
    pub params: Vec<MsgParam>,
    /// Deprecated trailing comment. Contact and Via parsers accept comments
    /// but, like upstream, do not serialize them.
    pub comment: Option<Vec<u8>>,
}

impl NameAddr {
    /// Parses a complete addr-spec/name-addr production with parameters.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (addr, pos) = parse_name_addr_at(
            input,
            0,
            NameAddrOptions {
                allow_params: true,
                allow_comment: true,
            },
        )?;
        require_end(input, pos)?;
        Ok(addr)
    }

    /// Encodes the address, inserting angle brackets when needed to preserve
    /// unambiguous wire syntax.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_name_addr(self, false, false)
    }

    /// Encodes using upstream compact whitespace rules.
    #[must_use]
    pub fn encode_compact(&self) -> Vec<u8> {
        encode_name_addr(self, false, true)
    }

    /// Encodes the address with angle brackets forced, as Route-like headers do.
    #[must_use]
    pub fn encode_forced_brackets(&self) -> Vec<u8> {
        encode_name_addr(self, true, false)
    }

    /// Encodes with forced brackets and compact whitespace.
    #[must_use]
    pub fn encode_forced_brackets_compact(&self) -> Vec<u8> {
        encode_name_addr(self, true, true)
    }

    /// Returns the display name as UTF-8 when valid.
    pub fn display_str(&self) -> Result<Option<&str>> {
        self.display
            .as_deref()
            .map(|display| utf8(display, "display name"))
            .transpose()
    }
}

fn trim_trailing_lws(mut bytes: &[u8]) -> &[u8] {
    while bytes.last().is_some_and(|byte| is_lws(*byte)) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn parse_url_slice(bytes: &[u8]) -> Result<Url> {
    let text = utf8(bytes, "URL")?;
    Ok(Url::parse(text)?)
}

pub(crate) fn parse_name_addr_at(
    input: &[u8],
    mut pos: usize,
    options: NameAddrOptions,
) -> Result<(NameAddr, usize)> {
    pos = skip_lws(input, pos);
    let start = pos;
    let mut display = None;
    let mut bracketed = false;
    let url_bytes;

    if byte_at(input, pos) == b'"' {
        let (quoted, consumed) = msg_quoted_d(&input[pos..]).map_err(SipError::Message)?;
        if byte_at(input, pos + consumed) != b'<' {
            return Err(SipError::InvalidToken);
        }
        display = Some(quoted.to_vec());
        pos += consumed;
    } else {
        let display_len = span_token_lws(&input[pos.min(input.len())..]);
        if byte_at(input, pos + display_len) == b'<' {
            display = Some(trim_trailing_lws(&input[pos..pos + display_len]).to_vec());
            pos += display_len;
        }
    }

    if byte_at(input, pos) == b'<' {
        bracketed = true;
        if display.is_none() {
            display = Some(Vec::new());
        }
        pos += 1;
        let url_start = pos;
        while pos < input.len() && input[pos] != b'>' {
            pos += 1;
        }
        if pos >= input.len() {
            return Err(SipError::InvalidToken);
        }
        url_bytes = &input[url_start..pos];
        pos += 1;
        pos = skip_lws(input, pos);
    } else {
        let url_start = pos;
        while pos < input.len() {
            match input[pos] {
                b' ' | b'\t' | b'\r' | b'\n' | b',' => break,
                b';' | b'?' if options.allow_params => break,
                _ => pos += 1,
            }
        }
        if pos == url_start {
            return Err(SipError::InvalidToken);
        }
        url_bytes = &input[url_start..pos];
        pos = skip_lws(input, pos);
    }

    if url_bytes.is_empty() {
        return Err(SipError::InvalidToken);
    }
    let url = parse_url_slice(url_bytes)?;
    let _ = start;

    let mut params = Vec::new();
    if options.allow_params && byte_at(input, pos) == b';' {
        let (parsed, next) = parse_params(input, pos)?;
        params = parsed;
        pos = next;
    }

    let mut comment = None;
    if options.allow_comment && byte_at(input, pos) == b'(' {
        let (parsed, consumed) = msg_comment_d(&input[pos..]).map_err(SipError::Message)?;
        comment = Some(parsed);
        pos += consumed;
    }

    Ok((
        NameAddr {
            display,
            url,
            params,
            comment,
        },
        skip_lws(input, pos),
    ))
    .map(|(addr, pos)| {
        debug_assert!(bracketed || addr.display.is_none());
        (addr, pos)
    })
}

fn user_requires_brackets(url: &Url) -> bool {
    url.user
        .as_deref()
        .is_some_and(|user| user.bytes().any(|byte| matches!(byte, b';' | b',' | b'?')))
        || url
            .password
            .as_deref()
            .is_some_and(|password| password.bytes().any(|byte| byte == b','))
}

pub(crate) fn encode_name_addr(addr: &NameAddr, force_brackets: bool, compact: bool) -> Vec<u8> {
    let brackets = force_brackets
        || addr.display.is_some()
        || addr.url.params.is_some()
        || addr.url.headers.is_some()
        || user_requires_brackets(&addr.url);

    let mut out = Vec::new();
    if let Some(display) = &addr.display {
        if !display.is_empty() {
            out.extend_from_slice(display);
            if !compact {
                out.push(b' ');
            }
        }
    }
    if brackets {
        out.push(b'<');
    }
    out.extend_from_slice(addr.url.to_string().as_bytes());
    if brackets {
        out.push(b'>');
    }
    out.extend_from_slice(&encode_params(&addr.params));
    if let Some(comment) = &addr.comment {
        if !compact {
            out.push(b' ');
        }
        out.push(b'(');
        out.extend_from_slice(comment);
        out.push(b')');
    }
    out
}

/// SIP From/To/Reply-To address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addr {
    /// Display name exactly as written.
    pub display: Option<Vec<u8>>,
    /// Address URL.
    pub url: Url,
    /// Header parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to the first `tag` parameter.
    pub tag: Option<Vec<u8>>,
}

impl std::convert::From<NameAddr> for Addr {
    fn from(addr: NameAddr) -> Self {
        let tag = param_vec(&addr.params, b"tag");
        Self {
            display: addr.display,
            url: addr.url,
            params: addr.params,
            tag,
        }
    }
}

impl Addr {
    /// Parses a complete From/To-style address header value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        NameAddr::parse(input).map(Self::from)
    }

    /// Encodes the address header value.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with_compact(false)
    }

    /// Encodes using compact whitespace rules.
    #[must_use]
    pub fn encode_compact(&self) -> Vec<u8> {
        self.encode_with_compact(true)
    }

    fn encode_with_compact(&self, compact: bool) -> Vec<u8> {
        encode_name_addr(
            &NameAddr {
                display: self.display.clone(),
                url: self.url.clone(),
                params: self.params.clone(),
                comment: None,
            },
            false,
            compact,
        )
    }
}

/// `From` header value.
pub type From = Addr;
/// `To` header value.
pub type To = Addr;
/// `Reply-To` header value.
pub type ReplyTo = Addr;

/// SIP Contact value. A wildcard contact is represented by a URL whose scheme
/// is [`UrlScheme::Any`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    /// Display name exactly as written.
    pub display: Option<Vec<u8>>,
    /// Contact URL.
    pub url: Url,
    /// Header parameters.
    pub params: Vec<MsgParam>,
    /// Accepted deprecated comment. It is never serialized, as in upstream.
    pub comment: Option<Vec<u8>>,
    /// Shortcut to the `q` parameter.
    pub q: Option<Vec<u8>>,
    /// Shortcut to the `expires` parameter.
    pub expires: Option<Vec<u8>>,
}

impl Contact {
    /// Parses a comma-separated Contact header value.
    pub fn parse_list(input: &[u8]) -> Result<Vec<Self>> {
        parse_comma_list(input, |input, pos| {
            let (addr, next) = parse_name_addr_at(
                input,
                pos,
                NameAddrOptions {
                    allow_params: true,
                    allow_comment: true,
                },
            )?;
            Ok((Self::from(addr), next))
        })
    }

    /// Encodes one Contact value.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with_compact(false)
    }

    /// Encodes one Contact using compact whitespace rules.
    #[must_use]
    pub fn encode_compact(&self) -> Vec<u8> {
        self.encode_with_compact(true)
    }

    fn encode_with_compact(&self, compact: bool) -> Vec<u8> {
        encode_name_addr(
            &NameAddr {
                display: self.display.clone(),
                url: self.url.clone(),
                params: self.params.clone(),
                comment: None,
            },
            false,
            compact,
        )
    }

    /// Encodes a complete comma-separated Contact header value.
    #[must_use]
    pub fn encode_list(items: &[Self]) -> Vec<u8> {
        encode_list(items, Self::encode)
    }

    /// Returns true for the wildcard contact `*`.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.url.scheme == UrlScheme::Any
    }
}

impl std::convert::From<NameAddr> for Contact {
    fn from(addr: NameAddr) -> Self {
        let q = param_vec(&addr.params, b"q");
        let expires = param_vec(&addr.params, b"expires");
        Self {
            display: addr.display,
            url: addr.url,
            params: addr.params,
            comment: addr.comment,
            q,
            expires,
        }
    }
}

/// Route-like name-addr entry (`Route`, `Record-Route`, `Path`,
/// `Service-Route`). Route encoders force angle brackets, matching upstream.
pub type RouteEntry = NameAddr;

/// Parses a comma-separated route-like header value.
pub(crate) fn parse_route_entries(input: &[u8]) -> Result<Vec<RouteEntry>> {
    parse_comma_list(input, |input, pos| {
        parse_name_addr_at(
            input,
            pos,
            NameAddrOptions {
                allow_params: true,
                allow_comment: false,
            },
        )
    })
}

/// Encodes a comma-separated route-like header value with forced brackets.
pub(crate) fn encode_route_entries(items: &[RouteEntry]) -> Vec<u8> {
    encode_list(items, |entry| entry.encode_forced_brackets())
}

pub(crate) fn encode_route_entries_compact(items: &[RouteEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, entry) in items.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(&entry.encode_forced_brackets_compact());
    }
    out
}

/// SIP Via entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Via {
    /// Transport protocol, canonicalized for the well-known SIP transports.
    pub protocol: Vec<u8>,
    /// Sent-by host. Bracketed IPv6 references retain their brackets.
    pub host: Vec<u8>,
    /// Optional sent-by port as written.
    pub port: Option<Vec<u8>>,
    /// Via parameters.
    pub params: Vec<MsgParam>,
    /// Accepted deprecated comment. It is never serialized, as in upstream.
    pub comment: Option<Vec<u8>>,
    /// Shortcut to `ttl`.
    pub ttl: Option<Vec<u8>>,
    /// Shortcut to `maddr`.
    pub maddr: Option<Vec<u8>>,
    /// Shortcut to `received`.
    pub received: Option<Vec<u8>>,
    /// Shortcut to `branch`.
    pub branch: Option<Vec<u8>>,
    /// Shortcut to `rport`. A valueless rport is represented as `Some(b"")`.
    pub rport: Option<Vec<u8>>,
    /// Shortcut to `comp`.
    pub comp: Option<Vec<u8>>,
    /// Shortcut to `sigcomp-id` (an extension parameter not special-cased by C).
    pub sigcomp_id: Option<Vec<u8>>,
}

fn canonical_transport(compact: &[u8]) -> Vec<u8> {
    const KNOWN: [&[u8]; 6] = [
        b"SIP/2.0/UDP",
        b"SIP/2.0/TCP",
        b"SIP/2.0/SCTP",
        b"SIP/2.0/WS",
        b"SIP/2.0/WSS",
        b"SIP/2.0/TLS",
    ];
    for known in KNOWN {
        if compact.eq_ignore_ascii_case(known) {
            return known.to_vec();
        }
    }
    compact.to_vec()
}

pub(crate) fn parse_transport_prefix(input: &[u8], pos: usize) -> Result<(Vec<u8>, usize)> {
    let mut cursor = pos;
    let first_len = span_token(&input[cursor.min(input.len())..]);
    if first_len == 0 {
        return Err(SipError::InvalidToken);
    }
    let first_end = cursor + first_len;
    cursor = skip_lws(input, first_end);
    if byte_at(input, cursor) != b'/' {
        return Err(SipError::InvalidToken);
    }
    cursor += 1;
    cursor = skip_lws(input, cursor);

    let second_start = cursor;
    let second_len = span_token(&input[cursor.min(input.len())..]);
    if second_len == 0 {
        return Err(SipError::InvalidToken);
    }
    cursor += second_len;
    cursor = skip_lws(input, cursor);
    if byte_at(input, cursor) != b'/' {
        return Err(SipError::InvalidToken);
    }
    cursor += 1;
    cursor = skip_lws(input, cursor);

    let third_start = cursor;
    let third_len = span_token(&input[cursor.min(input.len())..]);
    if third_len == 0 {
        return Err(SipError::InvalidToken);
    }
    cursor += third_len;

    let mut compact = Vec::with_capacity(first_len + second_len + third_len + 2);
    compact.extend_from_slice(&input[pos..first_end]);
    compact.push(b'/');
    compact.extend_from_slice(&input[second_start..second_start + second_len]);
    compact.push(b'/');
    compact.extend_from_slice(&input[third_start..third_start + third_len]);
    Ok((canonical_transport(&compact), skip_lws(input, cursor)))
}

impl Via {
    /// Parses one Via entry prefix.
    pub fn parse_at(input: &[u8], pos: usize) -> Result<(Self, usize)> {
        let (protocol, pos) = parse_transport_prefix(input, pos)?;
        let (host, port, hostport_len) =
            msg_hostport_d(&input[pos.min(input.len())..]).map_err(SipError::Message)?;
        let mut pos = pos + hostport_len;
        let (params, next) = parse_params(input, pos)?;
        pos = next;
        let mut comment = None;
        if byte_at(input, pos) == b'(' {
            let (parsed, consumed) = msg_comment_d(&input[pos..]).map_err(SipError::Message)?;
            comment = Some(parsed);
            pos += consumed;
        }
        pos = skip_lws(input, pos);

        Ok((
            Self {
                protocol,
                host,
                port,
                ttl: param_vec(&params, b"ttl"),
                maddr: param_vec(&params, b"maddr"),
                received: param_vec(&params, b"received"),
                branch: param_vec(&params, b"branch"),
                rport: param_vec(&params, b"rport"),
                comp: param_vec(&params, b"comp"),
                sigcomp_id: param_vec(&params, b"sigcomp-id"),
                params,
                comment,
            },
            pos,
        ))
    }

    /// Parses a comma-separated Via header value.
    pub fn parse_list(input: &[u8]) -> Result<Vec<Self>> {
        parse_comma_list(input, Self::parse_at)
    }

    /// Encodes one Via entry. Deprecated comments are deliberately omitted,
    /// exactly as upstream `sip_via_e()` does.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.protocol.clone();
        out.push(b' ');
        out.extend_from_slice(&self.host);
        if let Some(port) = &self.port {
            out.push(b':');
            out.extend_from_slice(port);
        }
        out.extend_from_slice(&encode_params(&self.params));
        out
    }

    /// Encodes a comma-separated Via header value.
    #[must_use]
    pub fn encode_list(items: &[Self]) -> Vec<u8> {
        encode_list(items, Self::encode)
    }

    /// Returns the effective numeric port following upstream `sip_via_port()`:
    /// `rport` when valued and no multicast address is present, then explicit
    /// port, then 5061 for TLS transports and 5060 otherwise.
    #[must_use]
    pub fn port_number(&self) -> Option<u16> {
        let digits = crate::util::sip_via_port(self);
        let mut value = 0u32;
        for byte in digits {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value
                .saturating_mul(10)
                .saturating_add(u32::from(byte - b'0'));
        }
        u16::try_from(value).ok()
    }

    /// Returns the transport default port (5061 for TLS, otherwise 5060).
    #[must_use]
    pub fn default_port(&self) -> u16 {
        if crate::util::sip_transport_has_tls(&self.protocol) {
            5061
        } else {
            5060
        }
    }
}

pub(crate) fn parse_identity_list(input: &[u8]) -> Result<Vec<NameAddr>> {
    parse_comma_list(input, |input, pos| {
        parse_name_addr_at(input, pos, NameAddrOptions::default())
    })
}

pub(crate) fn encode_identity_list(items: &[NameAddr]) -> Vec<u8> {
    encode_list(items, |entry| encode_name_addr(entry, false, false))
}
