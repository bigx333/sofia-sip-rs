//! Core RFC 3261 SIP header value types.

use sofia_bnf::span_word;
use sofia_msg::{msg_date_d, msg_date_e, msg_delta_d, msg_delta_e, InlineWord, MsgParam};
use sofia_url::Url;

use crate::addr::{parse_name_addr_at, NameAddrOptions};
use crate::error::{Result, SipError};
use crate::method::SipMethod;
use crate::syntax::{
    byte_at, encode_list, encode_params, encode_token_list, param_vec, parse_comma_list,
    parse_delta_prefix, parse_params, parse_u32_prefix, require_end, skip_lws, token_list,
    trim_lws,
};

fn utf8<'a>(input: &'a [u8], context: &'static str) -> Result<&'a str> {
    std::str::from_utf8(input).map_err(|_| SipError::InvalidUtf8 { context })
}

/// `Call-ID` value (`word` or `word@word`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CallId {
    /// Complete call identifier as written, without surrounding whitespace.
    pub id: InlineWord,
}

impl CallId {
    /// Parses a complete Call-ID/heartbeats-style `word[@word]` value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let first = span_word(input);
        if first == 0 {
            return Err(SipError::InvalidToken);
        }
        let mut pos = first;
        if byte_at(input, pos) == b'@' {
            pos += 1;
            let second = span_word(&input[pos.min(input.len())..]);
            if second == 0 {
                return Err(SipError::InvalidToken);
            }
            pos += second;
        }
        if pos != input.len() {
            return Err(SipError::TrailingInput);
        }
        Ok(Self {
            id: InlineWord::from_slice(input),
        })
    }

    /// Encodes the call identifier.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.id.as_slice().to_vec()
    }
}

/// `CSeq` header value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CSeq {
    /// Sequence number.
    pub sequence: u32,
    /// Method token.
    pub method: SipMethod,
}

impl CSeq {
    /// Parses a complete CSeq header value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let mut pos = 0usize;
        let mut sequence = 0u32;
        while byte_at(input, pos).is_ascii_digit() {
            sequence = sequence
                .checked_mul(10)
                .and_then(|value| value.checked_add(u32::from(input[pos] - b'0')))
                .ok_or(SipError::InvalidNumber)?;
            pos += 1;
        }
        if pos == 0 || !sofia_bnf::is_lws(crate::syntax::byte_at(input, pos)) {
            return Err(SipError::InvalidNumber);
        }
        pos = crate::syntax::skip_lws(input, pos);
        if pos >= input.len() {
            return Err(SipError::InvalidNumber);
        }
        let (method, consumed) = SipMethod::parse_prefix(&input[pos..])?;
        let pos = pos + consumed;
        require_end(input, pos)?;
        Ok(Self { sequence, method })
    }

    /// Encodes as `sequence SP method`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        format!("{} {}", self.sequence, self.method).into_bytes()
    }
}

/// `Max-Forwards` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MaxForwards(pub u32);

impl MaxForwards {
    /// Parses a complete Max-Forwards value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let (value, pos) = parse_u32_prefix(input, 0)?;
        require_end(input, pos)?;
        Ok(Self(value))
    }

    /// Encodes decimal ASCII.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        self.0.to_string().into_bytes()
    }
}

/// `Min-Expires` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MinExpires(pub u64);

impl MinExpires {
    /// Parses a complete delta-seconds value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let (value, pos) = parse_delta_prefix(input, 0)?;
        require_end(input, pos)?;
        Ok(Self(value))
    }

    /// Encodes decimal ASCII.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        self.0.to_string().into_bytes()
    }
}

/// SIP `Date` header. Times use Sofia's epoch: seconds since
/// 1900-01-01 00:00:00 GMT, as in `sofia-msg`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    /// Seconds since 1900-01-01 GMT.
    pub time: u64,
}

impl Date {
    /// Parses a SIP date. The complete value must be consumed.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let (time, consumed) = msg_date_d(input).map_err(SipError::Message)?;
        if consumed != input.len() {
            return Err(SipError::TrailingInput);
        }
        Ok(Self { time })
    }

    /// Encodes as an RFC 1123 GMT date.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        msg_date_e(self.time)
    }
}

/// SIP `Expires` value, either absolute date or delta seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Expires {
    /// Absolute date in Sofia epoch seconds, or zero when delta form is used.
    pub date: u64,
    /// Delta seconds when `date` is zero.
    pub delta: u64,
}

impl Expires {
    /// Parses either delta-seconds or an absolute SIP date.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        if byte_at(input, 0).is_ascii_digit() {
            let (delta, consumed) = msg_delta_d(input).map_err(SipError::Message)?;
            if consumed != input.len() {
                return Err(SipError::TrailingInput);
            }
            Ok(Self { date: 0, delta })
        } else {
            let (date, consumed) = msg_date_d(input).map_err(SipError::Message)?;
            if consumed != input.len() {
                return Err(SipError::TrailingInput);
            }
            Ok(Self { date, delta: 0 })
        }
    }

    /// Encodes the date form when nonzero, otherwise delta seconds.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        if self.date != 0 {
            msg_date_e(self.date.wrapping_add(self.delta))
        } else {
            msg_delta_e(self.delta)
        }
    }
}

/// `Retry-After` header value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetryAfter {
    /// Delta seconds.
    pub delta: u64,
    /// Optional comment text without parentheses.
    pub comment: Option<Vec<u8>>,
    /// Retry-after parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to `duration`.
    pub duration: Option<Vec<u8>>,
}

impl RetryAfter {
    /// Parses `delta [comment] *(;param)`, in upstream's accepted order.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let (delta, mut pos) = parse_delta_prefix(input, 0)?;
        let mut comment = None;
        if byte_at(input, pos) == b'(' {
            let (parsed, consumed) =
                sofia_msg::msg_comment_d(&input[pos..]).map_err(SipError::Message)?;
            comment = Some(parsed);
            pos += consumed;
        }
        let (params, next) = parse_params(input, pos)?;
        pos = next;
        require_end(input, pos)?;
        let duration = param_vec(&params, b"duration");
        Ok(Self {
            delta,
            comment,
            params,
            duration,
        })
    }

    /// Encodes in upstream's canonical form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with_compact(false)
    }

    /// Encodes without optional whitespace, as upstream compact form does.
    #[must_use]
    pub fn encode_compact(&self) -> Vec<u8> {
        self.encode_with_compact(true)
    }

    fn encode_with_compact(&self, compact: bool) -> Vec<u8> {
        let mut out = self.delta.to_string().into_bytes();
        if let Some(comment) = &self.comment {
            if !compact {
                out.push(b' ');
            }
            out.push(b'(');
            out.extend_from_slice(comment);
            out.push(b')');
        }
        if !self.params.is_empty() {
            if !compact && self.comment.is_some() {
                out.push(b' ');
            }
            out.extend_from_slice(&encode_params(&self.params));
        }
        out
    }
}

/// `Timestamp` header value. Components remain decimal strings, as upstream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Timestamp {
    /// Timestamp decimal string.
    pub stamp: Vec<u8>,
    /// Optional delay decimal string.
    pub delay: Option<Vec<u8>>,
}

fn scan_decimal(input: &[u8], mut pos: usize) -> Result<usize> {
    let start = pos;
    while byte_at(input, pos).is_ascii_digit() {
        pos += 1;
    }
    if pos == start {
        return Err(SipError::InvalidNumber);
    }
    if byte_at(input, pos) == b'.' {
        pos += 1;
        while byte_at(input, pos).is_ascii_digit() {
            pos += 1;
        }
    }
    Ok(pos)
}

// Upstream requires digits before the decimal point in the timestamp itself,
// but not in the optional delay. Thus `.001` is a valid delay while `.0001`
// is not a valid timestamp.
fn scan_delay_decimal(input: &[u8], mut pos: usize) -> Result<usize> {
    let start = pos;
    while byte_at(input, pos).is_ascii_digit() {
        pos += 1;
    }
    if byte_at(input, pos) == b'.' {
        pos += 1;
        while byte_at(input, pos).is_ascii_digit() {
            pos += 1;
        }
    }
    if pos == start {
        return Err(SipError::InvalidNumber);
    }
    Ok(pos)
}

impl Timestamp {
    /// Parses a complete Timestamp value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let stamp_end = scan_decimal(input, 0)?;
        let stamp = input[..stamp_end].to_vec();
        let mut pos = skip_lws(input, stamp_end);
        let mut delay = None;
        if pos < input.len() {
            let delay_start = pos;
            pos = scan_delay_decimal(input, pos)?;
            delay = Some(input[delay_start..pos].to_vec());
            pos = skip_lws(input, pos);
        }
        require_end(input, pos)?;
        Ok(Self { stamp, delay })
    }

    /// Encodes the timestamp and optional delay separated by one space.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.stamp.clone();
        if let Some(delay) = &self.delay {
            out.push(b' ');
            out.extend_from_slice(delay);
        }
        out
    }
}

/// Trimmed free-text SIP header value used by `Subject`, `Organization`,
/// `Server`, and `User-Agent`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct TextValue(pub MsgParam);

impl TextValue {
    /// Parses by trimming surrounding linear whitespace.
    pub fn parse(input: &[u8]) -> Result<Self> {
        Ok(Self(MsgParam::from_slice(trim_lws(input))))
    }

    /// Encodes the trimmed text.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.0.as_slice().to_vec()
    }

    /// Returns text as UTF-8 when valid.
    pub fn as_str(&self) -> Result<&str> {
        utf8(&self.0, "text header")
    }
}

/// `Subject` header value.
pub type Subject = TextValue;
/// `Organization` header value.
pub type Organization = TextValue;
/// `Server` header value.
pub type Server = TextValue;
/// `User-Agent` header value.
pub type UserAgent = TextValue;

/// `Priority` token.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Priority(pub Vec<u8>);

impl Priority {
    /// Parses a complete token priority.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let len = sofia_bnf::span_token(input);
        if len == 0 || len != input.len() {
            return Err(SipError::InvalidToken);
        }
        Ok(Self(input.to_vec()))
    }

    /// Encodes the priority token.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// Inline storage for token-list items. Feature and method tokens are
/// normally much shorter than this inline capacity.
pub type Token = sofia_msg::InlineToken;

/// Comma-separated token-list headers (`Allow`, `Supported`, `Require`,
/// `Proxy-Require`, `Unsupported`, `Allow-Events`, `In-Reply-To`, and
/// `Request-Disposition` share this representation).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenList {
    /// Items in wire order.
    pub items: Vec<Token>,
}

impl TokenList {
    /// Parses a complete comma-separated token list. Empty lists are accepted,
    /// matching upstream Sofia-SIP.
    pub fn parse(input: &[u8]) -> Result<Self> {
        Ok(Self {
            items: token_list(input)?,
        })
    }

    /// Encodes as comma-space-separated tokens.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_token_list(&self.items)
    }

    /// Case-sensitive membership test, matching SIP method/feature behavior.
    #[must_use]
    pub fn contains(&self, item: &[u8]) -> bool {
        self.items
            .iter()
            .any(|candidate| candidate.as_slice() == item)
    }

    /// Case-insensitive membership test for extension tokens that RFCs define
    /// as case-insensitive.
    #[must_use]
    pub fn contains_ignore_case(&self, item: &[u8]) -> bool {
        self.items
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(item))
    }

    /// Parses items as SIP methods. Unknown methods remain extension values.
    #[must_use]
    pub fn methods(&self) -> Vec<SipMethod> {
        self.items
            .iter()
            .filter_map(|item| std::str::from_utf8(item).ok())
            .map(SipMethod::from_token)
            .collect()
    }
}

/// `Allow` header value.
pub type Allow = TokenList;
/// `Supported` header value.
pub type Supported = TokenList;
/// `Require` header value.
pub type Require = TokenList;
/// `Proxy-Require` header value.
pub type ProxyRequire = TokenList;
/// `Unsupported` header value.
pub type Unsupported = TokenList;
/// `Allow-Events` header value.
pub type AllowEvents = TokenList;
/// `In-Reply-To` header value.
pub type InReplyTo = TokenList;
/// `Request-Disposition` header value.
pub type RequestDisposition = TokenList;

/// Angle-bracketed URI plus parameters used by `Call-Info`, `Error-Info`,
/// and `Alert-Info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfoUri {
    /// Absolute URI.
    pub url: Url,
    /// Parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to `purpose` for Call-Info; `None` for other uses unless present.
    pub purpose: Option<Vec<u8>>,
}

impl InfoUri {
    fn parse_at(input: &[u8], pos: usize) -> Result<(Self, usize)> {
        let (addr, next) = parse_name_addr_at(
            input,
            pos,
            NameAddrOptions {
                allow_params: true,
                allow_comment: false,
            },
        )?;
        let purpose = param_vec(&addr.params, b"purpose");
        Ok((
            Self {
                url: *addr.url,
                params: addr.params,
                purpose,
            },
            next,
        ))
    }

    /// Parses a comma-separated info URI list.
    pub fn parse_list(input: &[u8]) -> Result<Vec<Self>> {
        parse_comma_list(input, Self::parse_at)
    }

    /// Encodes one info URI with forced angle brackets.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"<".to_vec();
        out.extend_from_slice(self.url.to_string().as_bytes());
        out.push(b'>');
        out.extend_from_slice(&encode_params(&self.params));
        out
    }

    /// Encodes a comma-separated list.
    #[must_use]
    pub fn encode_list(items: &[Self]) -> Vec<u8> {
        encode_list(items, Self::encode)
    }
}

/// `Call-Info` entries.
pub type CallInfo = Vec<InfoUri>;
/// `Error-Info` entries.
pub type ErrorInfo = Vec<InfoUri>;
/// `Alert-Info` entries.
pub type AlertInfo = Vec<InfoUri>;

/// A generic comma-separated authentication-info parameter list used by
/// RFC 2617 `Authentication-Info` and `Proxy-Authentication-Info`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthInfo {
    /// `name=value` or bare parameter items in wire order.
    pub items: Vec<MsgParam>,
}

impl AuthInfo {
    /// Parses a comma-separated authentication-info value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        if input.is_empty() {
            return Ok(Self::default());
        }
        let mut items = Vec::new();
        let mut start = 0usize;
        let mut pos = 0usize;
        let mut quoted = false;
        let mut escaped = false;
        while pos <= input.len() {
            let at_end = pos == input.len();
            let byte = byte_at(input, pos);
            if at_end || (byte == b',' && !quoted) {
                let item = trim_lws(&input[start..pos]);
                if !item.is_empty() {
                    items.push(MsgParam::from_slice(item));
                }
                start = pos + 1;
            } else if escaped {
                escaped = false;
            } else if byte == b'\\' && quoted {
                escaped = true;
            } else if byte == b'"' {
                quoted = !quoted;
            }
            pos += 1;
        }
        if quoted {
            return Err(SipError::InvalidToken);
        }
        Ok(Self { items })
    }

    /// Encodes the comma-separated list.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let capacity = self.items.iter().map(|item| item.len() + 2).sum();
        let mut out = Vec::with_capacity(capacity);
        for (index, item) in self.items.iter().enumerate() {
            if index != 0 {
                out.extend_from_slice(b", ");
            }
            out.extend_from_slice(item);
        }
        out
    }
}

/// `Authentication-Info` header.
pub type AuthenticationInfo = AuthInfo;
/// `Proxy-Authentication-Info` header.
pub type ProxyAuthenticationInfo = AuthInfo;
