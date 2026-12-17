//! SIP extension header value types.

use sofia_msg::{InlineToken, MsgParam};

use crate::addr::{
    encode_identity_list, encode_name_addr, parse_identity_list, parse_name_addr_at, NameAddr,
    NameAddrOptions,
};
use crate::core::CallId;
use crate::error::{Result, SipError};
use crate::method::SipMethod;
use crate::syntax::{
    byte_at, encode_list, encode_params, has_param, param_vec, param_vec_last, parse_comma_list,
    parse_delta_prefix, parse_params, parse_token_prefix, parse_u32_prefix, require_end, skip_lws,
    trim_lws,
};

/// `RAck` header value from RFC 3262.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RAck {
    /// Reliable response number being acknowledged.
    pub response: u32,
    /// CSeq number of the original request.
    pub cseq: u32,
    /// Method of the original request.
    pub method: SipMethod,
}

fn strtoul_number_len(input: &[u8], pos: usize) -> usize {
    let start = pos;
    let mut pos = pos;
    if matches!(byte_at(input, pos), b'+' | b'-') {
        pos += 1;
    }
    let digits_start = pos;
    while byte_at(input, pos).is_ascii_digit() {
        pos += 1;
    }
    if pos == digits_start {
        0
    } else {
        pos - start
    }
}

fn parse_u32_strtoul_prefix(input: &[u8], pos: usize) -> Result<(u32, usize)> {
    let mut pos = pos;
    let negative = match byte_at(input, pos) {
        b'+' => {
            pos += 1;
            false
        }
        b'-' => {
            pos += 1;
            true
        }
        _ => false,
    };
    if !byte_at(input, pos).is_ascii_digit() {
        return Err(SipError::InvalidNumber);
    }
    let mut value = 0u64;
    while byte_at(input, pos).is_ascii_digit() {
        value = value
            .saturating_mul(10)
            .saturating_add(u64::from(input[pos] - b'0'));
        pos += 1;
    }
    if negative {
        value = value.wrapping_neg();
    }
    // Upstream uses strtoul() and then narrows the unsigned long result to
    // uint32_t without a range check.
    Ok((value as u32, skip_lws(input, pos)))
}

impl RAck {
    /// Parses `response-num LWS CSeq-num LWS Method`.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let first_digits = strtoul_number_len(input, 0);
        if first_digits == 0 || !sofia_bnf::is_lws(byte_at(input, first_digits)) {
            return Err(SipError::InvalidNumber);
        }
        let (response, pos) = parse_u32_strtoul_prefix(input, 0)?;
        if pos >= input.len() {
            return Err(SipError::InvalidNumber);
        }
        let second_digits = strtoul_number_len(input, pos);
        if second_digits == 0 || !sofia_bnf::is_lws(byte_at(input, pos + second_digits)) {
            return Err(SipError::InvalidNumber);
        }
        let (cseq, pos) = parse_u32_strtoul_prefix(input, pos)?;
        if pos >= input.len() {
            return Err(SipError::InvalidNumber);
        }
        let (method, consumed) = SipMethod::parse_prefix(&input[pos..])?;
        let pos = pos + consumed;
        require_end(input, pos)?;
        Ok(Self {
            response,
            cseq,
            method,
        })
    }

    /// Encodes in canonical form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        format!("{} {} {}", self.response, self.cseq, self.method).into_bytes()
    }
}

/// `RSeq` header value from RFC 3262.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RSeq(pub u32);

impl RSeq {
    /// Parses a complete RSeq value.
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

/// `Event` header value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Event {
    /// Event type token.
    pub event_type: Vec<u8>,
    /// Event parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to the last `id` parameter.
    pub id: Option<Vec<u8>>,
}

impl Event {
    /// Parses `event-type *(;parameter)`.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (event_type, pos) = parse_token_prefix(input)?;
        let (params, pos) = parse_params(input, pos)?;
        require_end(input, pos)?;
        let id = param_vec_last(&params, b"id");
        Ok(Self {
            event_type,
            params,
            id,
        })
    }

    /// Encodes in canonical form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.event_type.clone();
        out.extend_from_slice(&encode_params(&self.params));
        out
    }
}

/// `Subscription-State` header value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubscriptionState {
    /// Subscription substate token (`active`, `pending`, `terminated`, ...).
    pub substate: Vec<u8>,
    /// Parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to `reason`.
    pub reason: Option<Vec<u8>>,
    /// Shortcut to `retry-after`.
    pub retry_after: Option<Vec<u8>>,
    /// Shortcut to `expires`.
    pub expires: Option<Vec<u8>>,
}

impl SubscriptionState {
    /// Parses a complete Subscription-State value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (substate, pos) = parse_token_prefix(input)?;
        let (params, pos) = parse_params(input, pos)?;
        require_end(input, pos)?;
        Ok(Self {
            reason: param_vec(&params, b"reason"),
            retry_after: param_vec(&params, b"retry-after"),
            expires: param_vec(&params, b"expires"),
            substate,
            params,
        })
    }

    /// Encodes in canonical form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.substate.clone();
        out.extend_from_slice(&encode_params(&self.params));
        out
    }
}

/// `Refer-To` header value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferTo {
    /// Display name exactly as written. The missing-angle-bracket recovery
    /// quirk stores `Some("")` so serialization uses angle brackets.
    pub display: Option<Vec<u8>>,
    /// Referral URI.
    pub url: sofia_url::Url,
    /// Generic parameters.
    pub params: Vec<MsgParam>,
}

impl ReferTo {
    /// Parses a complete Refer-To value, including upstream's liberal recovery
    /// for an unbracketed SIP URI containing `?headers`.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (mut addr, mut pos) = parse_name_addr_at(
            input,
            0,
            NameAddrOptions {
                allow_params: true,
                allow_comment: false,
            },
        )?;

        if byte_at(input, pos) == b'?' && addr.display.is_none() && addr.url.headers.is_none() {
            pos += 1;
            let headers_start = pos;
            while pos < input.len()
                && !matches!(input[pos], b' ' | b'\t' | b';' | b',' | b'\r' | b'\n')
            {
                pos += 1;
            }
            if pos == headers_start {
                return Err(SipError::InvalidToken);
            }
            let headers = std::str::from_utf8(&input[headers_start..pos]).map_err(|_| {
                SipError::InvalidUtf8 {
                    context: "Refer-To URI headers",
                }
            })?;
            addr.url.headers = Some(headers.to_owned().into());
            pos = skip_lws(input, pos);
            addr.display = Some(MsgParam::new());
        }

        require_end(input, pos)?;
        Ok(Self {
            display: addr.display.map(|display| display.to_vec()),
            url: *addr.url,
            params: addr.params,
        })
    }

    /// Encodes in canonical form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with_compact(false)
    }

    /// Encodes with compact whitespace rules.
    #[must_use]
    pub fn encode_compact(&self) -> Vec<u8> {
        self.encode_with_compact(true)
    }

    fn encode_with_compact(&self, compact: bool) -> Vec<u8> {
        encode_name_addr(
            &NameAddr {
                display: self
                    .display
                    .clone()
                    .map(|display| MsgParam::from_slice(&display)),
                url: Box::new(self.url.clone()),
                params: self.params.clone(),
                comment: None,
            },
            false,
            compact,
        )
    }
}

/// `Referred-By` header value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferredBy {
    /// Display name exactly as written.
    pub display: Option<Vec<u8>>,
    /// Referrer URI.
    pub url: sofia_url::Url,
    /// Parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to `cid`, preserving quotes when present.
    pub cid: Option<Vec<u8>>,
}

impl ReferredBy {
    /// Parses a complete Referred-By value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let addr = NameAddr::parse(input)?;
        let cid = param_vec(&addr.params, b"cid");
        Ok(Self {
            display: addr.display.map(|display| display.to_vec()),
            url: *addr.url,
            params: addr.params,
            cid,
        })
    }

    /// Encodes in canonical form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with_compact(false)
    }

    /// Encodes with compact whitespace rules.
    #[must_use]
    pub fn encode_compact(&self) -> Vec<u8> {
        self.encode_with_compact(true)
    }

    fn encode_with_compact(&self, compact: bool) -> Vec<u8> {
        encode_name_addr(
            &NameAddr {
                display: self
                    .display
                    .clone()
                    .map(|display| MsgParam::from_slice(&display)),
                url: Box::new(self.url.clone()),
                params: self.params.clone(),
                comment: None,
            },
            false,
            compact,
        )
    }
}

/// `Replaces` header value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replaces {
    /// Dialog Call-ID.
    pub call_id: Vec<u8>,
    /// Parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to `to-tag`.
    pub to_tag: Option<Vec<u8>>,
    /// Shortcut to `from-tag`.
    pub from_tag: Option<Vec<u8>>,
    /// True when the `early-only` parameter is present.
    pub early_only: bool,
}

impl Replaces {
    /// Parses a complete Replaces value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let first = sofia_bnf::span_word(input);
        if first == 0 {
            return Err(SipError::InvalidToken);
        }
        let mut end = first;
        if byte_at(input, end) == b'@' {
            end += 1;
            let second = sofia_bnf::span_word(&input[end.min(input.len())..]);
            if second == 0 {
                return Err(SipError::InvalidToken);
            }
            end += second;
        }
        let call_id = input[..end].to_vec();
        let pos = skip_lws(input, end);
        let (params, pos) = parse_params(input, pos)?;
        require_end(input, pos)?;
        Ok(Self {
            to_tag: param_vec(&params, b"to-tag"),
            from_tag: param_vec(&params, b"from-tag"),
            early_only: has_param(&params, b"early-only"),
            call_id,
            params,
        })
    }

    /// Encodes in canonical form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.call_id.clone();
        out.extend_from_slice(&encode_params(&self.params));
        out
    }

    /// Returns the Call-ID as a typed value.
    pub fn typed_call_id(&self) -> Result<CallId> {
        CallId::parse(&self.call_id)
    }
}

/// `Refer-Sub` header value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferSub {
    /// `true` or `false`, preserving wire case.
    pub value: Vec<u8>,
    /// Optional parameters.
    pub params: Vec<MsgParam>,
}

impl ReferSub {
    /// Parses a complete Refer-Sub value. Upstream requires the token to be
    /// case-insensitively `true` or `false`.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (value, pos) = parse_token_prefix(input)?;
        if !value.eq_ignore_ascii_case(b"true") && !value.eq_ignore_ascii_case(b"false") {
            return Err(SipError::InvalidToken);
        }
        let (params, pos) = parse_params(input, pos)?;
        require_end(input, pos)?;
        Ok(Self { value, params })
    }

    /// Encodes in canonical form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.value.clone();
        out.extend_from_slice(&encode_params(&self.params));
        out
    }

    /// Boolean interpretation of the value.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.value.eq_ignore_ascii_case(b"true")
    }
}

/// `Session-Expires` header value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionExpires {
    /// Delta seconds.
    pub delta: u64,
    /// Parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to `refresher`.
    pub refresher: Option<InlineToken>,
}

impl SessionExpires {
    /// Parses a complete Session-Expires value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let (delta, pos) = parse_delta_prefix(input, 0)?;
        let (params, pos) = parse_params(input, pos)?;
        require_end(input, pos)?;
        let refresher = crate::syntax::param(&params, b"refresher").map(InlineToken::from_slice);
        Ok(Self {
            delta,
            params,
            refresher,
        })
    }

    /// Encodes in canonical form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.delta.to_string().into_bytes();
        out.extend_from_slice(&encode_params(&self.params));
        out
    }
}

/// `Min-SE` header value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MinSE {
    /// Delta seconds.
    pub delta: u64,
    /// Parameters.
    pub params: Vec<MsgParam>,
}

impl MinSE {
    /// Parses a complete Min-SE value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let (delta, pos) = parse_delta_prefix(input, 0)?;
        let (params, pos) = parse_params(input, pos)?;
        require_end(input, pos)?;
        Ok(Self { delta, params })
    }

    /// Encodes in canonical form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.delta.to_string().into_bytes();
        out.extend_from_slice(&encode_params(&self.params));
        out
    }
}

/// One `Reason` protocol entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReasonValue {
    /// Protocol token (for example `SIP` or `Q.850`).
    pub protocol: Vec<u8>,
    /// Parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to `cause`.
    pub cause: Option<Vec<u8>>,
    /// Shortcut to `text`, preserving quotes.
    pub text: Option<Vec<u8>>,
}

impl ReasonValue {
    fn parse_at(input: &[u8], pos: usize) -> Result<(Self, usize)> {
        let (protocol, pos) = parse_token_prefix(&input[pos..]).map(|(token, consumed)| {
            if consumed == 0 {
                (token, pos)
            } else {
                (token, pos + consumed)
            }
        })?;
        let (params, pos) = parse_params(input, pos)?;
        Ok((
            Self {
                cause: param_vec(&params, b"cause"),
                text: param_vec(&params, b"text"),
                protocol,
                params,
            },
            pos,
        ))
    }

    /// Parses the complete comma-separated Reason header value.
    pub fn parse_list(input: &[u8]) -> Result<Vec<Self>> {
        let items = parse_comma_list(input, Self::parse_at)?;
        if items.is_empty() {
            return Err(SipError::InvalidToken);
        }
        Ok(items)
    }

    /// Encodes one Reason entry.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.protocol.clone();
        out.extend_from_slice(&encode_params(&self.params));
        out
    }

    /// Encodes a comma-separated Reason header value.
    #[must_use]
    pub fn encode_list(items: &[Self]) -> Vec<u8> {
        encode_list(items, Self::encode)
    }
}

/// `Reason` entries.
pub type Reason = Vec<ReasonValue>;

/// `Privacy` header values. RFC 3323 uses semicolons; upstream also accepts
/// commas and leading separators when receiving.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Privacy {
    /// Privacy tokens in wire order.
    pub values: Vec<Vec<u8>>,
}

impl Privacy {
    /// Parses a complete Privacy value.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let mut pos = 0usize;
        while matches!(byte_at(input, pos), b';' | b',') {
            pos = skip_lws(input, pos + 1);
        }
        let mut values = Vec::new();
        while pos < input.len() {
            let (token, next) = parse_token_prefix(&input[pos..])?;
            pos += next;
            values.push(token);
            match byte_at(input, pos) {
                0 => break,
                b';' | b',' => pos = skip_lws(input, pos + 1),
                _ => return Err(SipError::TrailingInput),
            }
        }
        if values.is_empty() {
            return Err(SipError::InvalidToken);
        }
        Ok(Self { values })
    }

    /// Encodes values canonically separated by semicolons.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (index, value) in self.values.iter().enumerate() {
            if index != 0 {
                out.push(b';');
            }
            out.extend_from_slice(value);
        }
        out
    }
}

/// `P-Asserted-Identity` entries.
pub type PAssertedIdentity = Vec<NameAddr>;
/// `P-Preferred-Identity` entries.
pub type PPreferredIdentity = Vec<NameAddr>;

/// Parses a P-identity header list.
pub(crate) fn parse_pidentity(input: &[u8]) -> Result<Vec<NameAddr>> {
    parse_identity_list(input)
}

/// Encodes a P-identity header list.
pub(crate) fn encode_pidentity(items: &[NameAddr]) -> Vec<u8> {
    encode_identity_list(items)
}

/// One `Remote-Party-ID` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemotePartyIdValue {
    /// Display name exactly as written.
    pub display: Option<Vec<u8>>,
    /// Identity URL.
    pub url: sofia_url::Url,
    /// Parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to `screen`.
    pub screen: Option<Vec<u8>>,
    /// Shortcut to `party`.
    pub party: Option<Vec<u8>>,
    /// Shortcut to `id-type`.
    pub id_type: Option<Vec<u8>>,
    /// Shortcut to `privacy`.
    pub privacy: Option<Vec<u8>>,
}

impl RemotePartyIdValue {
    fn parse_at(input: &[u8], pos: usize) -> Result<(Self, usize)> {
        let (addr, next) = parse_name_addr_at(
            input,
            pos,
            NameAddrOptions {
                allow_params: true,
                allow_comment: false,
            },
        )?;
        Ok((
            Self {
                screen: param_vec(&addr.params, b"screen"),
                party: param_vec(&addr.params, b"party"),
                id_type: param_vec(&addr.params, b"id-type"),
                privacy: param_vec(&addr.params, b"privacy"),
                display: addr.display.map(|display| display.to_vec()),
                url: *addr.url,
                params: addr.params,
            },
            next,
        ))
    }

    /// Parses a comma-separated Remote-Party-ID list.
    pub fn parse_list(input: &[u8]) -> Result<Vec<Self>> {
        parse_comma_list(input, Self::parse_at)
    }

    /// Encodes one entry.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_name_addr(
            &NameAddr {
                display: self
                    .display
                    .clone()
                    .map(|display| MsgParam::from_slice(&display)),
                url: Box::new(self.url.clone()),
                params: self.params.clone(),
                comment: None,
            },
            false,
            false,
        )
    }

    /// Encodes one entry with compact whitespace.
    #[must_use]
    pub fn encode_compact(&self) -> Vec<u8> {
        encode_name_addr(
            &NameAddr {
                display: self
                    .display
                    .clone()
                    .map(|display| MsgParam::from_slice(&display)),
                url: Box::new(self.url.clone()),
                params: self.params.clone(),
                comment: None,
            },
            false,
            true,
        )
    }

    /// Encodes the comma-separated list.
    #[must_use]
    pub fn encode_list(items: &[Self]) -> Vec<u8> {
        encode_list(items, Self::encode)
    }
}

/// `Remote-Party-ID` entries.
pub type RemotePartyId = Vec<RemotePartyIdValue>;

/// One `Accept-Contact` or `Reject-Contact` caller-preference entry.
///
/// As in upstream Sofia-SIP, display name and URL are accepted liberally but
/// not retained; encoding uses the RFC 3841 canonical `*` form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallerPrefsValue {
    /// Feature and generic parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to `q` when present.
    pub q: Option<Vec<u8>>,
    /// Whether `require` is present.
    pub require: bool,
    /// Whether `explicit` is present.
    pub explicit: bool,
}

fn scan_bare_pref_entry(input: &[u8], mut pos: usize) -> usize {
    let mut quoted = false;
    let mut escaped = false;
    while pos < input.len() {
        let byte = input[pos];
        if escaped {
            escaped = false;
        } else if byte == b'\\' && quoted {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if byte == b',' && !quoted {
            break;
        }
        pos += 1;
    }
    pos
}

fn skip_ws_bytes(input: &[u8], mut pos: usize) -> usize {
    while input
        .get(pos)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    {
        pos += 1;
    }
    pos
}

fn looks_like_bare_params(input: &[u8], pos: usize) -> bool {
    if matches!(byte_at(input, pos), b'*' | b'<') {
        return false;
    }
    let end = scan_bare_pref_entry(input, pos);
    let entry = trim_lws(&input[pos..end]);
    if entry.is_empty() {
        return false;
    }
    // Attribute names are token-like; a URI scheme or display name is not a
    // bare caller-preference entry. Requiring '=' or a following semicolon
    // reproduces upstream's PoC-spec kludge without swallowing addr-specs.
    let token_len = sofia_bnf::span_token(entry);
    let after_token = skip_ws_bytes(entry, token_len);
    token_len != 0
        && (byte_at(entry, after_token) == b'='
            || byte_at(entry, token_len) == b';'
            || token_len == entry.len())
}

fn parse_bare_params(entry: &[u8]) -> Result<Vec<MsgParam>> {
    let mut synthetic = Vec::with_capacity(entry.len() + 1);
    synthetic.push(b';');
    synthetic.extend_from_slice(trim_lws(entry));
    let (params, consumed) = sofia_msg::msg_params_d(&synthetic).map_err(SipError::Message)?;
    if consumed != synthetic.len() {
        return Err(SipError::TrailingInput);
    }
    Ok(params)
}

impl CallerPrefsValue {
    fn from_params(params: Vec<MsgParam>) -> Self {
        Self {
            q: param_vec(&params, b"q"),
            require: has_param(&params, b"require"),
            explicit: has_param(&params, b"explicit"),
            params,
        }
    }

    fn parse_at(input: &[u8], pos: usize) -> Result<(Self, usize)> {
        if looks_like_bare_params(input, pos) {
            let end = scan_bare_pref_entry(input, pos);
            let params = parse_bare_params(&input[pos..end])?;
            return Ok((Self::from_params(params), end));
        }

        // Upstream accepts the PoC IS typo `*,` as if it meant `*;`.
        // Apply that compatibility conversion only when the comma is followed
        // by something other than an explicit wildcard entry. Otherwise a
        // valid list such as `*, *;audio` would collapse its second wildcard
        // into a parameter of the first entry.
        let wildcard_typo = input.get(pos) == Some(&b'*') && input.get(pos + 1) == Some(&b',') && {
            let next = skip_ws_bytes(input, pos + 2);
            input.get(next) != Some(&b'*')
                && sofia_bnf::span_token(&input[next.min(input.len())..]) != 0
        };
        let (mut adjusted, adjustment) = if wildcard_typo {
            let mut adjusted = input[pos..].to_vec();
            adjusted[1] = b';';
            (adjusted, true)
        } else {
            (input[pos..].to_vec(), false)
        };
        let slice: &[u8] = &mut adjusted;
        let (addr, mut next) = parse_name_addr_at(
            slice,
            0,
            NameAddrOptions {
                allow_params: true,
                allow_comment: false,
            },
        )?;
        if adjustment && byte_at(slice, next) == b',' {
            // The transformed semicolon is part of this entry's params; normal
            // comma-list processing resumes at the following comma.
        }
        next += pos;
        Ok((Self::from_params(addr.params), next))
    }

    /// Parses a comma-separated caller-preferences header value.
    pub fn parse_list(input: &[u8]) -> Result<Vec<Self>> {
        parse_comma_list(input, Self::parse_at)
    }

    /// Encodes one entry in canonical `*;params` form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"*".to_vec();
        out.extend_from_slice(&encode_params(&self.params));
        out
    }

    /// Encodes a comma-separated caller-preferences list.
    #[must_use]
    pub fn encode_list(items: &[Self]) -> Vec<u8> {
        encode_list(items, Self::encode)
    }
}

/// `Accept-Contact` entries.
pub type AcceptContact = Vec<CallerPrefsValue>;
/// `Reject-Contact` entries.
pub type RejectContact = Vec<CallerPrefsValue>;

/// One RFC 3329 security mechanism entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecurityMechanism {
    /// Mechanism name (`digest`, `tls`, `ipsec-ike`, `ipsec-man`, or token).
    pub mechanism: Vec<u8>,
    /// Mechanism parameters.
    pub params: Vec<MsgParam>,
    /// Shortcut to `q`.
    pub q: Option<Vec<u8>>,
    /// Shortcut to `d-alg`.
    pub d_alg: Option<Vec<u8>>,
    /// Shortcut to `d-qop`.
    pub d_qop: Option<Vec<u8>>,
    /// Shortcut to `d-ver`, preserving quotes.
    pub d_ver: Option<Vec<u8>>,
}

impl SecurityMechanism {
    fn parse_at(input: &[u8], pos: usize) -> Result<(Self, usize)> {
        let (mechanism, pos) =
            parse_token_prefix(&input[pos..]).map(|(token, consumed)| (token, pos + consumed))?;
        let (params, pos) = parse_params(input, pos)?;
        Ok((
            Self {
                q: param_vec(&params, b"q"),
                d_alg: param_vec(&params, b"d-alg"),
                d_qop: param_vec(&params, b"d-qop"),
                d_ver: param_vec(&params, b"d-ver"),
                mechanism,
                params,
            },
            pos,
        ))
    }

    /// Parses a comma-separated security mechanism list.
    pub fn parse_list(input: &[u8]) -> Result<Vec<Self>> {
        parse_comma_list(input, Self::parse_at)
    }

    /// Encodes one mechanism.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.mechanism.clone();
        out.extend_from_slice(&encode_params(&self.params));
        out
    }

    /// Encodes a comma-separated mechanism list.
    #[must_use]
    pub fn encode_list(items: &[Self]) -> Vec<u8> {
        encode_list(items, Self::encode)
    }
}

/// `Security-Client` entries.
pub type SecurityClient = Vec<SecurityMechanism>;
/// `Security-Server` entries.
pub type SecurityServer = Vec<SecurityMechanism>;
/// `Security-Verify` entries.
pub type SecurityVerify = Vec<SecurityMechanism>;

/// Token-valued entity-tag header used by `SIP-ETag` and `SIP-If-Match`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntityTag(pub Vec<u8>);

impl EntityTag {
    /// Parses a complete entity-tag token.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let (token, pos) = parse_token_prefix(input)?;
        if pos != input.len() {
            return Err(SipError::TrailingInput);
        }
        Ok(Self(token))
    }

    /// Encodes the token.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// `SIP-ETag` value.
pub type SIPETag = EntityTag;
/// `SIP-If-Match` value.
pub type SIPIfMatch = EntityTag;

/// RFC 8224/STIR `Identity` header value.
///
/// Upstream Sofia-SIP historically parses this field with a deliberately
/// lightweight extractor rather than a full PASSporT grammar. This type keeps
/// the extracted digest/certificate fields while retaining the original value
/// for lossless inspection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    /// Complete header value as written.
    pub value: Vec<u8>,
    /// Signed identity digest before the first semicolon.
    pub signed_identity_digest: Option<Vec<u8>>,
    /// Certificate URL inside `info=<...>`, without angle brackets.
    pub info: Option<Vec<u8>>,
    /// `alg` parameter value.
    pub alg: Option<Vec<u8>>,
    /// `ppt` parameter value.
    pub ppt: Option<Vec<u8>>,
    /// Extension parameters. Successfully extracted `info`, `alg`, and `ppt`
    /// occurrences are represented only by their typed fields; malformed
    /// typed-looking parameters remain here so liberal input can be
    /// re-encoded without silent loss.
    pub params: Vec<MsgParam>,
}

fn split_identity_segments(input: &[u8]) -> Vec<(usize, usize)> {
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut in_angle = false;
    let mut quoted = false;
    let mut escaped = false;

    for (index, byte) in input.iter().copied().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted && byte == b'\\' {
            escaped = true;
            continue;
        }
        match byte {
            b'"' if !in_angle => quoted = !quoted,
            b'<' if !quoted => in_angle = true,
            b'>' if !quoted && in_angle => in_angle = false,
            b';' if !quoted && !in_angle => {
                segments.push((start, index));
                start = index + 1;
            }
            _ => {}
        }
    }
    segments.push((start, input.len()));
    segments
}

fn identity_param_parts(segment: &[u8]) -> (&[u8], Option<&[u8]>) {
    let segment = trim_lws(segment);
    if let Some(equal) = segment.iter().position(|byte| *byte == b'=') {
        (
            trim_lws(&segment[..equal]),
            Some(trim_lws(&segment[equal + 1..])),
        )
    } else {
        (segment, None)
    }
}

fn normalize_identity_param(segment: &[u8]) -> MsgParam {
    let (name, value) = identity_param_parts(segment);
    let mut normalized = MsgParam::from_slice(name);
    if let Some(value) = value {
        normalized.push(b'=');
        normalized.extend_from_slice(value);
    }
    normalized
}

fn identity_angle_value(value: &[u8]) -> Option<Vec<u8>> {
    let open = value.iter().position(|byte| *byte == b'<')?;
    let close = value[open + 1..]
        .iter()
        .position(|byte| *byte == b'>')
        .map(|offset| open + 1 + offset)?;
    (open < close).then(|| value[open + 1..close].to_vec())
}

impl Identity {
    /// Parses an Identity field using Sofia-SIP's liberal field extraction.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let input = trim_lws(input);
        let segments = split_identity_segments(input);
        let signed_identity_digest =
            (segments.len() > 1).then(|| input[segments[0].0..segments[0].1].to_vec());

        let mut info = None;
        let mut alg = None;
        let mut ppt = None;
        let mut info_segment = None;
        let mut alg_segment = None;
        let mut ppt_segment = None;

        for (index, &(start, end)) in segments.iter().enumerate().skip(1) {
            let (name, value) = identity_param_parts(&input[start..end]);
            let Some(value) = value else {
                continue;
            };
            if info.is_none() && name.eq_ignore_ascii_case(b"info") {
                if let Some(extracted) = identity_angle_value(value) {
                    info = Some(extracted);
                    info_segment = Some(index);
                }
            } else if alg.is_none() && name.eq_ignore_ascii_case(b"alg") {
                alg = Some(value.to_vec());
                alg_segment = Some(index);
            } else if ppt.is_none() && name.eq_ignore_ascii_case(b"ppt") {
                ppt = Some(value.to_vec());
                ppt_segment = Some(index);
            }
        }

        // Identity is a liberal extraction layer rather than a validated
        // generic-param list: certificate URLs contain angle brackets and URI
        // bytes outside upstream's parameter-value character class. Normalize
        // whitespace without rejecting those wire parameters. RFC 8224 does
        // not require `ppt`, so extensions are retained wherever they appear.
        let params = segments[1..]
            .iter()
            .enumerate()
            .filter_map(|(offset, &(start, end))| {
                let index = offset + 1;
                if Some(index) == info_segment
                    || Some(index) == alg_segment
                    || Some(index) == ppt_segment
                {
                    None
                } else {
                    let param = normalize_identity_param(&input[start..end]);
                    (!param.is_empty()).then_some(param)
                }
            })
            .collect();

        Ok(Self {
            value: input.to_vec(),
            signed_identity_digest,
            info,
            alg,
            ppt,
            params,
        })
    }

    fn is_duplicate_typed_param(&self, param: &[u8]) -> bool {
        let (name, value) = identity_param_parts(param);
        let Some(value) = value else {
            return false;
        };
        if name.eq_ignore_ascii_case(b"alg") {
            return self.alg.as_deref() == Some(value);
        }
        if name.eq_ignore_ascii_case(b"ppt") {
            return self.ppt.as_deref() == Some(value);
        }
        if name.eq_ignore_ascii_case(b"info") {
            return self
                .info
                .as_ref()
                .is_some_and(|info| identity_angle_value(value).as_ref() == Some(info));
        }
        false
    }

    /// Encodes in upstream's canonical digest/info/alg/ppt/extensions order.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(digest) = &self.signed_identity_digest {
            out.extend_from_slice(digest);
        }
        if let Some(info) = &self.info {
            out.extend_from_slice(b";info=<");
            out.extend_from_slice(info);
            out.push(b'>');
        }
        if let Some(alg) = &self.alg {
            out.extend_from_slice(b";alg=");
            out.extend_from_slice(alg);
        }
        if let Some(ppt) = &self.ppt {
            out.extend_from_slice(b";ppt=");
            out.extend_from_slice(ppt);
        }
        for param in &self.params {
            if !param.is_empty() && !self.is_duplicate_typed_param(param) {
                out.push(b';');
                out.extend_from_slice(param);
            }
        }
        out
    }
}
