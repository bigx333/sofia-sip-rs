//! Wire-level token, parameter, list, quoting, and numeric primitives.
//!
//! These functions are owning, safe-Rust counterparts to the parsing helpers
//! in upstream `msg_parser_util.c`. The C functions mutate a NUL-terminated
//! input buffer in place and advance a `char **` cursor. These functions
//! instead return owned canonical values plus the number of input bytes
//! consumed. Embedded NUL bytes are treated as C-string terminators, matching
//! the observable behavior of the upstream scanners.

use smallvec::SmallVec;
use sofia_bnf::{is_digit, is_lws, is_token, is_ws, span_lws, span_param, span_quoted, span_token};

use crate::error::{MsgError, Result};

macro_rules! inline_bytes_type {
    ($name:ident, $capacity:literal) => {
        /// Byte string using inline storage for normal short wire values.
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(SmallVec<[u8; $capacity]>);

        impl $name {
            /// Creates an empty value.
            #[must_use]
            #[inline]
            pub fn new() -> Self {
                Self(SmallVec::new())
            }

            /// Creates an empty value with room for `capacity` bytes.
            #[must_use]
            #[inline]
            pub fn with_capacity(capacity: usize) -> Self {
                Self(SmallVec::with_capacity(capacity))
            }

            /// Copies a byte slice into inline storage when it fits.
            #[must_use]
            #[inline]
            pub fn from_slice(bytes: &[u8]) -> Self {
                Self(SmallVec::from_slice(bytes))
            }

            /// Appends one byte.
            #[inline]
            pub fn push(&mut self, byte: u8) {
                self.0.push(byte);
            }

            /// Appends a byte slice.
            #[inline]
            pub fn extend_from_slice(&mut self, bytes: &[u8]) {
                self.0.extend_from_slice(bytes);
            }

            /// Inserts one byte at `index`.
            #[inline]
            pub fn insert(&mut self, index: usize, byte: u8) {
                self.0.insert(index, byte);
            }

            /// Returns the bytes as a slice.
            #[must_use]
            #[inline]
            pub fn as_slice(&self) -> &[u8] {
                self.0.as_slice()
            }
        }

        impl Default for $name {
            #[inline]
            fn default() -> Self {
                Self::new()
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Debug::fmt(&self.0, formatter)
            }
        }

        impl std::ops::Deref for $name {
            type Target = [u8];

            #[inline]
            fn deref(&self) -> &Self::Target {
                self.0.as_slice()
            }
        }

        impl std::ops::DerefMut for $name {
            #[inline]
            fn deref_mut(&mut self) -> &mut Self::Target {
                self.0.as_mut_slice()
            }
        }

        impl AsRef<[u8]> for $name {
            #[inline]
            fn as_ref(&self) -> &[u8] {
                self.as_slice()
            }
        }

        impl AsMut<[u8]> for $name {
            #[inline]
            fn as_mut(&mut self) -> &mut [u8] {
                self.0.as_mut_slice()
            }
        }

        impl std::borrow::Borrow<[u8]> for $name {
            #[inline]
            fn borrow(&self) -> &[u8] {
                self.as_slice()
            }
        }

        impl From<&[u8]> for $name {
            #[inline]
            fn from(bytes: &[u8]) -> Self {
                Self::from_slice(bytes)
            }
        }

        impl From<Vec<u8>> for $name {
            #[inline]
            fn from(bytes: Vec<u8>) -> Self {
                Self(SmallVec::from_vec(bytes))
            }
        }

        impl FromIterator<u8> for $name {
            #[inline]
            fn from_iter<T: IntoIterator<Item = u8>>(iter: T) -> Self {
                Self(iter.into_iter().collect())
            }
        }

        impl<const M: usize> PartialEq<[u8; M]> for $name {
            #[inline]
            fn eq(&self, other: &[u8; M]) -> bool {
                self.as_slice() == other
            }
        }

        impl<const M: usize> PartialEq<&[u8; M]> for $name {
            #[inline]
            fn eq(&self, other: &&[u8; M]) -> bool {
                self.as_slice() == *other
            }
        }

        impl PartialEq<[u8]> for $name {
            #[inline]
            fn eq(&self, other: &[u8]) -> bool {
                self.as_slice() == other
            }
        }

        impl PartialEq<&[u8]> for $name {
            #[inline]
            fn eq(&self, other: &&[u8]) -> bool {
                self.as_slice() == *other
            }
        }

        impl From<$name> for Vec<u8> {
            #[inline]
            fn from(bytes: $name) -> Self {
                bytes.as_slice().to_vec()
            }
        }

        impl PartialEq<Vec<u8>> for $name {
            #[inline]
            fn eq(&self, other: &Vec<u8>) -> bool {
                self.as_slice() == other.as_slice()
            }
        }

        impl PartialEq<$name> for Vec<u8> {
            #[inline]
            fn eq(&self, other: &$name) -> bool {
                self.as_slice() == other.as_slice()
            }
        }
    };
}

inline_bytes_type!(InlineBytes, 23);
inline_bytes_type!(InlineToken, 8);
inline_bytes_type!(InlineWord, 36);

/// A canonical parameter or comma-list item represented as wire bytes.
pub type MsgParam = InlineBytes;

/// Scanner used by [`msg_any_list_d`] for one list item.
///
/// The scanner returns the canonical item and the number of input bytes it
/// consumed, including linear whitespace belonging to the item.
pub type MsgItemScanner = fn(&[u8]) -> Result<(MsgParam, usize)>;

fn c_prefix(bytes: &[u8]) -> &[u8] {
    match memchr::memchr(0, bytes) {
        Some(nul) => &bytes[..nul],
        None => bytes,
    }
}

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

fn skip_lws(bytes: &[u8], pos: usize) -> usize {
    pos + span_lws(&bytes[pos.min(bytes.len())..])
}

fn skip_lws_after_first(bytes: &[u8], mut pos: usize) -> usize {
    if is_lws(byte_at(bytes, pos)) {
        pos += 1;
        pos = skip_lws(bytes, pos);
    }
    pos
}

fn skip_all_lws(bytes: &[u8], mut pos: usize) -> usize {
    while is_lws(byte_at(bytes, pos)) {
        pos += 1;
    }
    pos
}

fn ascii_case_prefix_eq(value: &[u8], prefix: &[u8]) -> bool {
    value.len() >= prefix.len() && value[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Splits a first line into three whitespace-separated parts.
///
/// This is the safe counterpart to upstream `msg_firstline_d()`. The third
/// part is the remaining text after the second token and may be empty.
pub fn msg_firstline_d(input: &[u8]) -> Result<(&[u8], &[u8], &[u8])> {
    let input = c_prefix(input);
    let first_len = input.iter().take_while(|&&b| !is_ws(b)).count();
    if first_len == input.len() {
        return Err(MsgError::InvalidStartLine);
    }

    let mut second_start = first_len;
    while is_ws(byte_at(input, second_start)) {
        second_start += 1;
    }
    let second_len = input[second_start..]
        .iter()
        .take_while(|&&b| !is_ws(b))
        .count();
    let second_end = second_start + second_len;

    let mut third_start = second_end;
    while is_ws(byte_at(input, third_start)) {
        third_start += 1;
    }

    Ok((
        &input[..first_len],
        &input[second_start..second_end],
        &input[third_start..],
    ))
}

/// Parses a token and consumes linear whitespace following it.
///
/// Returns the token slice and the total consumed byte count. This follows
/// upstream `msg_token_d()`, including its direct upstream token table (and
/// therefore the documented `$` compatibility quirk in `sofia-bnf`).
pub fn msg_token_d(input: &[u8]) -> Result<(&[u8], usize)> {
    let input = c_prefix(input);
    let len = span_token(input);
    if len == 0 {
        return Err(MsgError::InvalidToken);
    }
    let consumed = skip_all_lws(input, len);
    Ok((&input[..len], consumed))
}

fn parse_unsigned(input: &[u8], max: u64) -> Result<(u64, usize)> {
    let input = c_prefix(input);
    if !is_digit(byte_at(input, 0)) {
        return Err(MsgError::InvalidNumber);
    }

    let mut pos = 0usize;
    let mut value = 0u64;
    while is_digit(byte_at(input, pos)) {
        let digit = u64::from(byte_at(input, pos) - b'0');
        if value > (max - digit) / 10 {
            return Err(MsgError::InvalidNumber);
        }
        value = value * 10 + digit;
        pos += 1;
    }

    if byte_at(input, pos) != 0 && !is_lws(byte_at(input, pos)) {
        return Err(MsgError::InvalidNumber);
    }

    pos = skip_lws(input, pos);
    Ok((value, pos))
}

/// Parses a 32-bit unsigned integer like upstream `msg_uint32_d()`.
pub fn msg_uint32_d(input: &[u8]) -> Result<(u32, usize)> {
    let (value, consumed) = parse_unsigned(input, u64::from(u32::MAX))?;
    Ok((
        u32::try_from(value).map_err(|_| MsgError::InvalidNumber)?,
        consumed,
    ))
}

/// Parses a 64-bit unsigned integer using the same whitespace and overflow
/// rules as upstream `msg_uint32_d()`.
///
/// Upstream Sofia does not provide a `msg_uint64_d()` helper at the selected
/// commit; this is the natural 64-bit counterpart needed by Rust callers.
pub fn msg_uint64_d(input: &[u8]) -> Result<(u64, usize)> {
    parse_unsigned(input, u64::MAX)
}

/// Parses a complete numeric header value like upstream `msg_numeric_d()`.
///
/// Unlike the cursor-level [`msg_uint32_d`], this function requires the whole
/// input (after numeric-field whitespace) to be consumed.
pub fn msg_numeric_d(input: &[u8]) -> Result<(u32, usize)> {
    let input = c_prefix(input);
    let (value, consumed) = msg_uint32_d(input)?;
    if consumed != input.len() {
        return Err(MsgError::InvalidNumber);
    }
    Ok((value, consumed))
}

/// Scans and canonicalizes one `name[=value]` attribute.
///
/// Whitespace around `=` is removed. Quoted values retain their quotes and
/// backslash escapes exactly as they appeared on the wire. The returned
/// consumed count includes linear whitespace after the item.
pub fn msg_attribute_value_scanner(input: &[u8]) -> Result<(MsgParam, usize)> {
    msg_attribute_value_scanner_truncated(c_prefix(input))
}

fn msg_attribute_value_scanner_truncated(input: &[u8]) -> Result<(MsgParam, usize)> {
    let name_len = span_token(input);
    if name_len == 0 {
        return Err(MsgError::InvalidParams);
    }

    let mut pos = skip_lws_after_first(input, name_len);

    if byte_at(input, pos) != b'=' {
        let canonical = MsgParam::from_slice(&input[..name_len]);
        pos = skip_lws_after_first(input, pos);
        return Ok((canonical, pos));
    }

    let equals = pos;
    pos = skip_lws(input, pos + 1);
    let value_start = pos;
    let value_len;
    if byte_at(input, pos) == b'"' {
        value_len = span_quoted(&input[pos..]);
        if value_len == 0 {
            return Err(MsgError::InvalidParams);
        }
    } else {
        value_len = span_param(&input[pos..]);
        if value_len == 0 {
            return Err(MsgError::InvalidParams);
        }
    }
    pos += value_len;
    let canonical_end = pos;

    // Parameter syntax overwhelmingly uses the already-canonical
    // `name=value` form. Copy it once instead of copying the name and value
    // into the small vector in separate steps.
    let canonical = if equals == name_len && value_start == equals + 1 {
        MsgParam::from_slice(&input[..canonical_end])
    } else {
        let mut canonical = MsgParam::from_slice(&input[..name_len]);
        canonical.push(b'=');
        canonical.extend_from_slice(&input[value_start..canonical_end]);
        canonical
    };

    pos = skip_lws_after_first(input, pos);
    Ok((canonical, pos))
}

/// Parses an attribute-value list without requiring an initial semicolon.
pub fn msg_avlist_d(input: &[u8]) -> Result<(Vec<MsgParam>, usize)> {
    msg_avlist_d_truncated(c_prefix(input))
}

fn msg_avlist_d_truncated(input: &[u8]) -> Result<(Vec<MsgParam>, usize)> {
    if input.is_empty() {
        return Err(MsgError::InvalidParams);
    }

    let mut pos = 0usize;
    let mut params = Vec::new();

    loop {
        pos = skip_lws(input, pos);
        let (param, consumed) = msg_attribute_value_scanner_truncated(&input[pos..])?;
        pos += consumed;
        params.push(param);

        if byte_at(input, pos) != b';' {
            break;
        }
        pos += 1;
    }

    Ok((params, pos))
}

/// Parses a semicolon-separated parameter list starting with `;`.
///
/// If the input does not start with `;`, this returns an empty list. As in
/// upstream, leading linear whitespace is consumed in that case.
pub fn msg_params_d(input: &[u8]) -> Result<(Vec<MsgParam>, usize)> {
    msg_params_d_truncated(c_prefix(input))
}

pub(crate) fn msg_params_d_truncated(input: &[u8]) -> Result<(Vec<MsgParam>, usize)> {
    if byte_at(input, 0) == b';' {
        let (params, consumed) = msg_avlist_d_truncated(&input[1..])?;
        return Ok((params, consumed + 1));
    }

    let mut consumed = 0usize;
    if is_lws(byte_at(input, 0)) {
        consumed += 1;
        consumed = skip_lws(input, consumed);
    }
    Ok((Vec::new(), consumed))
}

/// Encodes parameters in Sofia's canonical `;name[=value]` form.
pub fn msg_params_e(params: &[MsgParam]) -> Vec<u8> {
    let mut out = Vec::new();
    for param in params {
        if !param.is_empty() {
            out.push(b';');
            out.extend_from_slice(param);
        }
    }
    out
}

/// Parses a host or host:port token using upstream `msg_hostport_d()` rules.
///
/// Bracketed IPv6 references retain their brackets in the returned host.
/// The returned consumed count includes whitespace belonging to the hostport
/// production. The port is validated to be in the range 0..=65535.
pub fn msg_hostport_d(input: &[u8]) -> Result<(MsgParam, Option<MsgParam>, usize)> {
    let input = c_prefix(input);
    let mut pos;
    let host_end;

    if byte_at(input, 0) == b'[' {
        pos = 1;
        while matches!(byte_at(input, pos), b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b':' | b'.') {
            pos += 1;
        }
        if byte_at(input, pos) != b']' {
            return Err(MsgError::InvalidToken);
        }
        pos += 1;
        host_end = pos;
    } else {
        let len = span_token(input);
        if len == 0 {
            return Err(MsgError::InvalidToken);
        }
        pos = len;
        host_end = len;
    }
    let host = MsgParam::from_slice(&input[..host_end]);

    pos = skip_lws_after_first(input, pos);
    let mut port = None;
    if byte_at(input, pos) == b':' {
        pos += 1;
        pos = skip_lws(input, pos);
        if !is_digit(byte_at(input, pos)) {
            return Err(MsgError::InvalidNumber);
        }
        let port_start = pos;
        let mut value = 0u32;
        while is_digit(byte_at(input, pos)) {
            value = value
                .saturating_mul(10)
                .saturating_add(u32::from(input[pos] - b'0'));
            pos += 1;
        }
        if value > 65535 {
            return Err(MsgError::InvalidNumber);
        }
        port = Some(MsgParam::from_slice(&input[port_start..pos]));
        pos = skip_lws_after_first(input, pos);
    }

    Ok((host, port, pos))
}

/// Finds a parameter value by case-insensitive name.
///
/// `name` may end in `=`, as in upstream. A valueless parameter (`name` or
/// `name=`) returns an empty slice rather than `None`.
pub fn msg_params_find<'a>(params: &'a [MsgParam], name: &[u8]) -> Option<&'a [u8]> {
    let name_len = name.iter().position(|&b| b == b'=').unwrap_or(name.len());
    if name_len == 0 {
        return None;
    }

    for param in params {
        if param.len() >= name_len && param[..name_len].eq_ignore_ascii_case(&name[..name_len]) {
            if byte_at(param, name_len) == b'=' {
                return Some(&param[name_len + 1..]);
            }
            if param.len() == name_len {
                return Some(&param[name_len..]);
            }
        }
    }
    None
}

/// Finds the last parameter value by case-insensitive name.
///
/// Upstream derives typed-header shortcuts while iterating the parameter
/// list, so a repeated parameter overwrites an earlier shortcut value.
pub fn msg_params_find_last<'a>(params: &'a [MsgParam], name: &[u8]) -> Option<&'a [u8]> {
    let name_len = name.iter().position(|&b| b == b'=').unwrap_or(name.len());
    if name_len == 0 {
        return None;
    }

    params.iter().rev().find_map(|param| {
        if param.len() >= name_len && param[..name_len].eq_ignore_ascii_case(&name[..name_len]) {
            if byte_at(param, name_len) == b'=' {
                return Some(&param[name_len + 1..]);
            }
            if param.len() == name_len {
                return Some(&param[name_len..]);
            }
        }
        None
    })
}

/// Outcome of [`msg_params_replace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamReplaceOutcome {
    /// No parameter with the same name existed; the parameter was appended.
    Added,
    /// An existing parameter with the same name was replaced.
    Replaced,
}

/// Adds a parameter without removing duplicates, like `msg_params_add()`.
///
/// Upstream only rejects a null parameter pointer. Consequently empty and
/// malformed non-empty parameter strings can be inserted; canonical encoding
/// skips empty entries exactly as upstream `msg_params_e()` does.
pub fn msg_params_add(params: &mut Vec<MsgParam>, param: impl Into<MsgParam>) -> Result<()> {
    params.push(param.into());
    Ok(())
}

/// Replaces the first parameter with the same case-insensitive name, or
/// appends the parameter if no such parameter exists.
pub fn msg_params_replace(
    params: &mut Vec<MsgParam>,
    param: impl Into<MsgParam>,
) -> Result<ParamReplaceOutcome> {
    let param = param.into();
    if param.is_empty() || param[0] == b'=' {
        return Err(MsgError::InvalidParams);
    }

    let name_len = param.iter().position(|&b| b == b'=').unwrap_or(param.len());
    for existing in params.iter_mut() {
        if existing.len() >= name_len
            && existing[..name_len].eq_ignore_ascii_case(&param[..name_len])
            && (existing.len() == name_len || existing[name_len] == b'=')
        {
            *existing = param;
            return Ok(ParamReplaceOutcome::Replaced);
        }
    }

    params.push(param);
    Ok(ParamReplaceOutcome::Added)
}

/// Removes the first parameter with the same case-insensitive name.
///
/// Returns `Ok(true)` when a parameter was removed and `Ok(false)` when no
/// matching parameter existed, matching upstream's 1/0 result distinction.
pub fn msg_params_remove(params: &mut Vec<MsgParam>, name: &[u8]) -> Result<bool> {
    if name.is_empty() {
        return Err(MsgError::InvalidParams);
    }
    let name_len = name.iter().position(|&b| b == b'=').unwrap_or(name.len());
    if name_len == 0 {
        return Err(MsgError::InvalidParams);
    }

    if let Some(index) = params.iter().position(|param| {
        param.len() >= name_len
            && param[..name_len].eq_ignore_ascii_case(&name[..name_len])
            && (param.len() == name_len || param[name_len] == b'=')
    }) {
        params.remove(index);
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Number of parameters in a parameter list.
pub fn msg_params_length(params: &[MsgParam]) -> usize {
    params.len()
}

/// Token scanner for comma lists accepting empty entries.
pub fn msg_token_scan(input: &[u8]) -> Result<(MsgParam, usize)> {
    msg_token_scan_truncated(c_prefix(input))
}

fn msg_token_scan_truncated(input: &[u8]) -> Result<(MsgParam, usize)> {
    let len = span_token(input);
    let mut pos = len;
    pos = skip_lws_after_first(input, pos);
    Ok((MsgParam::from_slice(&input[..len]), pos))
}

fn msg_comma_scanner_truncated(input: &[u8]) -> Result<(MsgParam, usize)> {
    if byte_at(input, 0) == b',' {
        return Ok((MsgParam::new(), 0));
    }

    let mut pos = 0usize;
    let mut out = MsgParam::new();

    loop {
        if byte_at(input, pos) == 0 || byte_at(input, pos) == b',' {
            return Ok((out, pos));
        }

        let section_first = byte_at(input, pos);
        let section_len = if is_token(section_first) {
            span_token(&input[pos..])
        } else if section_first == b'"' {
            let len = span_quoted(&input[pos..]);
            if len == 0 {
                return Err(MsgError::InvalidParams);
            }
            len
        } else {
            // Upstream's fallback accepts one separator byte. It does not
            // explicitly validate that the byte is in the separator class.
            1
        };

        if section_len == 0 {
            return Err(MsgError::InvalidParams);
        }

        out.extend_from_slice(&input[pos..pos + section_len]);
        pos += section_len;
        pos = skip_lws(input, pos);

        if byte_at(input, pos) == 0 || byte_at(input, pos) == b',' {
            return Ok((out, pos));
        }

        if is_token(section_first) && is_token(byte_at(input, pos)) {
            out.push(b' ');
        }
    }
}

/// Parses a separator-delimited list using a caller-supplied item scanner.
///
/// Empty items are ignored. The returned consumed count is the position of
/// the first byte not belonging to the list, matching the cursor update in
/// upstream `msg_any_list_d()`.
pub fn msg_any_list_d(
    input: &[u8],
    scanner: MsgItemScanner,
    separator: u8,
) -> Result<(Vec<MsgParam>, usize)> {
    msg_any_list_d_with(input, scanner, separator)
}

/// Closure-generic form of [`msg_any_list_d`] for idiomatic Rust callers.
pub fn msg_any_list_d_with<F>(
    input: &[u8],
    scanner: F,
    separator: u8,
) -> Result<(Vec<MsgParam>, usize)>
where
    F: FnMut(&[u8]) -> Result<(MsgParam, usize)>,
{
    msg_any_list_d_with_truncated(c_prefix(input), scanner, separator)
}

fn msg_any_list_d_with_truncated<F>(
    input: &[u8],
    mut scanner: F,
    separator: u8,
) -> Result<(Vec<MsgParam>, usize)>
where
    F: FnMut(&[u8]) -> Result<(MsgParam, usize)>,
{
    let mut pos = skip_lws(input, 0);
    let mut items = Vec::new();

    while byte_at(input, pos) != 0 {
        let (item, item_len) = scanner(&input[pos..])?;
        let terminator = byte_at(input, pos + item_len);
        if terminator != 0 && terminator != separator && terminator != b',' {
            return Err(MsgError::InvalidParams);
        }

        if item_len > 0 {
            items.push(item);
            pos += item_len;
        }

        if byte_at(input, pos) == separator {
            pos += 1;
            pos = skip_lws(input, pos);
        } else {
            break;
        }
    }

    Ok((items, pos))
}

/// Parses a comma-separated list using Sofia's compacting default scanner.
pub fn msg_commalist_d(input: &[u8]) -> Result<(Vec<MsgParam>, usize)> {
    msg_any_list_d_with_truncated(c_prefix(input), msg_comma_scanner_truncated, b',')
}

/// Parses a comma-separated token list using [`msg_token_scan`].
pub fn msg_commalist_tokens_d(input: &[u8]) -> Result<(Vec<MsgParam>, usize)> {
    msg_any_list_d_with_truncated(c_prefix(input), msg_token_scan_truncated, b',')
}

/// Parses a nested comment and returns its contents without the outermost
/// parentheses. The consumed count includes linear whitespace following the
/// comment. Like upstream `msg_comment_d()`, this parser treats parentheses
/// as nesting even when they are backslash-escaped.
pub fn msg_comment_d(input: &[u8]) -> Result<(Vec<u8>, usize)> {
    let input = c_prefix(input);
    if byte_at(input, 0) != b'(' {
        return Err(MsgError::InvalidComment);
    }

    let mut level = 1usize;
    let mut pos = 1usize;
    while pos < input.len() {
        match input[pos] {
            b'(' => level += 1,
            b')' => {
                level -= 1;
                if level == 0 {
                    let contents = input[1..pos].to_vec();
                    pos += 1;
                    pos = skip_lws(input, pos);
                    return Ok((contents, pos));
                }
            }
            0 => return Err(MsgError::InvalidComment),
            _ => {}
        }
        pos += 1;
    }

    Err(MsgError::InvalidComment)
}

/// Parses a quoted string and returns it including both quote characters.
/// The consumed count includes linear whitespace following the string.
pub fn msg_quoted_d(input: &[u8]) -> Result<(&[u8], usize)> {
    let input = c_prefix(input);
    let len = span_quoted(input);
    if len == 0 {
        return Err(MsgError::InvalidQuotedString);
    }
    let mut pos = len;
    pos = skip_lws_after_first(input, pos);
    Ok((&input[..len], pos))
}

/// Unquotes a quoted string, removing the surrounding quotes and one
/// backslash before each escaped byte.
///
/// Returns the unquoted bytes and the length of the quoted input including
/// its closing quote.
pub fn msg_unquote(input: &[u8]) -> Result<(Vec<u8>, usize)> {
    let input = c_prefix(input);
    if byte_at(input, 0) != b'"' {
        return Err(MsgError::InvalidQuotedString);
    }

    let mut out = Vec::new();
    let mut pos = 1usize;
    loop {
        if pos >= input.len() {
            return Err(MsgError::InvalidQuotedString);
        }
        match input[pos] {
            b'"' => return Ok((out, pos + 1)),
            b'\\' => {
                pos += 1;
                if pos >= input.len() || input[pos] == 0 {
                    return Err(MsgError::InvalidQuotedString);
                }
                out.push(input[pos]);
                pos += 1;
            }
            byte => {
                out.push(byte);
                pos += 1;
            }
        }
    }
}

/// Quotes arbitrary bytes as a quoted-string, escaping `"` and `\`.
///
/// This is the safe counterpart to upstream `msg_unquoted_e()`; despite the
/// historical C name, that function creates a quoted representation.
pub fn msg_quote(input: &[u8]) -> Vec<u8> {
    let input = c_prefix(input);
    let mut out = Vec::with_capacity(input.len() + 2);
    out.push(b'"');
    for &byte in input {
        if byte == b'"' || byte == b'\\' {
            out.push(b'\\');
        }
        out.push(byte);
    }
    out.push(b'"');
    out
}

/// Historical upstream name for [`msg_quote`].
pub fn msg_unquoted_e(input: &[u8]) -> Vec<u8> {
    msg_quote(input)
}

/// Case-insensitive hash used by Sofia header-name lookup tables.
///
/// Returns the hash and the length of the initial token. This is the visible
/// hash function behind upstream `msg_header_name_hash()`.
pub fn msg_header_name_hash(input: &[u8]) -> (u16, usize) {
    let input = c_prefix(input);
    let mut hash = 0u16;
    let mut len = 0usize;
    for &byte in input {
        if !is_token(byte) {
            break;
        }
        hash = hash.wrapping_add(byte.to_ascii_lowercase() as u16);
        hash = hash.wrapping_mul(38501);
        len += 1;
    }
    (hash, len)
}

/// Calculates Sofia's simple string hash (`msg_hash_string()`).
pub fn msg_hash_string(input: Option<&[u8]>) -> u64 {
    let mut hash = 0u64;
    if let Some(input) = input {
        for &byte in c_prefix(input) {
            hash = hash.wrapping_add(u64::from(byte));
            hash = hash.wrapping_mul(38501);
        }
    } else {
        hash = hash.wrapping_mul(38501);
    }

    if hash == 0 {
        u64::MAX
    } else {
        hash
    }
}

/// Generates a token from caller-supplied random bytes using the bit-order
/// and early-termination behavior of upstream `msg_random_token()`.
///
/// This deterministic form is primarily useful for tests and protocol vectors.
/// An empty `random` input produces the upstream `+` fallback token.
pub fn msg_random_token_from_bytes(len: usize, random_bytes: &[u8]) -> Vec<u8> {
    const TOKEN_CHARS: &[u8; 32] = b"aBcDeFgHjKmNpQrStUvXyZ0123456789";
    if random_bytes.is_empty() {
        return if len == 0 { Vec::new() } else { b"+".to_vec() };
    }

    let mut random = 0u32;
    let mut bits = 0isize;
    let mut input_pos = 0usize;
    let mut remaining = random_bytes.len();
    let mut out = Vec::with_capacity(len);

    while out.len() < len {
        if bits < 5 {
            if remaining == 0 {
                // Upstream emits one final zero-padded character from the
                // remaining partial bit group before terminating.
            } else {
                random |= u32::from(random_bytes[input_pos]) << bits;
                input_pos += 1;
                remaining -= 1;
                bits += 8;
            }
        }

        out.push(TOKEN_CHARS[(random & 31) as usize]);
        random >>= 5;
        bits -= 5;

        if bits < 0 || (bits == 0 && remaining == 0) {
            break;
        }
    }

    out
}

/// Generates a random token with the alphabet used by upstream
/// `msg_random_token()`.
///
/// Upstream Sofia's fallback `su_random()` bit-replenishment path truncates
/// most generated tokens after one or two characters. This safe Rust version
/// implements the evident intended behavior instead: enough random bits are
/// generated to produce exactly `len` characters.
pub fn msg_random_token(len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }

    // The upstream bit-stream loop can emit the final character from a
    // zero-padded partial group. A buffer of R bytes yields at most
    // ceil(8 * R / 5) characters, so use the smallest R reaching len.
    let random_len = ((len - 1).saturating_mul(5) / 8 + 1).max(1);
    let mut random_bytes = vec![0u8; random_len];
    sofia_su::uniqueid::su_randmem(&mut random_bytes);
    msg_random_token_from_bytes(len, &random_bytes)
}

/// Compares two parameter lists using Sofia's name-case-insensitive and
/// value-case-sensitive ordering semantics.
pub fn msg_params_cmp(a: &[MsgParam], b: &[MsgParam]) -> std::cmp::Ordering {
    use std::cmp::Ordering;

    for (left, right) in a.iter().zip(b.iter()) {
        let name_len = left
            .iter()
            .position(|&byte| byte == b'=')
            .unwrap_or(left.len());
        let left_name = &left[..name_len];
        let right_name = &right[..name_len.min(right.len())];

        // su_strncasecmp(*a, *b, nlen): if the right string ends before
        // nlen, its terminating NUL participates in the ordering.
        for (index, &left_byte) in left_name.iter().enumerate() {
            let lc = left_byte.to_ascii_lowercase();
            let rc = right_name
                .get(index)
                .copied()
                .unwrap_or(0)
                .to_ascii_lowercase();
            match lc.cmp(&rc) {
                Ordering::Equal => {}
                ordering => return ordering,
            }
        }

        // strcmp() on the value suffixes, including the leading '=' when a
        // value is present. NUL termination makes a prefix sort before an
        // extension, as C strcmp() does.
        let left_rest = &left[name_len..];
        let right_rest = &right[name_len.min(right.len())..];
        let common = left_rest.len().min(right_rest.len());
        match left_rest[..common].cmp(&right_rest[..common]) {
            Ordering::Equal => {}
            ordering => return ordering,
        }
        match left_rest.len().cmp(&right_rest.len()) {
            Ordering::Equal => {}
            ordering => return ordering,
        }
    }
    a.len().cmp(&b.len())
}

pub(crate) fn ascii_case_prefix_eq_bytes(value: &[u8], prefix: &[u8]) -> bool {
    ascii_case_prefix_eq(value, prefix)
}

pub(crate) fn trim_lws(value: &[u8]) -> &[u8] {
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
