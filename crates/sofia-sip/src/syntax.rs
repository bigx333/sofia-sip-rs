//! Internal cursor helpers shared by typed SIP header parsers.

use sofia_bnf::{is_lws, span_token};
use sofia_msg::{
    msg_delta_d, msg_params_d, msg_params_e, msg_params_find, msg_params_find_last, MsgParam,
};

use crate::error::{Result, SipError};

pub(crate) fn byte_at(input: &[u8], index: usize) -> u8 {
    input.get(index).copied().unwrap_or(0)
}

pub(crate) fn skip_lws(input: &[u8], mut pos: usize) -> usize {
    while pos < input.len() && is_lws(input[pos]) {
        pos += 1;
    }
    pos
}

pub(crate) fn trim_lws(input: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = input.len();
    while start < end && is_lws(input[start]) {
        start += 1;
    }
    while end > start && is_lws(input[end - 1]) {
        end -= 1;
    }
    &input[start..end]
}

pub(crate) fn require_end(input: &[u8], pos: usize) -> Result<()> {
    if skip_lws(input, pos) == input.len() {
        Ok(())
    } else {
        Err(SipError::TrailingInput)
    }
}

pub(crate) fn parse_token_prefix(input: &[u8]) -> Result<(Vec<u8>, usize)> {
    let len = span_token(input);
    if len == 0 {
        return Err(SipError::InvalidToken);
    }
    Ok((input[..len].to_vec(), skip_lws(input, len)))
}

pub(crate) fn parse_params(input: &[u8], pos: usize) -> Result<(Vec<MsgParam>, usize)> {
    if byte_at(input, pos) != b';' {
        return Ok((Vec::new(), pos));
    }
    let (params, consumed) = msg_params_d(&input[pos..]).map_err(SipError::Message)?;
    Ok((params, pos + consumed))
}

pub(crate) fn encode_params(params: &[MsgParam]) -> Vec<u8> {
    msg_params_e(params)
}

pub(crate) fn param<'a>(params: &'a [MsgParam], name: &[u8]) -> Option<&'a [u8]> {
    msg_params_find(params, name)
}

pub(crate) fn param_last<'a>(params: &'a [MsgParam], name: &[u8]) -> Option<&'a [u8]> {
    msg_params_find_last(params, name)
}

pub(crate) fn param_vec(params: &[MsgParam], name: &[u8]) -> Option<Vec<u8>> {
    param(params, name).map(ToOwned::to_owned)
}

pub(crate) fn param_vec_last(params: &[MsgParam], name: &[u8]) -> Option<Vec<u8>> {
    param_last(params, name).map(ToOwned::to_owned)
}

pub(crate) fn has_param(params: &[MsgParam], name: &[u8]) -> bool {
    param(params, name).is_some()
}

pub(crate) fn encode_list<T>(items: &[T], encode_one: impl Fn(&T) -> Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if index != 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(&encode_one(item));
    }
    out
}

/// Parses a comma list. Empty entries are ignored, matching upstream
/// Sofia-SIP's liberal list parsers. `parse_one` receives the cursor at the
/// first byte of an entry and returns the value plus the cursor position at
/// the first byte after the entry.
pub(crate) fn parse_comma_list<T>(
    input: &[u8],
    mut parse_one: impl FnMut(&[u8], usize) -> Result<(T, usize)>,
) -> Result<Vec<T>> {
    let mut pos = skip_lws(input, 0);
    let mut items = Vec::new();

    loop {
        while byte_at(input, pos) == b',' {
            pos = skip_lws(input, pos + 1);
        }
        if pos >= input.len() {
            break;
        }

        let (item, next) = parse_one(input, pos)?;
        items.push(item);
        pos = skip_lws(input, next);

        match byte_at(input, pos) {
            0 => break,
            b',' => pos = skip_lws(input, pos + 1),
            _ => return Err(SipError::TrailingInput),
        }
    }

    if items.is_empty() && !trim_lws(input).is_empty() {
        return Err(SipError::InvalidToken);
    }
    Ok(items)
}

pub(crate) fn parse_word_at_word_prefix(input: &[u8], pos: usize) -> Result<(Vec<u8>, usize)> {
    fn span_word(input: &[u8], mut pos: usize) -> usize {
        while pos < input.len()
            && (sofia_bnf::is_token(input[pos]) || sofia_bnf::SIP_WORD_CHARS.contains(&input[pos]))
        {
            pos += 1;
        }
        pos
    }

    let mut pos = skip_lws(input, pos);
    let start = pos;
    let first_end = span_word(input, pos);
    if first_end == start {
        return Err(SipError::InvalidToken);
    }
    pos = first_end;
    if byte_at(input, pos) == b'@' {
        pos += 1;
        let second_start = pos;
        let second_end = span_word(input, pos);
        if second_end == second_start {
            return Err(SipError::InvalidToken);
        }
        pos = second_end;
    }
    let value_end = pos;
    Ok((input[start..value_end].to_vec(), skip_lws(input, pos)))
}

pub(crate) fn parse_delta_prefix(input: &[u8], pos: usize) -> Result<(u64, usize)> {
    let (value, consumed) =
        msg_delta_d(&input[pos.min(input.len())..]).map_err(SipError::Message)?;
    Ok((value, pos + consumed))
}

pub(crate) fn parse_u64_prefix(input: &[u8], pos: usize) -> Result<(u64, usize)> {
    let mut pos = pos;
    if !byte_at(input, pos).is_ascii_digit() {
        return Err(SipError::InvalidNumber);
    }
    let mut value = 0u64;
    while byte_at(input, pos).is_ascii_digit() {
        value = value
            .checked_mul(10)
            .and_then(|value| value.checked_add(u64::from(input[pos] - b'0')))
            .ok_or(SipError::InvalidNumber)?;
        pos += 1;
    }
    Ok((value, skip_lws(input, pos)))
}

pub(crate) fn parse_u32_prefix(input: &[u8], pos: usize) -> Result<(u32, usize)> {
    let (value, pos) = parse_u64_prefix(input, pos)?;
    let value = u32::try_from(value).map_err(|_| SipError::InvalidNumber)?;
    Ok((value, pos))
}

pub(crate) fn token_list(input: &[u8]) -> Result<Vec<Vec<u8>>> {
    parse_comma_list(input, |input, pos| {
        parse_token_prefix(&input[pos..]).map(|(token, consumed)| (token, pos + consumed))
    })
}

pub(crate) fn encode_token_list(items: &[Vec<u8>]) -> Vec<u8> {
    encode_list(items, Clone::clone)
}
