//! Percent escaping, unescaping, and Sofia-SIP URL component canonization.

use crate::error::UrlError;

/// RFC 2396 reserved characters used by upstream Sofia-SIP.
pub const URL_RESERVED_CHARS: &str = ";/?:@&=+$,";
pub(crate) const DELIMS: &[u8] = b"<>#%\"";
pub(crate) const UNWISE: &[u8] = b"{}|\\^[]`";
pub(crate) const EXCLUDED: &[u8] = b";/?:@&=+$,<>#%\"{}|\\^[]`";

fn c_prefix(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&byte| byte == 0) {
        Some(nul) => &bytes[..nul],
        None => bytes,
    }
}

const fn new_mask() -> [bool; 256] {
    let mut excluded = [false; 256];
    let mut index = 0;
    while index < 256 {
        if index <= b' ' as usize || index >= 0x7f {
            excluded[index] = true;
        }
        index += 1;
    }
    excluded
}

const fn mask_with(mut mask: [bool; 256], bytes: &[u8]) -> [bool; 256] {
    let mut index = 0;
    while index < bytes.len() {
        mask[bytes[index] as usize] = true;
        index += 1;
    }
    mask
}

const fn build_reserved_mask() -> [bool; 256] {
    mask_with(new_mask(), EXCLUDED)
}

const fn build_uric_mask() -> [bool; 256] {
    mask_with(mask_with(new_mask(), DELIMS), UNWISE)
}

static RESERVED_MASK: [bool; 256] = build_reserved_mask();
static URIC_MASK: [bool; 256] = build_uric_mask();

fn add_bytes(mask: &mut [bool; 256], bytes: &[u8]) {
    for &byte in bytes {
        mask[usize::from(byte)] = true;
    }
}

fn remove_bytes(mask: &mut [bool; 256], bytes: &[u8]) {
    for &byte in bytes {
        mask[usize::from(byte)] = false;
    }
}

/// Mask corresponding to upstream `RESERVED_MASK`: control and non-ASCII
/// bytes plus all reserved, delimiter, and unwise characters.
pub(crate) fn reserved_mask() -> &'static [bool; 256] {
    &RESERVED_MASK
}

/// Mask corresponding to upstream `URIC_MASK`: control and non-ASCII bytes
/// plus delimiters and unwise characters, but not RFC URI reserved characters.
pub(crate) fn uric_mask() -> &'static [bool; 256] {
    &URIC_MASK
}

fn escape_mask(reserved: Option<&[u8]>) -> [bool; 256] {
    match reserved {
        None => *reserved_mask(),
        Some(reserved) => {
            let mut mask = *uric_mask();
            add_bytes(&mut mask, reserved);
            mask
        }
    }
}

const fn hex_digit(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'A' + nibble - 10
    }
}

fn unhex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Tests whether a string contains control, non-ASCII, delimiter, unwise, or
/// RFC 2396 reserved characters, matching upstream `url_reserved_p()`.
#[must_use]
pub fn url_reserved_p(input: impl AsRef<[u8]>) -> bool {
    let mask = reserved_mask();
    c_prefix(input.as_ref())
        .iter()
        .any(|&byte| mask[usize::from(byte)])
}

/// Calculates the length of `input` after applying [`url_escape`].
///
/// When `reserved` is `None`, all upstream excluded characters are escaped.
/// When it is `Some`, only control/non-ASCII characters, delimiters, unwise
/// characters, and the explicitly supplied bytes are escaped; ordinary URI
/// reserved characters remain unescaped unless present in `reserved`.
#[must_use]
pub fn url_esclen(input: impl AsRef<[u8]>, reserved: Option<&str>) -> usize {
    let mask = escape_mask(reserved.map(str::as_bytes));
    c_prefix(input.as_ref())
        .iter()
        .map(|&byte| if mask[usize::from(byte)] { 3 } else { 1 })
        .sum()
}

/// Escapes a byte string using uppercase percent-encoded octets.
///
/// The returned string is ASCII. See [`url_esclen`] for the exact meaning of
/// the optional reserved set.
#[must_use]
pub fn url_escape(input: impl AsRef<[u8]>, reserved: Option<&str>) -> String {
    let mask = escape_mask(reserved.map(str::as_bytes));
    let input = c_prefix(input.as_ref());
    let mut output = String::with_capacity(input.len());

    for &byte in input {
        if mask[usize::from(byte)] {
            output.push('%');
            output.push(char::from(hex_digit(byte >> 4)));
            output.push(char::from(hex_digit(byte & 15)));
        } else {
            output.push(char::from(byte));
        }
    }

    output
}

/// Unescapes at most `max_len` input bytes, returning the decoded bytes.
///
/// Only complete `%xx` triplets with two hexadecimal digits are decoded;
/// malformed or truncated sequences are copied literally. Embedded NUL bytes
/// terminate the input as they do in the upstream C API.
#[must_use]
pub fn url_unescape_to(input: impl AsRef<[u8]>, max_len: usize) -> Vec<u8> {
    let input = c_prefix(input.as_ref());
    let max_len = max_len.min(input.len());
    let mut output = Vec::with_capacity(max_len);
    let mut index = 0;

    while index < max_len {
        let mut byte = input[index];
        index += 1;

        if byte == b'%' && index + 1 < max_len {
            if let (Some(high), Some(low)) = (unhex(input[index]), unhex(input[index + 1])) {
                byte = (high << 4) | low;
                index += 2;
            }
        }

        output.push(byte);
    }

    output
}

/// Unescapes a percent-encoded byte string.
#[must_use]
pub fn url_unescape(input: impl AsRef<[u8]>) -> Vec<u8> {
    let input = c_prefix(input.as_ref());
    url_unescape_to(input, input.len())
}

fn syn33_contains(syn33: &[u8], byte: u8) -> bool {
    syn33.contains(&byte)
}

/// Canonizes a URL component using Sofia-SIP's unusual in-place scanner
/// behavior.
///
/// Upstream canonization is normally performed in place. Its fast path copies
/// the prefix before the first `%` without validating it; validation of raw
/// excluded bytes begins only at the first percent sign. This quirk is part of
/// the observable behavior exercised by `torture_url.c` (for example, `#` in
/// a SIP user part), so it is reproduced deliberately.
pub(crate) fn canonize_with_mask(
    input: &[u8],
    component: &'static str,
    mask: &[bool; 256],
    syn33: &[u8],
    validate_unescaped: bool,
) -> Result<Vec<u8>, UrlError> {
    // Internal callers truncate their complete input at NUL once before
    // splitting it into URL components, so components cannot contain NUL.
    debug_assert!(!input.contains(&0));
    let mut output = Vec::with_capacity(input.len());
    let prefix_end = input
        .iter()
        .position(|byte| *byte == b'%')
        .unwrap_or(input.len());
    output.extend_from_slice(&input[..prefix_end]);
    let mut index = prefix_end;

    while index < input.len() {
        let byte = input[index];
        if byte != b'%' {
            let start = index;
            while index < input.len() && input[index] != b'%' {
                let byte = input[index];
                if validate_unescaped && !syn33_contains(syn33, byte) && mask[usize::from(byte)] {
                    return Err(UrlError::InvalidCharacter { component });
                }
                index += 1;
            }
            output.extend_from_slice(&input[start..index]);
            continue;
        }

        if index + 2 >= input.len() {
            return Err(UrlError::InvalidPercentEscape { component });
        }
        let high = unhex(input[index + 1]).ok_or(UrlError::InvalidPercentEscape { component })?;
        let low = unhex(input[index + 2]).ok_or(UrlError::InvalidPercentEscape { component })?;
        let decoded = (high << 4) | low;

        if !mask[usize::from(decoded)] {
            output.push(decoded);
        } else {
            output.push(b'%');
            output.push(hex_digit(high));
            output.push(hex_digit(low));
        }
        index += 3;
    }

    Ok(output)
}

/// Canonizes with the full reserved mask after removing `allowed` bytes from
/// the excluded set. Bytes in `syn33` are permitted raw but are not decoded
/// from percent-encoded form, exactly as upstream's `syn33` bitmask behaves.
pub(crate) fn canonize(
    input: &[u8],
    component: &'static str,
    allowed: &[u8],
    syn33: &[u8],
) -> Result<Vec<u8>, UrlError> {
    let mut mask = *reserved_mask();
    remove_bytes(&mut mask, allowed);
    canonize_with_mask(input, component, &mask, syn33, true)
}

/// Canonizes with an explicit mask using upstream validation semantics.
pub(crate) fn canonize2(
    input: &[u8],
    component: &'static str,
    mask: &[bool; 256],
) -> Result<Vec<u8>, UrlError> {
    canonize_with_mask(input, component, mask, &[], true)
}

/// Canonizes like upstream `url_canonize3()`: malformed escapes still fail,
/// but unescaped bytes are copied without reserved-character validation.
pub(crate) fn canonize3(
    input: &[u8],
    component: &'static str,
    mask: &[bool; 256],
) -> Result<Vec<u8>, UrlError> {
    canonize_with_mask(input, component, mask, &[], false)
}

pub(crate) fn bytes_to_string(bytes: Vec<u8>, component: &'static str) -> Result<String, UrlError> {
    String::from_utf8(bytes).map_err(|_| UrlError::InvalidCharacter { component })
}
