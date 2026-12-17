//! Byte-span scanners for HTTP-like protocol grammars.
//!
//! A span is the length of the valid prefix in bytes. Span functions do not
//! require the complete input to be valid; trailing bytes are left for the
//! caller, matching upstream `strspn`-style scanners.

use crate::classes::{
    is_alphanum, is_crlf, is_digit, is_hexdigit, is_hnv_unreserved, is_lws, is_param, is_password,
    is_unreserved, is_uric, is_user, is_userinfo, is_word, is_ws, BNF_ALPHA, BNF_LWS, BNF_SAFE,
    BNF_TABLE, BNF_TOKEN,
};
use crate::input::{byte_at, BnfInput};

fn map_span(input: impl BnfInput, f: impl FnOnce(&[u8]) -> usize) -> usize {
    // Positive byte-class predicates stop at NUL naturally; negated
    // whitespace predicates test it explicitly at their call sites. Avoiding
    // a separate C-prefix scan keeps token-sized inputs cheap.
    match input.as_bnf_bytes() {
        Some(bytes) => f(bytes),
        None => 0,
    }
}

fn span_while(bytes: &[u8], mut predicate: impl FnMut(u8) -> bool) -> usize {
    bytes.iter().take_while(|&&b| predicate(b)).count()
}

/// Returns the length of the initial space/horizontal-tab run.
#[must_use]
pub fn span_ws(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, is_ws))
}

/// Returns the length before the first space or horizontal tab.
#[must_use]
pub fn span_non_ws(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, |c| c != 0 && !is_ws(c)))
}

/// Returns the length of the initial CR/LF run.
///
/// This is a character-class span, like [`span_ws`]. Parsers requiring the
/// exact two-byte CRLF production should check for `"\r\n"` explicitly.
#[must_use]
pub fn span_crlf(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, is_crlf))
}

/// Returns the length before the first CR or LF.
#[must_use]
pub fn span_non_crlf(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, |c| c != 0 && !is_crlf(c)))
}

/// Returns the length before the first linear-whitespace byte.
#[must_use]
pub fn span_non_lws(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, |c| c != 0 && !is_lws(c)))
}

/// Returns the length of one upstream Sofia-SIP linear-whitespace sequence.
///
/// This is a direct port of upstream `span_lws`: it first consumes spaces and
/// tabs, then accepts at most one CR and one LF in that order when followed by
/// a space or tab. As in upstream, a bare LF can also act as the line break.
#[must_use]
pub fn span_lws(input: impl BnfInput) -> usize {
    map_span(input, |s| {
        let mut e = span_while(s, is_ws);
        let mut i = 0usize;

        if byte_at(s, e) == b'\r' {
            i += 1;
        }
        if byte_at(s, e + i) == b'\n' {
            i += 1;
        }
        if is_ws(byte_at(s, e + i)) {
            e += i + span_while(&s[(e + i).min(s.len())..], is_ws);
        }

        e
    })
}

/// Returns the length of optional SIP separating whitespace.
///
/// RFC 3261 defines `SWS = [LWS]`, so this uses the same grammar-sensitive
/// scan as [`span_lws`].
#[must_use]
pub fn span_sws(input: impl BnfInput) -> usize {
    span_lws(input)
}

/// Returns the length of the initial upstream-token or linear-whitespace run.
#[must_use]
pub fn span_token_lws(input: impl BnfInput) -> usize {
    map_span(input, |b| {
        span_while(b, |c| BNF_TABLE[c as usize] & (BNF_TOKEN | BNF_LWS) != 0)
    })
}

/// Returns the length of the initial upstream-token run.
///
/// This uses the exact upstream table behavior; see [`crate::is_token`] for
/// its documented `$` compatibility quirk.
#[must_use]
pub fn span_token(input: impl BnfInput) -> usize {
    map_span(input, |b| {
        span_while(b, |c| BNF_TABLE[c as usize] & BNF_TOKEN != 0)
    })
}

/// Returns the length of the initial strict RFC 3261 token run.
#[must_use]
pub fn span_rfc3261_token(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, crate::is_rfc3261_token))
}

/// Returns the length of the initial ASCII alphabetic run.
#[must_use]
pub fn span_alpha(input: impl BnfInput) -> usize {
    map_span(input, |b| {
        span_while(b, |c| BNF_TABLE[c as usize] & BNF_ALPHA != 0)
    })
}

/// Returns the length of the initial decimal-digit run.
#[must_use]
pub fn span_digit(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, is_digit))
}

/// Returns the length of the initial hexadecimal-digit run.
#[must_use]
pub fn span_hexdigit(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, is_hexdigit))
}

/// Returns the length of the initial RTSP alphanumeric/safe-token run.
///
/// This is a direct table-mask port of upstream `span_alpha_digit_safe`.
#[must_use]
pub fn span_alpha_digit_safe(input: impl BnfInput) -> usize {
    map_span(input, |b| {
        span_while(b, |c| BNF_TABLE[c as usize] & (BNF_ALPHA | BNF_SAFE) != 0)
    })
}

/// Returns the length of the initial upstream SIP/HTTP parameter-value run.
#[must_use]
pub fn span_param(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, is_param))
}

/// Returns the length of the initial Sofia-SIP `word` run.
#[must_use]
pub fn span_word(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, is_word))
}

/// Returns the length of the initial upstream unreserved-character run.
///
/// This uses the Sofia/RFC 2396 class in which `%` is included as an escape
/// introducer. It does not validate that two hexadecimal digits follow `%`.
#[must_use]
pub fn span_unreserved(input: impl BnfInput) -> usize {
    map_span(input, |b| span_while(b, is_unreserved))
}

/// Returns the length of a double-quoted string, including both quotes.
///
/// A backslash quotes the following byte. The function returns zero when the
/// input does not start with a quote or when the closing quote is missing,
/// matching upstream `span_quoted`.
#[must_use]
pub fn span_quoted(input: impl BnfInput) -> usize {
    map_span(input, |s| {
        if byte_at(s, 0) != b'"' {
            return 0;
        }

        let mut i = 1usize;
        while i < s.len() {
            // Stop at a NUL as well as at the bytes special to quoted strings.
            // Searching only as far as the next special byte avoids scanning
            // the remainder of a long header after the closing quote.
            let Some(relative) = memchr::memchr3(b'\\', b'"', 0, &s[i..]) else {
                return 0;
            };
            i += relative;
            match s[i] {
                b'"' => return i + 1,
                0 => return 0,
                _ => {
                    i += 1;
                    if i >= s.len() || s[i] == 0 {
                        return 0;
                    }
                    i += 1;
                }
            }
        }
        0
    })
}

/// Returns the length of an RFC 2616-style comment, including parentheses.
///
/// Comments may nest and a backslash quotes the following byte. The function
/// returns zero when the input does not start with `(` or when the comment is
/// unterminated. Like upstream Sofia-SIP scanners, this byte-level port is
/// lenient about control bytes inside comments.
#[must_use]
pub fn span_comment(input: impl BnfInput) -> usize {
    map_span(input, |s| {
        if byte_at(s, 0) != b'(' {
            return 0;
        }

        let mut depth = 1usize;
        let mut i = 1usize;
        while i < s.len() {
            match s[i] {
                0 => return 0,
                b'\\' => {
                    i += 1;
                    if i >= s.len() || s[i] == 0 {
                        return 0;
                    }
                    i += 1;
                }
                b'(' => {
                    depth += 1;
                    i += 1;
                }
                b')' => {
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        return i;
                    }
                }
                _ => i += 1,
            }
        }

        0
    })
}

/// Returns the length of an RFC 2396 `uric` prefix.
///
/// Unlike [`span_unreserved`], this validates `%` escapes contextually: `%`
/// must be followed by two hexadecimal digits. If an incomplete or invalid
/// escape is encountered, the returned span ends before its `%`.
#[must_use]
pub fn span_uric(input: impl BnfInput) -> usize {
    map_span(input, |s| {
        let mut i = 0usize;

        while i < s.len() {
            if s[i] == b'%' {
                if i + 2 >= s.len() || !is_hexdigit(s[i + 1]) || !is_hexdigit(s[i + 2]) {
                    break;
                }
                i += 3;
            } else if is_uric(s[i]) {
                i += 1;
            } else {
                break;
            }
        }

        i
    })
}

/// Returns the length of a SIP userinfo prefix, validating `%` escapes.
#[must_use]
pub fn span_userinfo(input: impl BnfInput) -> usize {
    span_percent_encoded_class(input, is_userinfo)
}

/// Returns the length of a SIP user production prefix, validating `%` escapes.
#[must_use]
pub fn span_user(input: impl BnfInput) -> usize {
    span_percent_encoded_class(input, is_user)
}

/// Returns the length of a SIP password prefix, validating `%` escapes.
#[must_use]
pub fn span_password(input: impl BnfInput) -> usize {
    span_percent_encoded_class(input, is_password)
}

/// Returns the length of a header-name/value character prefix, validating `%`
/// escapes. The admitted byte classes are RFC 3261 `hnv-unreserved`,
/// unreserved, and escaped octets.
#[must_use]
pub fn span_hnv(input: impl BnfInput) -> usize {
    span_percent_encoded_class(input, |c| {
        is_hnv_unreserved(c)
            || is_alphanum(c)
            || matches!(
                c,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            )
    })
}

fn span_percent_encoded_class(input: impl BnfInput, predicate: impl Fn(u8) -> bool) -> usize {
    map_span(input, |s| {
        let mut i = 0usize;

        while i < s.len() {
            if s[i] == b'%' {
                if i + 2 >= s.len() || !is_hexdigit(s[i + 1]) || !is_hexdigit(s[i + 2]) {
                    break;
                }
                i += 3;
            } else if predicate(s[i]) {
                i += 1;
            } else {
                break;
            }
        }

        i
    })
}

/// Returns the length of the initial RFC 2396 URL-scheme character run.
///
/// This is a direct `strspn` equivalent and does not enforce the RFC rule
/// that the first scheme byte must be alphabetic.
#[must_use]
pub fn span_url_scheme(input: impl BnfInput) -> usize {
    map_span(input, |b| {
        span_while(b, |c| is_alphanum(c) || matches!(c, b'+' | b'-' | b'.'))
    })
}
