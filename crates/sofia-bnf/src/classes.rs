//! Byte classification tables and predicates for HTTP-like protocol grammars.
//!
//! The [`BNF_TABLE`] entries and the predicates that are direct counterparts of
//! macros in upstream `sofia-sip/bnf.h` intentionally preserve upstream bit
//! combinations, including places where those bits are broader than the formal
//! RFC grammar. Strict RFC 3986 helpers are provided with explicit names.

/// Whitespace character flag (space or horizontal tab).
pub const BNF_WS: u8 = 1;
/// Line-ending character flag (CR or LF).
pub const BNF_CRLF: u8 = 2;
/// Linear-whitespace mask. This is intentionally the union of [`BNF_WS`] and
/// [`BNF_CRLF`], as in upstream Sofia-SIP.
pub const BNF_LWS: u8 = BNF_WS | BNF_CRLF;
/// ASCII alphabetic character flag.
pub const BNF_ALPHA: u8 = 4;
/// RTSP-safe character flag.
pub const BNF_SAFE: u8 = 8;
/// URL mark/unreserved helper flag.
pub const BNF_MARK: u8 = 16;
/// URL unreserved mask.
pub const BNF_UNRESERVED: u8 = BNF_ALPHA | BNF_MARK;
/// SIP separator flag.
pub const BNF_SEPARATOR: u8 = 32;
/// Non-alphabetic SIP token flag. Upstream includes [`BNF_SAFE`] in this value.
pub const BNF_TOKEN0: u8 = 64 | BNF_SAFE;
/// SIP token mask.
pub const BNF_TOKEN: u8 = BNF_TOKEN0 | BNF_ALPHA;
/// Non-token SIP parameter-value flag.
pub const BNF_PARAM0: u8 = 128;
/// SIP/HTTP parameter-value mask.
pub const BNF_PARAM: u8 = BNF_TOKEN | BNF_PARAM0;

const DIGIT_CLASS: u8 = BNF_MARK | BNF_TOKEN0 | BNF_SAFE;
const MTOK: u8 = BNF_MARK | BNF_TOKEN0;
const SMTOK: u8 = BNF_MARK | BNF_TOKEN0 | BNF_SAFE;
const MSEP: u8 = BNF_MARK | BNF_SEPARATOR;
const PSEP: u8 = BNF_PARAM0 | BNF_SEPARATOR;

const fn build_bnf_table() -> [u8; 256] {
    let mut table = [0u8; 256];

    table[b'\t' as usize] = BNF_WS;
    table[b'\n' as usize] = BNF_CRLF;
    table[b'\r' as usize] = BNF_CRLF;
    table[b' ' as usize] = BNF_WS;

    table[b'!' as usize] = MTOK;
    table[b'"' as usize] = BNF_SEPARATOR;
    table[b'$' as usize] = BNF_SAFE;
    table[b'%' as usize] = MTOK;
    table[b'\'' as usize] = MTOK;
    table[b'(' as usize] = MSEP;
    table[b')' as usize] = MSEP;
    table[b'*' as usize] = MTOK;
    table[b'+' as usize] = BNF_TOKEN0;
    table[b',' as usize] = BNF_SEPARATOR;
    table[b'-' as usize] = SMTOK;
    table[b'.' as usize] = SMTOK;
    table[b'/' as usize] = PSEP;

    let mut c = b'0';
    while c <= b'9' {
        table[c as usize] = DIGIT_CLASS;
        c += 1;
    }

    table[b':' as usize] = PSEP;
    table[b';' as usize] = BNF_SEPARATOR;
    table[b'<' as usize] = BNF_SEPARATOR;
    table[b'=' as usize] = BNF_SEPARATOR;
    table[b'>' as usize] = BNF_SEPARATOR;
    table[b'?' as usize] = BNF_SEPARATOR;
    table[b'@' as usize] = BNF_SEPARATOR;

    c = b'A';
    while c <= b'Z' {
        table[c as usize] = BNF_ALPHA;
        c += 1;
    }

    table[b'[' as usize] = PSEP;
    table[b'\\' as usize] = BNF_SEPARATOR;
    table[b']' as usize] = PSEP;
    table[b'_' as usize] = SMTOK;
    table[b'`' as usize] = BNF_TOKEN0;

    c = b'a';
    while c <= b'z' {
        table[c as usize] = BNF_ALPHA;
        c += 1;
    }

    table[b'{' as usize] = BNF_SEPARATOR;
    table[b'}' as usize] = BNF_SEPARATOR;
    table[b'~' as usize] = MTOK;

    table
}

/// Character-class table ported byte-for-byte from upstream `_bnf_table`.
///
/// Only ASCII entries are nonzero. Because upstream class bits overlap, a bit
/// mask test can be broader than the corresponding RFC production. Notably,
/// `$` tests as a token byte and `%` tests as an unreserved byte when the
/// direct upstream masks are used. The predicate documentation calls out these
/// compatibility behaviors.
pub const BNF_TABLE: [u8; 256] = build_bnf_table();

/// SIP token characters from RFC 3261, excluding the upstream table's `$`
/// leakage.
pub const SIP_TOKEN_CHARS: &[u8] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-.!%*_+`'~";
/// SIP separator characters from RFC 3261.
pub const SIP_SEPARATOR_CHARS: &[u8] = b"()<>@,;:\\\"/[]?={} \t";
/// Additional characters permitted by Sofia-SIP's `word` production.
pub const SIP_WORD_CHARS: &[u8] = b"()<>:\\\"/[]?{}";
/// RFC 2396 mark characters.
pub const URL_MARK_CHARS: &[u8] = b"-_.!~*'()";
/// RFC 2396 reserved characters.
pub const URL_RESERVED_CHARS: &[u8] = b";/?:@&=+$,";
/// RFC 3986 unreserved characters.
pub const RFC3986_UNRESERVED_CHARS: &[u8] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-._~";
/// RFC 3986 reserved characters.
pub const RFC3986_RESERVED_CHARS: &[u8] = b":/?#[]@!$&'()*+,;=";

#[inline]
const fn class(c: u8) -> u8 {
    BNF_TABLE[c as usize]
}

/// Returns true for an ASCII alphabetic byte (`A-Z` or `a-z`).
#[inline]
#[must_use]
pub const fn is_alpha(c: u8) -> bool {
    class(c) & BNF_ALPHA != 0
}

/// Returns true for an ASCII decimal digit byte.
#[inline]
#[must_use]
pub const fn is_digit(c: u8) -> bool {
    c >= b'0' && c <= b'9'
}

/// Returns true for an ASCII hexadecimal digit byte.
#[inline]
#[must_use]
pub const fn is_hexdigit(c: u8) -> bool {
    is_digit(c) || (c >= b'A' && c <= b'F') || (c >= b'a' && c <= b'f')
}

/// Alias for [`is_hexdigit`] matching the upstream `IS_HEX` name more closely.
#[inline]
#[must_use]
pub const fn is_hex(c: u8) -> bool {
    is_hexdigit(c)
}

/// Returns true for an ASCII alphanumeric byte.
#[inline]
#[must_use]
pub const fn is_alphanum(c: u8) -> bool {
    is_digit(c) || is_alpha(c)
}

/// Returns true when the upstream `bnf_mark` bit is present.
///
/// In the upstream table this includes RFC 2396 mark characters, `%`, and
/// decimal digits. Use [`is_rfc3986_mark`] for the narrower RFC 3986
/// unreserved punctuation set.
#[inline]
#[must_use]
pub const fn is_mark(c: u8) -> bool {
    class(c) & BNF_MARK != 0
}

/// Returns true when the upstream `bnf_unreserved` mask matches.
///
/// This is the RFC 2396/Sofia-SIP lexical class: alphanumerics, RFC 2396 mark
/// characters, and `%` (because `%` introduces an escaped octet).
#[inline]
#[must_use]
pub const fn is_unreserved(c: u8) -> bool {
    class(c) & BNF_UNRESERVED != 0
}

/// Direct port of upstream `IS_RESERVED`.
///
/// Upstream defines this as any nonzero byte that is not in its unreserved
/// class, which is much broader than the RFC's `reserved` production. Use
/// [`is_rfc3986_reserved`] or [`is_uri_reserved`] for a strict character-set
/// test.
#[inline]
#[must_use]
pub const fn is_reserved(c: u8) -> bool {
    c != 0 && !is_unreserved(c)
}

/// Returns true for an RFC 2396 `uric` byte, treating `%` as the start of an
/// escaped octet.
///
/// The union is RFC 2396 reserved (`;/?:@&=+$,`), alphanumerics, mark
/// characters (`-_.!~*'()`), and `%`. Escape-pair validity is contextual and is
/// enforced by [`crate::span_uric`].
#[inline]
#[must_use]
pub const fn is_uric(c: u8) -> bool {
    is_alphanum(c)
        || matches!(
            c,
            b';' | b'/' | b'?' | b':' | b'@' | b'&' | b'=' | b'+' | b'$' | b','
        )
        || matches!(
            c,
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' | b'%'
        )
}

/// Returns true when the upstream token mask matches.
///
/// Compatibility note: because upstream `bnf_token` includes the `bnf_safe`
/// bit, `$` also returns true even though `$` is not part of the RFC 3261
/// `token` production. [`is_rfc3261_token`] is the strict RFC predicate.
#[inline]
#[must_use]
pub const fn is_token(c: u8) -> bool {
    class(c) & BNF_TOKEN != 0
}

/// Strict RFC 3261 token-byte predicate.
#[inline]
#[must_use]
pub const fn is_rfc3261_token(c: u8) -> bool {
    is_alphanum(c)
        || matches!(
            c,
            b'-' | b'.' | b'!' | b'%' | b'*' | b'_' | b'+' | b'`' | b'\'' | b'~'
        )
}

/// Returns true when the upstream SIP/HTTP parameter-value mask matches.
///
/// As in upstream, this admits token bytes plus `[`, `]`, `:`, and `/` (and,
/// because of the table-bit overlap described for [`is_token`], `$`).
#[inline]
#[must_use]
pub const fn is_param(c: u8) -> bool {
    class(c) & BNF_PARAM != 0
}

/// Returns true for a byte in Sofia-SIP's `word` production.
#[inline]
#[must_use]
pub const fn is_word(c: u8) -> bool {
    c != 0
        && (is_token(c)
            || matches!(
                c,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'{'
                    | b'}'
            ))
}

/// Returns true for CR or LF.
#[inline]
#[must_use]
pub const fn is_crlf(c: u8) -> bool {
    c == b'\r' || c == b'\n'
}

/// Returns true for space or horizontal tab.
#[inline]
#[must_use]
pub const fn is_ws(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

/// Returns true for linear whitespace: space, horizontal tab, CR, or LF.
#[inline]
#[must_use]
pub const fn is_lws(c: u8) -> bool {
    is_ws(c) || is_crlf(c)
}

/// Returns true for bytes comprising SIP separating whitespace.
///
/// RFC 3261 defines `SWS = [LWS]`; at the byte-predicate level this is the
/// same class as [`is_lws`].
#[inline]
#[must_use]
pub const fn is_sws(c: u8) -> bool {
    is_lws(c)
}

/// Returns true for a nonzero byte that is not space or horizontal tab.
#[inline]
#[must_use]
pub const fn is_non_ws(c: u8) -> bool {
    c != 0 && !is_ws(c)
}

/// Returns true for a nonzero byte that is not linear whitespace.
#[inline]
#[must_use]
pub const fn is_non_lws(c: u8) -> bool {
    c != 0 && !is_lws(c)
}

/// Returns true for bytes valid in SIP header names/values outside normal
/// unreserved characters: `[`, `]`, `/`, `?`, `:`, `+`, or `$`.
#[inline]
#[must_use]
pub const fn is_hnv_unreserved(c: u8) -> bool {
    matches!(c, b'[' | b']' | b'/' | b'?' | b':' | b'+' | b'$')
}

/// Returns true for a byte allowed by the RFC 3261 SIP `user` production.
///
/// `%` is included as the introducer of an escaped octet. Contextual escape
/// validation belongs to parsers spanning a complete user value.
#[inline]
#[must_use]
pub const fn is_user(c: u8) -> bool {
    is_alphanum(c)
        || matches!(
            c,
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' | b'%'
        )
        || matches!(c, b'&' | b'=' | b'+' | b'$' | b',' | b';' | b'?' | b'/')
}

/// Returns true for a byte that can occur in a SIP userinfo component.
///
/// Userinfo consists of the user production, an optional `:` password
/// separator, and password bytes. Every password byte is already part of the
/// SIP user set, so the byte-level class is [`is_user`] plus `:`. Structural
/// constraints (at most one separator and the `@` terminator) belong to the
/// containing parser.
#[inline]
#[must_use]
pub const fn is_userinfo(c: u8) -> bool {
    is_user(c) || c == b':'
}

/// Strict RFC 3986 userinfo-byte predicate.
///
/// This modern class is `unreserved / pct-encoded / sub-delims / ":"`; `%` is
/// included as the escape introducer.
#[inline]
#[must_use]
pub const fn is_rfc3986_userinfo(c: u8) -> bool {
    is_rfc3986_unreserved(c)
        || c == b'%'
        || matches!(
            c,
            b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':'
        )
}

/// Returns true for a byte allowed by the RFC 3261 SIP `password` production.
///
/// `%` is included as the introducer of an escaped octet.
#[inline]
#[must_use]
pub const fn is_password(c: u8) -> bool {
    is_alphanum(c)
        || matches!(
            c,
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' | b'%'
        )
        || matches!(c, b'&' | b'=' | b'+' | b'$' | b',')
}

/// Strict RFC 3986 unreserved-byte predicate.
#[inline]
#[must_use]
pub const fn is_rfc3986_unreserved(c: u8) -> bool {
    is_alphanum(c) || matches!(c, b'-' | b'.' | b'_' | b'~')
}

/// Strict RFC 3986 reserved-byte predicate.
#[inline]
#[must_use]
pub const fn is_rfc3986_reserved(c: u8) -> bool {
    matches!(
        c,
        b':' | b'/'
            | b'?'
            | b'#'
            | b'['
            | b']'
            | b'@'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
    )
}

/// RFC 2396 reserved-byte predicate.
#[inline]
#[must_use]
pub const fn is_uri_reserved(c: u8) -> bool {
    matches!(
        c,
        b';' | b'/' | b'?' | b':' | b'@' | b'&' | b'=' | b'+' | b'$' | b','
    )
}

/// Strict RFC 2396 mark-byte predicate (`-`, `_`, `.`, `!`, `~`, `*`, `'`,
/// `(`, `)`).
#[inline]
#[must_use]
pub const fn is_url_mark(c: u8) -> bool {
    matches!(
        c,
        b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
    )
}

/// RFC 3986 punctuation from the unreserved production (`-`, `.`, `_`, `~`).
///
/// RFC 3986 no longer uses the RFC 2396 term `mark`; this helper has an
/// explicit RFC name to avoid confusion with upstream [`is_mark`].
#[inline]
#[must_use]
pub const fn is_rfc3986_mark(c: u8) -> bool {
    matches!(c, b'-' | b'.' | b'_' | b'~')
}
