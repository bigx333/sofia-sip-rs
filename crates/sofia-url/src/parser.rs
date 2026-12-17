//! Sofia-SIP-compatible URL parser.
//!
//! This is a safe, owning port of upstream `url_d()`. The C parser mutates
//! the input buffer in place; this implementation tracks byte spans instead
//! and canonizes each component into owned strings.

use crate::error::UrlError;
use crate::escape::{bytes_to_string, canonize, canonize2, canonize3, reserved_mask, uric_mask};
use crate::scheme::UrlScheme;
use crate::url::Url;

const SIP_USER_UNRESERVED: &[u8] = b"&=+$,;?/";
const SIP_PASS_UNRESERVED: &[u8] = b"&=+$,";
const USER_UNRESERVED: &[u8] = b"&=+$,;";
const PASS_UNRESERVED: &[u8] = b"&=+$,;:";
const PATH_DECODE_UNRESERVED: &[u8] = b":&+$";
const PARAM_DECODE_UNRESERVED: &[u8] = b"/:&+$";
const PATH_SYNTAX_CHARS: &[u8] = b"/;=@,";
const PARAM_SYNTAX_CHARS: &[u8] = b";=@,";

fn c_prefix(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&byte| byte == 0) {
        Some(nul) => &bytes[..nul],
        None => bytes,
    }
}

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

const fn delimiter_mask(delimiters: &[u8]) -> u128 {
    let mut mask = 0u128;
    let mut index = 0;
    while index < delimiters.len() {
        mask |= 1u128 << delimiters[index];
        index += 1;
    }
    mask
}

fn cspn(bytes: &[u8], start: usize, delimiters: &[u8]) -> usize {
    if start >= bytes.len() {
        return 0;
    }
    // URL syntax delimiters are ASCII, so one u128 bitset covers them all.
    debug_assert!(delimiters.iter().all(|byte| *byte < 128));
    let mask = delimiter_mask(delimiters);
    bytes[start..]
        .iter()
        .position(|&byte| byte < 128 && mask & (1u128 << byte) != 0)
        .unwrap_or(bytes.len() - start)
}

fn find_suffix_end(bytes: &[u8], start: usize, delimiters: &[u8]) -> usize {
    start + cspn(bytes, start, delimiters)
}

fn split_suffix<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    rest: &mut u8,
    delimiters: &[u8],
) -> Option<&'a [u8]> {
    if *rest == 0 {
        return None;
    }

    let start = *cursor;
    let end = find_suffix_end(bytes, start, delimiters);
    *rest = byte_at(bytes, end);
    *cursor = if *rest == 0 { end } else { end + 1 };
    Some(&bytes[start..end])
}

fn string_component(bytes: Vec<u8>, component: &'static str) -> Result<Option<String>, UrlError> {
    bytes_to_string(bytes, component).map(Some)
}

/// Parses a URL using the behavior of upstream Sofia-SIP `url_d()`.
///
/// The parser is intentionally permissive in the same places as upstream:
/// it does not DNS-validate host names, preserves bracketed IPv6 references
/// as written, accepts empty authorities for non-SIP schemes, and retains
/// percent-encoded forms of bytes that are reserved in a given component.
pub fn parse_url(input: &str) -> Result<Url, UrlError> {
    let bytes = c_prefix(input.as_bytes());

    if bytes == b"*" {
        return Ok(Url::any());
    }

    let mut position = 0usize;
    let mut scheme = UrlScheme::Unknown;
    let mut scheme_text = None;

    let scheme_len = cspn(bytes, 0, b":/?#");
    if scheme_len != 0 && byte_at(bytes, scheme_len) == b':' {
        let canonized_scheme = canonize(&bytes[..scheme_len], "scheme", b"+", &[])?;
        let canonized_scheme = bytes_to_string(canonized_scheme, "scheme")?;
        // Upstream never rejects a scheme for its characters: anything that
        // canonizes successfully becomes url_unknown there, which this port
        // represents as Custom. Only malformed percent escapes (reported by
        // canonize above) make the URL invalid.
        scheme = UrlScheme::classify(&canonized_scheme)
            .unwrap_or_else(|| UrlScheme::Custom(canonized_scheme.clone()));
        scheme_text = Some(canonized_scheme);
        position = scheme_len + 1;
    }

    let start = position;
    let mut root = false;
    let mut user_span: Option<(usize, usize)> = None;
    let mut host_span: Option<(usize, usize)> = None;
    let end;

    // Upstream distinguishes url_unknown (valid but unrecognized scheme)
    // from url_invalid (scheme text outside the unreserved span). Invalid
    // schemes parse as opaque and scan only for a fragment.
    let invalid_scheme = scheme.is_upstream_invalid();
    let have_authority = !scheme.is_opaque() && !invalid_scheme;

    if scheme.is_sip() {
        let mut n = cspn(bytes, start, b"@/;?#");
        let p = cspn(bytes, start + n, b"@");
        let mut host_start = start;

        if byte_at(bytes, start + n + p) == b'@' {
            n += p;
            user_span = Some((start, start + n));
            host_start = start + n + 1;
        }

        n += cspn(bytes, start + n, b"/;?#");
        end = start + n;
        host_span = Some((host_start, end));
    } else if have_authority {
        if scheme == UrlScheme::Wv {
            let mut n = cspn(bytes, start, b"@#?;");
            if byte_at(bytes, start + n) == b'@' {
                user_span = Some((start, start + n));
                let host_start = start + n + 1;
                n += cspn(bytes, start + n, b";?#");
                end = start + n;
                host_span = Some((host_start, end));
            } else {
                end = start + n;
                host_span = Some((start, end));
            }
        } else if byte_at(bytes, start) == b'/' && byte_at(bytes, start + 1) != b'/' {
            root = true;
            end = start;
        } else {
            let authority_start;
            let first_delimiters: &[u8];
            if byte_at(bytes, start) == b'/' && byte_at(bytes, start + 1) == b'/' {
                root = true;
                authority_start = start + 2;
                first_delimiters = b"/?#@[]";
            } else {
                authority_start = start;
                first_delimiters = b"@;/?#";
            }

            let mut n = cspn(bytes, authority_start, first_delimiters);
            let mut host_start = authority_start;
            if byte_at(bytes, authority_start + n) == b'@' {
                user_span = Some((authority_start, authority_start + n));
                host_start = authority_start + n + 1;
            }

            // Upstream scans for the authority end unconditionally: for a
            // bracketed IPv6 literal the first scan stops at `[` and this
            // second scan consumes the rest of the host.
            n += cspn(bytes, authority_start + n, b";/?#");
            end = authority_start + n;
            host_span = Some((host_start, end));
        }
    } else {
        // Opaque URLs have no authority. Valid opaque schemes scan for
        // path, parameters, query, or fragment; upstream url_invalid scans
        // for a fragment only.
        let delimiters: &[u8] = if invalid_scheme { b"#" } else { b"/;?#" };
        let n = cspn(bytes, start, delimiters);
        end = start + n;
        user_span = Some((start, end));
    }

    let mut rest = byte_at(bytes, end);
    let mut cursor = if rest == 0 { end } else { end + 1 };

    let mut user_raw = user_span.map(|(start, end)| &bytes[start..end]);
    let mut password_raw = None;
    // Upstream splits passwords for every type except url_unknown: both
    // schemeless URLs and valid unrecognized schemes keep colons in the
    // user part, while invalid-scheme URLs split them.
    let upstream_unknown_type = matches!(scheme, UrlScheme::Unknown)
        || (matches!(scheme, UrlScheme::Custom(_)) && !invalid_scheme);
    if let Some(user) = user_raw {
        if !upstream_unknown_type {
            if let Some(colon) = user.iter().position(|&byte| byte == b':') {
                password_raw = Some(&user[colon + 1..]);
                user_raw = Some(&user[..colon]);
            }
        }
    }

    let mut host_raw = None;
    let mut port_raw = None;
    if let Some((host_start, authority_end)) = host_span {
        let authority = &bytes[host_start..authority_end];
        let split;

        if byte_at(authority, 0) == b'[' {
            let close = cspn(authority, 0, b"]");
            if byte_at(authority, close) == b']'
                && (close + 1 == authority.len() || byte_at(authority, close + 1) == b':')
            {
                split = close + 1;
            } else {
                return Err(UrlError::MalformedAuthority);
            }
        } else {
            split = cspn(authority, 0, b":");
        }

        if split == 0
            && matches!(
                scheme,
                UrlScheme::Sip | UrlScheme::Sips | UrlScheme::Im | UrlScheme::Pres
            )
        {
            return Err(UrlError::MissingHost);
        }

        if byte_at(authority, split) == b':' {
            host_raw = Some(&authority[..split]);
            port_raw = Some(&authority[split + 1..]);
        } else {
            host_raw = Some(authority);
        }
    }

    let mut path_raw = None;
    let mut params_raw = None;
    let mut headers_raw = None;
    let mut fragment_raw = None;

    if rest == b'/' {
        path_raw = split_suffix(bytes, &mut cursor, &mut rest, b"?#");
    }
    if rest == b';' {
        params_raw = split_suffix(bytes, &mut cursor, &mut rest, b"?#");
    }
    if rest == b'?' {
        headers_raw = split_suffix(bytes, &mut cursor, &mut rest, b"#");
    }
    if rest == b'#' {
        fragment_raw = Some(&bytes[cursor..]);
        rest = 0;
    }
    if rest != 0 {
        return Err(UrlError::MalformedSuffix);
    }

    let user = match user_raw {
        Some(raw) if scheme.is_sip() => {
            string_component(canonize(raw, "user", SIP_USER_UNRESERVED, &[])?, "user")?
        }
        Some(raw) => string_component(canonize(raw, "user", USER_UNRESERVED, &[])?, "user")?,
        None => None,
    };

    let password = match password_raw {
        Some(raw) if scheme.is_sip() => string_component(
            canonize(raw, "password", SIP_PASS_UNRESERVED, &[])?,
            "password",
        )?,
        Some(raw) => {
            string_component(canonize(raw, "password", PASS_UNRESERVED, &[])?, "password")?
        }
        None => None,
    };

    let host = match host_raw {
        Some(raw) => string_component(canonize2(raw, "host", reserved_mask())?, "host")?,
        None => None,
    };

    let port = match port_raw {
        Some(raw) => {
            let validates_port = matches!(
                scheme,
                UrlScheme::Any
                    | UrlScheme::Sip
                    | UrlScheme::Sips
                    | UrlScheme::Http
                    | UrlScheme::Https
                    | UrlScheme::Ftp
                    | UrlScheme::File
                    | UrlScheme::Rtsp
                    | UrlScheme::Rtspu
                    | UrlScheme::Ws
                    | UrlScheme::Wss
            );

            if validates_port {
                let canonized = canonize2(raw, "port", reserved_mask())?;
                let valid = canonized.is_empty()
                    || canonized == b"*"
                    || canonized.iter().all(u8::is_ascii_digit);
                if !valid {
                    return Err(UrlError::InvalidPort);
                }
                string_component(canonized, "port")?
            } else {
                bytes_to_string(raw.to_vec(), "port").map(Some)?
            }
        }
        None => None,
    };

    let path = match path_raw {
        Some(raw) => string_component(
            canonize(raw, "path", PATH_DECODE_UNRESERVED, PATH_SYNTAX_CHARS)?,
            "path",
        )?,
        None => None,
    };

    let params = match params_raw {
        Some(raw) => string_component(
            canonize(raw, "params", PARAM_DECODE_UNRESERVED, PARAM_SYNTAX_CHARS)?,
            "params",
        )?,
        None => None,
    };

    let headers = match headers_raw {
        Some(raw) => string_component(canonize3(raw, "headers", reserved_mask())?, "headers")?,
        None => None,
    };

    let fragment = match fragment_raw {
        Some(raw) => string_component(canonize2(raw, "fragment", uric_mask())?, "fragment")?,
        None => None,
    };

    Ok(Url {
        scheme,
        scheme_text,
        user,
        password,
        host,
        port,
        path,
        params,
        headers,
        fragment,
        root,
    })
}
