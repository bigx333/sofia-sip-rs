//! Sofia-SIP-compatible URL parser.
//!
//! This is a safe, owning port of upstream `url_d()`. The C parser mutates
//! the input buffer in place; this implementation tracks byte spans instead
//! and canonizes each component into owned strings.

use compact_str::CompactString;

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

fn c_prefix_and_percent(bytes: &[u8]) -> (&[u8], bool) {
    // In the common case one vectorized scan establishes that the URL has
    // neither a NUL terminator nor a percent escape. Component canonization
    // can then skip a separate percent scan for every user/host/parameter
    // component.
    match memchr::memchr2(0, b'%', bytes) {
        None => (bytes, false),
        Some(pos) if bytes[pos] == 0 => {
            let prefix = &bytes[..pos];
            (prefix, prefix.contains(&b'%'))
        }
        Some(pos) => match memchr::memchr(0, &bytes[pos + 1..]) {
            Some(nul) => (&bytes[..pos + 1 + nul], true),
            None => (bytes, true),
        },
    }
}

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

const fn delimiter_mask_const<const N: usize>(delimiters: [u8; N]) -> u128 {
    let mut mask = 0u128;
    let mut index = 0;
    while index < N {
        mask |= 1u128 << delimiters[index];
        index += 1;
    }
    mask
}

const SCHEME_MASK: u128 = delimiter_mask_const(*b":/?#");
const SIP_AUTHORITY_MASK: u128 = delimiter_mask_const(*b"@/;?#");
const AT_MASK: u128 = delimiter_mask_const(*b"@");
const SIP_HOST_MASK: u128 = delimiter_mask_const(*b"/;?#");
const WV_AUTHORITY_MASK: u128 = delimiter_mask_const(*b"@;?#");
const WV_HOST_MASK: u128 = delimiter_mask_const(*b";?#");
const ROOT_AUTHORITY_MASK: u128 = delimiter_mask_const(*b"/?#@[]");
const AUTHORITY_MASK: u128 = delimiter_mask_const(*b"@;/?#");
const AUTHORITY_END_MASK: u128 = delimiter_mask_const(*b";/?#");
const FRAGMENT_MASK: u128 = delimiter_mask_const(*b"#");
const CLOSE_BRACKET_MASK: u128 = delimiter_mask_const(*b"]");
const COLON_MASK: u128 = delimiter_mask_const(*b":");
const QUERY_FRAGMENT_MASK: u128 = delimiter_mask_const(*b"?#");

fn cspn(bytes: &[u8], start: usize, mask: u128) -> usize {
    if start >= bytes.len() {
        return 0;
    }
    let slice = &bytes[start..];
    let len = slice.len();
    let relative = match mask {
        SIP_AUTHORITY_MASK => {
            let first = memchr::memchr3(b'@', b'/', b';', slice);
            let second = memchr::memchr2(b'?', b'#', slice);
            match (first, second) {
                (Some(first), Some(second)) => Some(first.min(second)),
                (Some(first), None) => Some(first),
                (None, Some(second)) => Some(second),
                (None, None) => None,
            }
        }
        SIP_HOST_MASK => {
            let first = memchr::memchr3(b'/', b';', b'?', slice);
            let second = memchr::memchr(b'#', slice);
            match (first, second) {
                (Some(first), Some(second)) => Some(first.min(second)),
                (Some(first), None) => Some(first),
                (None, Some(second)) => Some(second),
                (None, None) => None,
            }
        }
        QUERY_FRAGMENT_MASK => memchr::memchr2(b'?', b'#', slice),
        FRAGMENT_MASK => memchr::memchr(b'#', slice),
        AT_MASK => memchr::memchr(b'@', slice),
        COLON_MASK => memchr::memchr(b':', slice),
        CLOSE_BRACKET_MASK => memchr::memchr(b']', slice),
        _ => slice
            .iter()
            .position(|&byte| byte < 128 && mask & (1u128 << byte) != 0),
    };
    relative.unwrap_or(len)
}

fn find_suffix_end(bytes: &[u8], start: usize, mask: u128) -> usize {
    start + cspn(bytes, start, mask)
}

fn split_suffix<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    rest: &mut u8,
    delimiters: u128,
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

fn string_component(
    bytes: Vec<u8>,
    component: &'static str,
) -> Result<Option<CompactString>, UrlError> {
    bytes_to_string(bytes, component).map(|value| Some(CompactString::from(value)))
}

fn input_slice<'a>(input: &'a str, raw: &[u8]) -> &'a str {
    let offset = raw.as_ptr() as usize - input.as_ptr() as usize;
    input
        .get(offset..offset + raw.len())
        .expect("URL component boundaries come from ASCII delimiters")
}

fn canonized_component(
    input: &str,
    raw: &[u8],
    component: &'static str,
    input_has_percent: bool,
    canonize_component: impl FnOnce(&[u8]) -> Result<Vec<u8>, UrlError>,
) -> Result<Option<CompactString>, UrlError> {
    // Upstream copies the prefix before the first percent sign without
    // validation. When no percent sign exists, the component is therefore
    // byte-identical to the input and can reuse the original UTF-8 slice.
    if input_has_percent && raw.contains(&b'%') {
        string_component(canonize_component(raw)?, component)
    } else {
        Ok(Some(CompactString::from(input_slice(input, raw))))
    }
}

fn fast_simple_sip_url(input: &str, bytes: &[u8]) -> Option<Url> {
    // SIP request targets and name-addr URLs are overwhelmingly of the form
    // sip:user@host[:port][;params]. Construct that canonical shape directly;
    // passwords, brackets, paths, queries, escapes, and every other less
    // common production fall through to the fully general upstream-compatible
    // parser below.
    if bytes.len() < 5 {
        return None;
    }
    let (scheme, authority_start) = if bytes.starts_with(b"sip:") {
        (UrlScheme::Sip, 4)
    } else if bytes.starts_with(b"sips:") {
        (UrlScheme::Sips, 5)
    } else {
        return None;
    };

    let rest = &bytes[authority_start..];
    let mut at = None;
    let mut colon = None;
    let mut authority_len = rest.len();
    for (index, byte) in rest.iter().copied().enumerate() {
        match byte {
            0 | b'%' => return None,
            b'@' => {
                if at.is_some() || colon.is_some() {
                    return None;
                }
                at = Some(index);
            }
            b':' => {
                if colon.is_some() {
                    return None;
                }
                colon = Some(index);
            }
            b';' | b'/' | b'?' | b'#' => {
                authority_len = index;
                break;
            }
            b'[' | b']' => return None,
            _ => {}
        }
    }
    if authority_len == 0 {
        return None;
    }
    // Upstream searches past an initial authority delimiter for `@`, which
    // is significant for telephone subscribers such as
    // `sip:1234;phone-context=example.com@gateway`. That shape is not the
    // simple user@host form handled here, nor is an `@` in a later suffix.
    if authority_len < rest.len() && rest[authority_len..].contains(&b'@') {
        return None;
    }
    let suffix = &rest[authority_len..];
    if !suffix.is_empty() && suffix[0] != b';' {
        return None;
    }
    let params = if suffix.is_empty() {
        None
    } else {
        let params = &suffix[1..];
        if params
            .iter()
            .any(|byte| matches!(byte, 0 | b'%' | b'?' | b'#'))
        {
            return None;
        }
        Some(CompactString::from(input_slice(input, params)))
    };

    let authority = &rest[..authority_len];
    let (user, hostport) = if let Some(at) = at.filter(|at| *at < authority_len) {
        let user = &authority[..at];
        if user.is_empty() {
            return None;
        }
        (
            Some(CompactString::from(input_slice(input, user))),
            &authority[at + 1..],
        )
    } else {
        (None, authority)
    };
    if hostport.is_empty() {
        return None;
    }

    let port_colon = colon.filter(|colon| *colon < authority_len && Some(*colon) > at);
    let (host, port) = if let Some(colon) = port_colon {
        let relative = colon - at.map_or(0, |at| at + 1);
        let host = &hostport[..relative];
        let port = &hostport[relative + 1..];
        if host.is_empty()
            || (!port.is_empty() && port != b"*" && !port.iter().all(|byte| byte.is_ascii_digit()))
        {
            return None;
        }
        (
            CompactString::from(input_slice(input, host)),
            Some(CompactString::from(input_slice(input, port))),
        )
    } else {
        (CompactString::from(input_slice(input, hostport)), None)
    };

    Some(Url {
        scheme,
        scheme_text: Some(CompactString::from(input_slice(
            input,
            &bytes[..authority_start - 1],
        ))),
        user,
        password: None,
        host: Some(host),
        port,
        path: None,
        params,
        headers: None,
        fragment: None,
        root: false,
    })
}

/// Parses a URL using the behavior of upstream Sofia-SIP `url_d()`.
///
/// The parser is intentionally permissive in the same places as upstream:
/// it does not DNS-validate host names, preserves bracketed IPv6 references
/// as written, accepts empty authorities for non-SIP schemes, and retains
/// percent-encoded forms of bytes that are reserved in a given component.
pub fn parse_url(input: &str) -> Result<Url, UrlError> {
    if let Some(url) = fast_simple_sip_url(input, input.as_bytes()) {
        return Ok(url);
    }

    let (bytes, input_has_percent) = c_prefix_and_percent(input.as_bytes());
    if bytes == b"*" {
        return Ok(Url::any());
    }

    let mut position = 0usize;
    let mut scheme = UrlScheme::Unknown;
    let mut scheme_text = None;

    let scheme_len = cspn(bytes, 0, SCHEME_MASK);
    if scheme_len != 0 && byte_at(bytes, scheme_len) == b':' {
        let canonized_scheme = canonized_component(
            input,
            &bytes[..scheme_len],
            "scheme",
            input_has_percent,
            |raw| canonize(raw, "scheme", b"+", &[]),
        )?
        .expect("a present URL scheme produces a component");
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
        let mut n = cspn(bytes, start, SIP_AUTHORITY_MASK);
        let p = cspn(bytes, start + n, AT_MASK);
        let mut host_start = start;

        if byte_at(bytes, start + n + p) == b'@' {
            n += p;
            user_span = Some((start, start + n));
            host_start = start + n + 1;
        }

        n += cspn(bytes, start + n, SIP_HOST_MASK);
        end = start + n;
        host_span = Some((host_start, end));
    } else if have_authority {
        if scheme == UrlScheme::Wv {
            let mut n = cspn(bytes, start, WV_AUTHORITY_MASK);
            if byte_at(bytes, start + n) == b'@' {
                user_span = Some((start, start + n));
                let host_start = start + n + 1;
                n += cspn(bytes, start + n, WV_HOST_MASK);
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
            let first_delimiters: u128;
            if byte_at(bytes, start) == b'/' && byte_at(bytes, start + 1) == b'/' {
                root = true;
                authority_start = start + 2;
                first_delimiters = ROOT_AUTHORITY_MASK;
            } else {
                authority_start = start;
                first_delimiters = AUTHORITY_MASK;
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
            n += cspn(bytes, authority_start + n, AUTHORITY_END_MASK);
            end = authority_start + n;
            host_span = Some((host_start, end));
        }
    } else {
        // Opaque URLs have no authority. Valid opaque schemes scan for
        // path, parameters, query, or fragment; upstream url_invalid scans
        // for a fragment only.
        let delimiters: u128 = if invalid_scheme {
            FRAGMENT_MASK
        } else {
            SIP_HOST_MASK
        };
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
            let close = cspn(authority, 0, CLOSE_BRACKET_MASK);
            if byte_at(authority, close) == b']'
                && (close + 1 == authority.len() || byte_at(authority, close + 1) == b':')
            {
                split = close + 1;
            } else {
                return Err(UrlError::MalformedAuthority);
            }
        } else {
            split = cspn(authority, 0, COLON_MASK);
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
        path_raw = split_suffix(bytes, &mut cursor, &mut rest, QUERY_FRAGMENT_MASK);
    }
    if rest == b';' {
        params_raw = split_suffix(bytes, &mut cursor, &mut rest, QUERY_FRAGMENT_MASK);
    }
    if rest == b'?' {
        headers_raw = split_suffix(bytes, &mut cursor, &mut rest, FRAGMENT_MASK);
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
            canonized_component(input, raw, "user", input_has_percent, |raw| {
                canonize(raw, "user", SIP_USER_UNRESERVED, &[])
            })?
        }
        Some(raw) => canonized_component(input, raw, "user", input_has_percent, |raw| {
            canonize(raw, "user", USER_UNRESERVED, &[])
        })?,
        None => None,
    };

    let password = match password_raw {
        Some(raw) if scheme.is_sip() => {
            canonized_component(input, raw, "password", input_has_percent, |raw| {
                canonize(raw, "password", SIP_PASS_UNRESERVED, &[])
            })?
        }
        Some(raw) => canonized_component(input, raw, "password", input_has_percent, |raw| {
            canonize(raw, "password", PASS_UNRESERVED, &[])
        })?,
        None => None,
    };

    let host = match host_raw {
        Some(raw) => canonized_component(input, raw, "host", input_has_percent, |raw| {
            canonize2(raw, "host", reserved_mask())
        })?,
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
                let canonized =
                    canonized_component(input, raw, "port", input_has_percent, |raw| {
                        canonize2(raw, "port", reserved_mask())
                    })?
                    .expect("a present URL port produces a component");
                let valid = canonized.is_empty()
                    || canonized == "*"
                    || canonized.bytes().all(|byte| byte.is_ascii_digit());
                if !valid {
                    return Err(UrlError::InvalidPort);
                }
                Some(canonized)
            } else {
                Some(CompactString::from(input_slice(input, raw)))
            }
        }
        None => None,
    };

    let path = match path_raw {
        Some(raw) => canonized_component(input, raw, "path", input_has_percent, |raw| {
            canonize(raw, "path", PATH_DECODE_UNRESERVED, PATH_SYNTAX_CHARS)
        })?,
        None => None,
    };

    let params = match params_raw {
        Some(raw) => canonized_component(input, raw, "params", input_has_percent, |raw| {
            canonize(raw, "params", PARAM_DECODE_UNRESERVED, PARAM_SYNTAX_CHARS)
        })?,
        None => None,
    };

    let headers = match headers_raw {
        Some(raw) => canonized_component(input, raw, "headers", input_has_percent, |raw| {
            canonize3(raw, "headers", reserved_mask())
        })?,
        None => None,
    };

    let fragment = match fragment_raw {
        Some(raw) => canonized_component(input, raw, "fragment", input_has_percent, |raw| {
            canonize2(raw, "fragment", uric_mask())
        })?,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar_cspn(bytes: &[u8], start: usize, mask: u128) -> usize {
        if start >= bytes.len() {
            return 0;
        }
        bytes[start..]
            .iter()
            .position(|&byte| byte < 128 && mask & (1u128 << byte) != 0)
            .unwrap_or(bytes.len() - start)
    }

    #[test]
    fn vectorized_cspn_matches_scalar_delimiter_scan() {
        let masks = [
            SCHEME_MASK,
            SIP_AUTHORITY_MASK,
            AT_MASK,
            SIP_HOST_MASK,
            WV_AUTHORITY_MASK,
            WV_HOST_MASK,
            ROOT_AUTHORITY_MASK,
            AUTHORITY_MASK,
            AUTHORITY_END_MASK,
            FRAGMENT_MASK,
            CLOSE_BRACKET_MASK,
            COLON_MASK,
            QUERY_FRAGMENT_MASK,
        ];
        let alphabet = [
            0, 1, b':', b'/', b'?', b'#', b'@', b';', b'[', b']', b'%', b'a', b'Z', 0x7f, 0x80,
            0xff,
        ];
        let mut state = 0x243f_6a88_85a3_08d3u64;
        for len in 0..300usize {
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                bytes.push(alphabet[(state as usize) % alphabet.len()]);
            }
            for start in 0..=len {
                for mask in masks {
                    assert_eq!(
                        cspn(&bytes, start, mask),
                        scalar_cspn(&bytes, start, mask),
                        "len {len} start {start} mask {mask:x}"
                    );
                }
            }
        }
    }
}
