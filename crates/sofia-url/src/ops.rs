//! URL comparison, parameters, sanitization, digest, and query helpers.

use std::cmp::Ordering;

use sofia_bnf::{host_cmp, host_is_ip_address, is_hex};
use sofia_su::md5::SuMd5;

use crate::error::UrlError;
use crate::escape::{url_unescape_to, EXCLUDED};
use crate::scheme::UrlScheme;
use crate::url::Url;

fn ascii_casecmp(a: &str, b: &str) -> Ordering {
    a.as_bytes()
        .iter()
        .map(u8::to_ascii_lowercase)
        .cmp(b.as_bytes().iter().map(u8::to_ascii_lowercase))
}

fn compare_nullable_bytes(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => a.as_bytes().cmp(b.as_bytes()),
    }
}

fn compare_unknown_scheme(a: &Url, b: &Url) -> Ordering {
    match (a.scheme_str(), b.scheme_str()) {
        (None, None) => Ordering::Equal,
        // Upstream computes `!a - !b`, so a missing scheme sorts after a
        // present one in this particular comparison.
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => ascii_casecmp(a, b),
    }
}

fn compare_type(a: &Url, b: &Url) -> Ordering {
    a.scheme.rank().cmp(&b.scheme.rank())
}

fn default_cmp_port(url: &Url) -> &'static str {
    if !url.scheme.is_sip() || host_is_ip_address(url.host.as_deref()) {
        url.scheme.default_port()
    } else {
        ""
    }
}

fn compare_ports(a: &Url, b: &Url) -> Ordering {
    let default = default_cmp_port(a);
    let a_port = a.port.as_deref().unwrap_or(default);
    let b_port = b.port.as_deref().unwrap_or(default);
    a_port.as_bytes().cmp(b_port.as_bytes())
}

fn unhex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

fn next_tel_byte(bytes: &[u8], position: &mut usize) -> u8 {
    loop {
        let mut byte = byte_at(bytes, *position);
        *position += 1;
        if byte == b'%'
            && is_hex(byte_at(bytes, *position))
            && is_hex(byte_at(bytes, *position + 1))
        {
            let high = unhex(byte_at(bytes, *position)).unwrap_or(0);
            let low = unhex(byte_at(bytes, *position + 1)).unwrap_or(0);
            byte = (high << 4) | low;
            *position += 2;
        }
        if !matches!(byte, b' ' | b'-' | b'.' | b'(' | b')') {
            return byte.to_ascii_lowercase();
        }
    }
}

fn tel_cmp_numbers(a: &str, b: &str) -> Ordering {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let mut a_pos = 0;
    let mut b_pos = 0;

    while byte_at(a, a_pos) != 0 && byte_at(b, b_pos) != 0 {
        let a_byte = next_tel_byte(a, &mut a_pos);
        let b_byte = next_tel_byte(b, &mut b_pos);
        if a_byte != b_byte {
            return a_byte.cmp(&b_byte);
        }
    }

    byte_at(a, a_pos).cmp(&byte_at(b, b_pos))
}

fn compare_users(a: &Url, b: &Url) -> Ordering {
    match (&a.user, &b.user) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a_user), Some(b_user)) => {
            if matches!(a.scheme, UrlScheme::Tel | UrlScheme::Fax | UrlScheme::Modem) {
                tel_cmp_numbers(a_user, b_user)
            } else {
                a_user.as_bytes().cmp(b_user.as_bytes())
            }
        }
    }
}

/// Lazily compares two URLs using upstream `url_cmp()` semantics.
///
/// Scheme, host, port, and user are significant. Paths and parameters are
/// deliberately ignored. The wildcard URL compares equal to every other URL.
/// SIP and SIPS explicit default ports compare equal to missing ports only
/// when the host is an IP address; for host names upstream leaves the port
/// unresolved and therefore treats an explicit port as significant.
#[must_use]
pub fn url_cmp(a: &Url, b: &Url) -> Ordering {
    if a.scheme == UrlScheme::Any || b.scheme == UrlScheme::Any {
        return Ordering::Equal;
    }

    let type_order = compare_type(a, b);
    if type_order != Ordering::Equal {
        return type_order;
    }

    if a.scheme.rank() <= -1 {
        let scheme_order = compare_unknown_scheme(a, b);
        if scheme_order != Ordering::Equal {
            return scheme_order;
        }
    }

    let host_order = host_cmp(a.host.as_deref(), b.host.as_deref());
    if host_order != Ordering::Equal {
        return host_order;
    }

    if a.port != b.port {
        let port_order = compare_ports(a, b);
        if port_order != Ordering::Equal {
            return port_order;
        }
    }

    compare_users(a, b)
}

fn compare_all_component(a: Option<&str>, b: Option<&str>) -> Ordering {
    compare_nullable_bytes(a, b)
}

fn strict_host_cmp(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => match (host_is_ip_address(a), host_is_ip_address(b)) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => host_cmp(a, b),
        },
    }
}

/// Strict total-order URL comparison for ordered-map keys.
///
/// [`url_cmp`] cannot order a map: the wildcard scheme compares lazily equal
/// to every other scheme, and `host_cmp` switching between numeric and text
/// ordering for mixed IP/host-name pairs is not transitive (numerically
/// `2.0.0.1` < `10.0.0.1`, but in text ordering `10.0.0.1` < `5` < `2.0.0.1`
/// for the host name `5`). This comparison agrees with `url_cmp` wherever
/// that comparison is transitive — in particular key equality is unchanged
/// except for the pathological wildcard-scheme case — but is a total order:
/// the wildcard scheme takes its upstream rank like any other, and an IP
/// address sorts before a host name when exactly one side parses as one.
pub(crate) fn strict_url_cmp(a: &Url, b: &Url) -> Ordering {
    compare_type(a, b)
        .then_with(|| {
            if a.scheme.rank() <= -1 {
                compare_unknown_scheme(a, b)
            } else {
                Ordering::Equal
            }
        })
        .then_with(|| strict_host_cmp(a.host.as_deref(), b.host.as_deref()))
        .then_with(|| compare_ports(a, b))
        .then_with(|| compare_users(a, b))
}

/// Conservatively compares all URL components using upstream `url_cmp_all()`
/// semantics. Unlike [`url_cmp`], wildcard URLs do not compare equal to
/// non-wildcard URLs, and root/path/params/headers/fragment are significant.
#[must_use]
pub fn url_cmp_all(a: &Url, b: &Url) -> Ordering {
    let type_order = compare_type(a, b);
    if type_order != Ordering::Equal {
        return type_order;
    }

    if a.scheme.rank() <= -1 {
        let scheme_order = compare_unknown_scheme(a, b);
        if scheme_order != Ordering::Equal {
            return scheme_order;
        }
    }

    a.root
        .cmp(&b.root)
        .then_with(|| host_cmp(a.host.as_deref(), b.host.as_deref()))
        .then_with(|| {
            if a.port != b.port {
                compare_ports(a, b)
            } else {
                Ordering::Equal
            }
        })
        .then_with(|| compare_users(a, b))
        .then_with(|| compare_all_component(a.path.as_deref(), b.path.as_deref()))
        .then_with(|| compare_all_component(a.params.as_deref(), b.params.as_deref()))
        .then_with(|| compare_all_component(a.headers.as_deref(), b.headers.as_deref()))
        .then_with(|| compare_all_component(a.fragment.as_deref(), b.fragment.as_deref()))
}

/// Returns the effective URL port string using upstream `url_port()` rules.
///
/// SIP and SIPS host-name URLs do not assume a default port because RFC 3263
/// resolution may change it; IP-address SIP URLs use the scheme default.
#[must_use]
pub fn url_port(url: &Url) -> &str {
    if let Some(port) = url.port.as_deref().filter(|port| !port.is_empty()) {
        return port;
    }

    if url.scheme.is_sip() && !host_is_ip_address(url.host.as_deref()) {
        return "";
    }

    url.scheme.default_port()
}

/// Adds a scheme to an incomplete URL using upstream `url_sanitize()`
/// heuristics.
///
/// Hosts beginning with `ftp.` become FTP URLs, hosts beginning with `www.`
/// or having a path become HTTP URLs, and other host-only URLs become SIP.
pub fn url_sanitize(url: &mut Url) -> Result<(), UrlError> {
    if url.scheme_str().is_some() {
        return Ok(());
    }

    let Some(host) = url.host.as_deref() else {
        return Err(UrlError::SanitizeWithoutHost);
    };

    // Compare byte prefixes like upstream strncasecmp(): slicing a &str at
    // byte 4 would panic when a multibyte character straddles the boundary.
    if host
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"ftp."))
    {
        url.set_scheme(UrlScheme::Ftp);
        url.root = true;
    } else if host
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"www."))
        || url.path.is_some()
    {
        url.set_scheme(UrlScheme::Http);
        url.root = true;
    } else {
        url.set_scheme(UrlScheme::Sip);
    }

    Ok(())
}

fn param_matches(part: &str, name: &str) -> bool {
    let part_bytes = part.as_bytes();
    let name_bytes = name.as_bytes();
    part_bytes.len() >= name_bytes.len()
        && part_bytes[..name_bytes.len()].eq_ignore_ascii_case(name_bytes)
        && matches!(
            part_bytes.get(name_bytes.len()),
            None | Some(b';') | Some(b'=')
        )
}

/// Searches a semicolon-separated URL parameter string for `tag`.
///
/// The comparison is ASCII-case-insensitive and a trailing `=` in `tag` is
/// ignored, as upstream `url_param()` does. The return value distinguishes a
/// bare parameter (`Some(None)`) from `name=value` (`Some(Some(value))`).
#[must_use]
pub fn url_param<'a>(params: Option<&'a str>, tag: &str) -> Option<Option<&'a str>> {
    let params = params?;
    let name = tag.strip_suffix('=').unwrap_or(tag);

    for part in params.split(';') {
        if part.len() < name.len()
            || !part.as_bytes()[..name.len()].eq_ignore_ascii_case(name.as_bytes())
        {
            continue;
        }
        if part.len() == name.len() {
            return Some(None);
        }
        if part.as_bytes()[name.len()] == b'=' {
            return Some(Some(&part[name.len() + 1..]));
        }
    }

    None
}

/// Deprecated upstream spelling for a parameter-presence check.
#[must_use]
pub fn url_have_param(params: Option<&str>, tag: &str) -> bool {
    url_param(params, tag).is_some()
}

/// Returns true when a URL has a parameter with the given name or `name=value`.
#[must_use]
pub fn url_has_param(url: &Url, tag: &str) -> bool {
    url_param(url.params.as_deref(), tag).is_some()
}

/// Appends a parameter to the URL parameter string.
pub fn url_param_add(url: &mut Url, param: &str) {
    match &mut url.params {
        Some(params) => {
            params.push(';');
            params.push_str(param);
        }
        None => url.params = Some(compact_str::CompactString::from(param)),
    }
}

/// Removes all occurrences of a named parameter from a parameter string.
///
/// Returns `None` when nothing is left, matching the nullable result of
/// upstream `url_strip_param_string()`.
#[must_use]
pub fn url_strip_param_string(params: &str, name: &str) -> Option<String> {
    let stripped = params
        .split(';')
        .filter(|part| !param_matches(part, name))
        .collect::<Vec<_>>()
        .join(";");

    if stripped.is_empty() {
        None
    } else {
        Some(stripped)
    }
}

fn is_transport_param(part: &[u8]) -> bool {
    ["method", "maddr", "ttl", "transport"].iter().any(|name| {
        let name = name.as_bytes();
        part.len() >= name.len()
            && part[..name.len()].eq_ignore_ascii_case(name)
            && matches!(part.get(name.len()), None | Some(b'=') | Some(b';'))
    })
}

/// Shared implementation of upstream `url_strip_transport2()`.
///
/// This is a literal port of the upstream in-place scan, including its
/// quirks: a bare port with no parameter string strips the port but still
/// returns false, and detection mode treats a leading empty parameter as
/// transport-specific because a later kept parameter would move.
fn strip_transport2(url: &mut Url, modify: bool) -> bool {
    if !url.scheme.is_sip() {
        return false;
    }

    if url.port.is_some() {
        if !modify {
            return true;
        }
        url.port = None;
    }

    let Some(params) = url.params.as_deref() else {
        return false;
    };

    // Emulate the upstream NUL-terminated in-place buffer.
    let mut buf = params.as_bytes().to_vec();
    buf.push(0);

    let mut d = 0usize;
    let mut p = 0usize;

    while buf[p] != 0 {
        // strcspn(p, ";") over the NUL-terminated buffer.
        let mut end = p;
        while buf[end] != 0 && buf[end] != b';' {
            end += 1;
        }
        let n = end - p;
        let semi = usize::from(buf[p + n] != 0);

        let empty = n == 0;
        let transport = is_transport_param(&buf[p..p + n]);
        if (modify && empty) || transport {
            p += n + semi;
            continue;
        }

        if p != d {
            if d != 0 {
                d += 1;
            }
            if p != d {
                if !modify {
                    return true;
                }
                buf.copy_within(p..p + n + 1, d);
            }
        }
        d += n;
        p += n + semi;
    }

    if d == p {
        return false;
    }

    if d + 1 == p {
        // Upstream quirk: removing nothing but empty parameters reports
        // false, yet the in-place memmoves have already compacted the
        // parameter string. Mirror that observable state in modify mode.
        if modify {
            let end = buf.iter().position(|&byte| byte == 0).unwrap_or(buf.len());
            if buf[..end] != *params.as_bytes() {
                url.params = Some(compact_str::CompactString::from(
                    String::from_utf8(buf[..end].to_vec())
                        .expect("parameter stripping only cuts at ASCII semicolon boundaries"),
                ));
            }
        }
        return false;
    }

    if !modify {
        return true;
    }

    if d != 0 {
        url.params = Some(compact_str::CompactString::from(
            String::from_utf8(buf[..d].to_vec())
                .expect("parameter stripping only cuts at ASCII semicolon boundaries"),
        ));
    } else {
        url.params = None;
    }

    true
}

/// Returns true when a SIP or SIPS URL has an explicit port or a
/// transport-specific parameter (`method`, `maddr`, `ttl`, or `transport`).
#[must_use]
pub fn url_have_transport(url: &Url) -> bool {
    let mut clone = url.clone();
    strip_transport2(&mut clone, false)
}

/// Removes transport-specific information from a SIP or SIPS URL in place.
///
/// This removes the port, `method`, `maddr`, `ttl`, and `transport`
/// parameters, and empty parameters. It returns true when anything changed.
pub fn url_strip_transport(url: &mut Url) -> bool {
    strip_transport2(url, true)
}

fn c_prefix(bytes: &[u8]) -> &[u8] {
    match memchr::memchr(0, bytes) {
        Some(nul) => &bytes[..nul],
        None => bytes,
    }
}

fn cspn(bytes: &[u8], start: usize, delimiters: &[u8]) -> usize {
    if start >= bytes.len() {
        return 0;
    }
    bytes[start..]
        .iter()
        .position(|byte| delimiters.contains(byte))
        .unwrap_or(bytes.len() - start)
}

/// Converts a SIP URL query/header string into header text using upstream
/// `url_query_as_header_string()` semantics.
///
/// `name=value` pairs become `name:value` lines. A `body` pseudo-header is
/// moved after two newlines at the end. Percent escapes in values are
/// decoded. The bytes are returned because valid upstream input can decode to
/// non-UTF-8 octets. Returns `None` for malformed input or repeated `body`.
#[must_use]
pub fn url_query_as_header_string(query: &str) -> Option<Vec<u8>> {
    let input = c_prefix(query.as_bytes());
    let mut output = Vec::with_capacity(input.len());
    let mut body = None;
    let mut index = 0;

    while index < input.len() {
        let name_len = cspn(input, index, b"=");
        if index + name_len >= input.len() {
            return None;
        }

        if name_len == 4 && input[index..index + 4].eq_ignore_ascii_case(b"body") {
            if body.is_some() {
                return None;
            }
            let value_start = index + name_len + 1;
            let value_len = cspn(input, value_start, b"&");
            body = Some((value_start, value_len));
            index = value_start + value_len;
            if index < input.len() {
                index += 1;
            }
            continue;
        }

        output.extend_from_slice(&input[index..index + name_len]);
        output.push(b':');
        index += name_len + 1;

        let value_len = cspn(input, index, b"&");
        output.extend_from_slice(&url_unescape_to(
            &input[index..index + value_len],
            value_len,
        ));
        index += value_len;
        if index < input.len() {
            output.push(b'\n');
            index += 1;
        }
    }

    if let Some((body_start, body_len)) = body {
        output.extend_from_slice(b"\n\n");
        output.extend_from_slice(&url_unescape_to(
            &input[body_start..body_start + body_len],
            body_len,
        ));
    }

    Some(output)
}

fn update_stri0_macro(md5: &mut SuMd5, value: Option<&str>) {
    // upstream url_update() uses the SU_MD5_STRI0UPDATE macro, not the
    // su_md5_stri0update() function: a present string contributes no NUL,
    // while NULL contributes exactly one NUL byte.
    if let Some(value) = value {
        md5.update_stri(Some(value));
    } else {
        md5.update_i(&[0]);
    }
}

/// Updates an MD5 state with the canonical identity components of a parsed
/// URL. Passwords, paths, parameters, headers, and fragments are ignored, as
/// in upstream `url_update()`.
///
/// Upstream hashes the `URL_PORT()` macro value, not the `url_port()`
/// function: an explicit (even empty) port wins, and otherwise the scheme
/// default port is used without the SIP host-name exception.
pub fn url_update(md5: &mut SuMd5, url: &Url) {
    update_stri0_macro(md5, url.scheme_str());
    update_stri0_macro(md5, url.user.as_deref());
    update_stri0_macro(md5, url.host.as_deref());
    let port = url
        .port
        .as_deref()
        .unwrap_or_else(|| url.scheme.default_port());
    md5.update_stri(Some(port));
}

/// Calculates the upstream Sofia-SIP URL digest. When `key` is present it is
/// hashed before the URL without a NUL terminator.
#[must_use]
pub fn url_digest(url: &Url, key: Option<&str>) -> [u8; 16] {
    let mut md5 = SuMd5::new();
    if let Some(key) = key {
        md5.update_str(Some(key));
    }
    url_update(&mut md5, url);
    md5.digest()
}

/// Calculates [`url_digest`] and returns lowercase hexadecimal text.
#[must_use]
pub fn url_digest_hex(url: &Url, key: Option<&str>) -> String {
    hex::encode(url_digest(url, key))
}

fn canon_update(md5: &mut SuMd5, input: &[u8], allow: &[u8]) {
    let mut index = 0;
    let mut chunk_start = 0;

    while index < input.len() {
        if input[index] == b'%' && index + 2 < input.len() {
            if let (Some(high), Some(low)) = (unhex(input[index + 1]), unhex(input[index + 2])) {
                let decoded = (high << 4) | low;
                if decoded != b'%'
                    && decoded > b' '
                    && decoded < 0x7f
                    && (!EXCLUDED.contains(&decoded) || allow.contains(&decoded))
                {
                    if index != chunk_start {
                        md5.update_i(&input[chunk_start..index]);
                    }
                    md5.update_i(&[decoded]);
                    chunk_start = index + 3;
                }
                index += 2;
            }
        }
        index += 1;
    }

    if index != chunk_start {
        md5.update_i(&input[chunk_start..index]);
    }
}

fn update_scheme_from_string(md5: &mut SuMd5, input: &[u8]) -> (UrlScheme, usize) {
    let n = cspn(input, 0, b":/?#");
    if n >= 48 {
        md5.update(b":");
        return (UrlScheme::Any, 0);
    }

    if n != 0 && byte_at(input, n) == b':' {
        let scheme_bytes = crate::escape::canonize(&input[..n], "scheme", b"+", &[])
            .unwrap_or_else(|_| input[..n].to_vec());
        let scheme_text = String::from_utf8_lossy(&scheme_bytes);
        let scheme = UrlScheme::classify(&scheme_text).unwrap_or_else(|| {
            UrlScheme::Custom(compact_str::CompactString::from(scheme_text.as_ref()))
        });
        md5.update_i(&scheme_bytes);
        (scheme, n + 1)
    } else {
        md5.update(&[0]);
        (UrlScheme::Any, 0)
    }
}

/// Updates an MD5 state with the canonical identity components of an
/// unparsed URL string, corresponding to upstream's string form of
/// `url_update()`.
///
/// This accepts the same input as [`crate::parse_url`] but does not require
/// construction of an owned [`Url`] first. It is primarily useful for
/// reproducing upstream digest test vectors and hashing wire strings.
pub fn url_string_update(md5: &mut SuMd5, input: &str) {
    let input = c_prefix(input.as_bytes());
    if input.is_empty() || input == b"*" {
        md5.update(b"*\0\0*");
        return;
    }

    let (scheme, scheme_end) = update_scheme_from_string(md5, input);
    let s = &input[scheme_end..];
    let have_authority = !scheme.is_opaque() && !scheme.is_upstream_invalid();

    if scheme.is_sip() {
        let mut n = cspn(s, 0, b"@/;?#");
        let p = cspn(s, n, b"@");
        if byte_at(s, n + p) == b'@' {
            n += p;
            let user = &s[..n];
            let colon = user.iter().position(|&byte| byte == b':');
            let user_len = colon.unwrap_or(user.len());
            canon_update(md5, &user[..user_len], b"&=+$,;?/");
            let after = n + 1;
            let rest = &s[after..];
            let host_len = cspn(rest, 0, b"/;?#");
            update_host_port_for_digest(md5, &rest[..host_len], &scheme);
        } else {
            md5.update_i(&[0]);
            n += cspn(s, n, b"/;?#");
            update_host_port_for_digest(md5, &s[..n], &scheme);
        }
    } else if have_authority {
        if scheme == UrlScheme::Wv {
            let n = cspn(s, 0, b"@;?#");
            if byte_at(s, n) == b'@' {
                // WV uses the common upstream authority flow, including
                // password removal from the hashed user part.
                let user = &s[..n];
                let user_len = user.iter().position(|&byte| byte == b':').unwrap_or(n);
                canon_update(md5, &user[..user_len], b"&=+$,;?/");
                let rest = &s[n + 1..];
                let host_len = cspn(rest, 0, b"/;?#");
                update_host_port_for_digest(md5, &rest[..host_len], &scheme);
            } else {
                md5.update_i(&[0]);
                update_host_port_for_digest(md5, &s[..n], &scheme);
            }
        } else if byte_at(s, 0) == b'/' && byte_at(s, 1) != b'/' {
            md5.update(b"\0\0");
            md5.update_stri(Some(scheme.default_port()));
        } else {
            let has_authority_slashes = byte_at(s, 0) == b'/' && byte_at(s, 1) == b'/';
            let authority = if has_authority_slashes { &s[2..] } else { s };
            let first_delimiters: &[u8] = if has_authority_slashes {
                b"/?#@[]"
            } else {
                b"@;/?#"
            };
            let mut n = cspn(authority, 0, first_delimiters);
            if byte_at(authority, n) == b'@' {
                let user = &authority[..n];
                // Upstream's url_unknown covers both our Unknown (no scheme)
                // and Custom (unrecognized scheme): neither splits passwords.
                let colon = if !matches!(scheme, UrlScheme::Unknown | UrlScheme::Custom(_)) {
                    user.iter().position(|&byte| byte == b':')
                } else {
                    None
                };
                let user_len = colon.unwrap_or(user.len());
                canon_update(md5, &user[..user_len], b"&=+$,;?/");
                let rest = &authority[n + 1..];
                let host_len = cspn(rest, 0, b"/;?#");
                update_host_port_for_digest(md5, &rest[..host_len], &scheme);
            } else {
                md5.update_i(&[0]);
                n += cspn(authority, n, b";/?#");
                update_host_port_for_digest(md5, &authority[..n], &scheme);
            }
        }
    } else {
        let n = cspn(s, 0, b":/;?#");
        canon_update(md5, &s[..n], b"");
        md5.update(b"\0");
        md5.update_stri(Some(scheme.default_port()));
    }
}

/// Hashes the host and port of an already-scanned authority span.
///
/// The span boundary is determined by the caller's scan, matching upstream
/// `url_string_update()`: after a user part the host scan stops at
/// `/`, `;`, `?`, or `#`, but in a userless `//` authority a `;` stays inside
/// the host span (the upstream scan does not stop there), so this function
/// must not truncate the span again.
fn update_host_port_for_digest(md5: &mut SuMd5, authority: &[u8], scheme: &UrlScheme) {
    let colon = if byte_at(authority, 0) == b'[' {
        authority
            .iter()
            .position(|&byte| byte == b']')
            .and_then(|close| {
                if close + 1 < authority.len() && authority[close + 1] == b':' {
                    Some(close + 1)
                } else {
                    None
                }
            })
    } else {
        authority.iter().position(|&byte| byte == b':')
    };

    if let Some(colon) = colon {
        canon_update(md5, &authority[..colon], b"");
        canon_update(md5, &authority[colon + 1..], b"");
    } else {
        canon_update(md5, authority, b"");
        md5.update_stri(Some(scheme.default_port()));
    }
}

/// Calculates the upstream digest for an unparsed URL string.
#[must_use]
pub fn url_string_digest(input: &str, key: Option<&str>) -> [u8; 16] {
    let mut md5 = SuMd5::new();
    if let Some(key) = key {
        md5.update_str(Some(key));
    }
    url_string_update(&mut md5, input);
    md5.digest()
}
