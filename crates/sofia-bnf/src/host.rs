//! Host, domain, and IP address scanners.
//!
//! These functions are byte-for-byte behavioral ports of upstream `bnf.c` and
//! `hostdomain.h`. The scanners validate a prefix, report how many input bytes
//! it occupied, and perform the same in-place canonization as the C API.

use std::cmp::Ordering;
use std::net::Ipv6Addr;
use std::str::{self, FromStr};

use crate::classes::{is_alpha, is_alphanum, is_digit, is_hexdigit};
use crate::input::{byte_at, c_prefix, map_bnf_input, BnfInput};

/// Result of a successful in-place scan.
///
/// `consumed` is the length of the valid token in the original input and is
/// the positive length returned by the corresponding C scanner. Bytes at and
/// after `consumed` are the unparsed remainder.
///
/// When canonization rewrites the token, `canonized_len` is the length of its
/// canonical representation. If that representation is shorter than
/// `consumed`, a NUL byte occurs at `canonized_len`, exactly where the
/// rewritten C string first terminates. If no rewrite is needed,
/// `canonized_len == consumed` and no terminator is added. Upstream embedded
/// IPv4 canonization can copy a NUL before a reinserted IPv6-reference bracket;
/// in that edge case the visible prefix ends before that bracket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOutcome {
    /// Number of bytes consumed in the original input.
    pub consumed: usize,
    /// Length of the canonical representation after in-place rewriting.
    pub canonized_len: usize,
    /// Whether upstream scanner logic ran its canonization path.
    pub canonized: bool,
}

impl ScanOutcome {
    const fn new(consumed: usize, canonized_len: usize, canonized: bool) -> Self {
        Self {
            consumed,
            canonized_len,
            canonized,
        }
    }
}

fn ip4_octet_span(host: &[u8], start: usize) -> usize {
    let h0 = byte_at(host, start);
    let h1 = byte_at(host, start + 1);
    let h2 = byte_at(host, start + 2);

    if !is_digit(h0) {
        return 0;
    }
    if !is_digit(h1) {
        return 1;
    }

    if h0 == b'2' {
        if h1 == b'5' && (b'0'..=b'5').contains(&h2) {
            return 3;
        }
        if (b'0'..=b'4').contains(&h1) && is_digit(h2) {
            return 3;
        }
    } else if (h0 == b'0' || h0 == b'1') && is_digit(h2) {
        return 3;
    }

    2
}

type Ipv4Prefix = (usize, bool, [(usize, usize); 4]);

fn parse_ip4_prefix(host: &[u8]) -> Option<Ipv4Prefix> {
    if host.is_empty() {
        return None;
    }

    let mut n = 0usize;
    let mut canonize = false;
    let mut parts = [(0usize, 0usize); 4];

    for (part, part_slot) in parts.iter_mut().enumerate() {
        let len = ip4_octet_span(host, n);
        if len == 0 {
            return None;
        }

        if part < 3 {
            if byte_at(host, n + len) != b'.' {
                return None;
            }
        } else if is_digit(byte_at(host, n + len)) || byte_at(host, n + len) == b'.' {
            return None;
        }

        if len > 1 && byte_at(host, n) == b'0' {
            canonize = true;
        }
        *part_slot = (n, len);
        n += len + usize::from(part < 3);
    }

    Some((n, canonize, parts))
}

/// Compacts leading zeroes in a valid IPv4 address using the same in-place
/// byte shuffle as upstream `scan_ip4_address`. Returns the visible canonical
/// length and writes a NUL at that position.
fn compact_ipv4_zeroes_in_place(host: &mut [u8], start: usize) -> usize {
    let mut src = start;
    let mut dst = start;
    let mut canonize = true;

    loop {
        let c = byte_at(host, src);
        host[dst] = c;
        dst += 1;
        src += 1;

        let next = byte_at(host, src);
        if is_digit(next) {
            if canonize && c == b'0' {
                dst -= 1;
            } else {
                canonize = c == b'.';
            }
        } else if next != b'.' {
            break;
        }
    }

    host[dst] = 0;
    dst - start
}

fn ipv4_value(host: &[u8], start: usize, len: usize) -> u8 {
    host[start..start + len]
        .iter()
        .fold(0u8, |value, digit| value * 10 + (digit - b'0'))
}

/// Returns the length of a valid IPv4-address prefix, or zero.
///
/// Upstream accepts up to two leading zeroes in each decimal octet and
/// interprets them as decimal rather than octal.
#[must_use]
pub fn span_ip4_address(input: impl BnfInput) -> usize {
    map_bnf_input(input, |host| {
        parse_ip4_prefix(host).map_or(0, |(len, _, _)| len)
    })
}

/// Scans an IPv4 address and canonizes leading zeroes in place.
///
/// Returns `None` when there is no valid IPv4-address prefix.
#[must_use]
pub fn scan_ip4_address(input: &mut [u8]) -> Option<ScanOutcome> {
    let (consumed, canonize, _) = parse_ip4_prefix(input)?;

    if !canonize {
        return Some(ScanOutcome::new(consumed, consumed, false));
    }

    let canonical_len = compact_ipv4_zeroes_in_place(input, 0);
    if canonical_len < consumed {
        input[canonical_len] = 0;
    }

    Some(ScanOutcome::new(consumed, canonical_len, true))
}

fn hex4_span(host: &[u8], start: usize) -> usize {
    let mut len = 0usize;
    while len < 4 && is_hexdigit(byte_at(host, start + len)) {
        len += 1;
    }
    len
}

fn span_canonic_ip6(host: &[u8]) -> Option<(usize, bool, [Option<usize>; 9])> {
    if host.is_empty() {
        return None;
    }

    let mut n = 0usize;
    let mut hex4 = 0usize;
    let mut doublecolon = 0usize;
    let mut canonize = false;
    let mut hexparts = [None; 9];

    while hex4 < 8 {
        let len = hex4_span(host, n);

        if hex4 + doublecolon < hexparts.len() {
            hexparts[hex4 + doublecolon] = Some(n);
        }

        if (len > 1 && byte_at(host, n + 1) == b'0') || byte_at(host, n) == b'0' {
            canonize = true;
        }

        if byte_at(host, n + len) == b':' {
            if len != 0 {
                hex4 += 1;
                n += len + 1;
                if doublecolon == 0 && byte_at(host, n) == b':' {
                    if hex4 < hexparts.len() {
                        hexparts[hex4] = Some(n - 1);
                    }
                    doublecolon += 1;
                    n += 1;
                }
            } else if n == 0 && byte_at(host, 1) == b':' {
                doublecolon += 1;
                n = 2;
            } else {
                break;
            }
        } else if byte_at(host, n + len) == b'.' {
            let tail = &host[n.min(host.len())..];
            let (ipv4_len, ipv4_canonize, _) = parse_ip4_prefix(tail)?;

            if ipv4_len == 0 || hex4 > 6 || !(doublecolon != 0 || hex4 == 6) {
                return None;
            }
            canonize |= ipv4_canonize;

            return Some((n + ipv4_len, canonize, hexparts));
        } else {
            if len != 0 {
                hex4 += 1;
            }
            n += len;
            break;
        }
    }

    if hex4 != 8 && doublecolon == 0 {
        return None;
    }

    if is_hexdigit(byte_at(host, n)) || byte_at(host, n) == b':' {
        return None;
    }

    Some((n, canonize, hexparts))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HexPtr {
    Input(usize),
    StaticZero,
}

fn hex_ptr_byte(host: &[u8], ptr: HexPtr, offset: usize) -> u8 {
    match ptr {
        HexPtr::Input(start) => byte_at(host, start + offset),
        HexPtr::StaticZero => b"0:\0".get(offset).copied().unwrap_or(0),
    }
}

fn hex_ptr_span(host: &[u8], ptr: HexPtr) -> usize {
    let mut len = 0usize;
    while len < 4 && is_hexdigit(hex_ptr_byte(host, ptr, len)) {
        len += 1;
    }
    len
}

fn strip_hexpart_zeroes(host: &[u8], ptr: HexPtr) -> HexPtr {
    match ptr {
        HexPtr::Input(mut start) => {
            while byte_at(host, start) == b'0' && is_hexdigit(byte_at(host, start + 1)) {
                start += 1;
            }
            HexPtr::Input(start)
        }
        HexPtr::StaticZero => ptr,
    }
}

struct CanonizedIp6 {
    bytes: Vec<u8>,
    visible_len: usize,
}

impl CanonizedIp6 {
    fn new(bytes: Vec<u8>) -> Self {
        let visible_len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Self { bytes, visible_len }
    }
}

fn scan_embedded_ipv4_in_place(host: &mut [u8], ptr: HexPtr) -> (usize, usize) {
    let HexPtr::Input(start) = ptr else {
        return (0, 0);
    };
    let tail = &host[start.min(host.len())..];
    let Some((original_len, canonize, _)) = parse_ip4_prefix(tail) else {
        return (0, 0);
    };

    let visible_len = if canonize {
        compact_ipv4_zeroes_in_place(host, start)
    } else {
        original_len
    };

    (original_len, visible_len)
}

fn canonize_ip6(host: &mut [u8], original_parts: [Option<usize>; 9]) -> CanonizedIp6 {
    let mut hexparts = [None; 9];
    for (dst, src) in hexparts.iter_mut().zip(original_parts) {
        *dst = src.map(HexPtr::Input);
    }

    let mut count = 0usize;
    let mut input_doublecolon = None;
    while count < hexparts.len() {
        let Some(ptr) = hexparts[count] else { break };
        if hex_ptr_byte(host, ptr, 0) == b':' {
            input_doublecolon = Some(count);
        }
        hexparts[count] = Some(strip_hexpart_zeroes(host, ptr));
        count += 1;
    }

    if count == 0 {
        return CanonizedIp6::new(Vec::new());
    }

    let last = hexparts[count - 1].unwrap_or(HexPtr::StaticZero);
    let mut ip4 = None;
    if hex_ptr_byte(host, last, hex_ptr_span(host, last)) == b'.' {
        ip4 = Some(last);
        count -= 1;
    }

    let maxparts = if ip4.is_some() { 6 } else { 8 };

    if let Some(doublecolon) = input_doublecolon {
        debug_assert!(count <= maxparts + 1);
        if count == maxparts + 1 {
            for j in doublecolon..count.saturating_sub(1) {
                hexparts[j] = hexparts[j + 1];
            }
            count -= 1;
        } else {
            let mut j = maxparts;
            while count > doublecolon + 1 {
                j -= 1;
                count -= 1;
                hexparts[j] = hexparts[count];
            }
            while j > doublecolon {
                j -= 1;
                hexparts[j] = Some(HexPtr::StaticZero);
            }
            count = maxparts;
        }
    }
    debug_assert_eq!(count, maxparts);

    let mut maxspan = 0usize;
    let mut span = 0usize;
    let mut doublecolon = 0usize;
    for (i, part) in hexparts.iter().enumerate().take(maxparts) {
        let ptr = part.unwrap_or(HexPtr::StaticZero);
        if hex_ptr_byte(host, ptr, 0) == b'0' {
            span += 1;
        } else if span > maxspan {
            doublecolon = i - span;
            maxspan = span;
            span = 0;
        } else {
            span = 0;
        }
    }
    if span > maxspan {
        doublecolon = maxparts - span;
        maxspan = span;
    }

    let mut out = Vec::with_capacity(45);
    for (i, part) in hexparts.iter().enumerate().take(maxparts) {
        if i == doublecolon {
            if i == 0 {
                out.extend_from_slice(b"::");
            } else {
                out.push(b':');
            }
        } else if i > doublecolon && i < doublecolon + maxspan {
            continue;
        } else {
            let ptr = part.unwrap_or(HexPtr::StaticZero);
            let len = hex_ptr_span(host, ptr);
            for offset in 0..len {
                out.push(hex_ptr_byte(host, ptr, offset));
            }
            if hex_ptr_byte(host, ptr, len) == b':' {
                out.push(b':');
            }
        }
    }

    if let Some(ip4_ptr) = ip4 {
        let (original_ip4_len, visible_ip4_len) = scan_embedded_ipv4_in_place(host, ip4_ptr);
        let HexPtr::Input(ip4_start) = ip4_ptr else {
            unreachable!()
        };

        let mut ip4_bytes = if original_ip4_len == 0 {
            Vec::new()
        } else {
            host[ip4_start..ip4_start + original_ip4_len].to_vec()
        };

        if doublecolon == 0 && maxspan == 6 && original_ip4_len == 7 {
            if visible_ip4_len == 7 && ip4_bytes == b"0.0.0.0" {
                ip4_bytes.clear();
            } else if visible_ip4_len == 7 && ip4_bytes == b"0.0.0.1" {
                ip4_bytes.clear();
                ip4_bytes.push(b'1');
            }
        }

        out.extend_from_slice(&ip4_bytes);
    }

    CanonizedIp6::new(out)
}

/// Returns the length of a valid IPv6-address prefix, or zero.
///
/// The scanner deliberately preserves upstream Sofia-SIP acceptance behavior,
/// including edge-case behavior required for parity with `torture_bnf.c`.
#[must_use]
pub fn span_ip6_address(input: impl BnfInput) -> usize {
    map_bnf_input(input, |host| {
        span_canonic_ip6(host).map_or(0, |(len, _, _)| len)
    })
}

/// Scans an IPv6 address and canonizes it in place when needed.
///
/// Canonization strips leading zeroes and chooses the longest zero run for
/// `::`, reproducing upstream Sofia-SIP's byte-level output exactly.
#[must_use]
pub fn scan_ip6_address(input: &mut [u8]) -> Option<ScanOutcome> {
    let (consumed, canonize, hexparts) = span_canonic_ip6(input)?;

    if !canonize {
        return Some(ScanOutcome::new(consumed, consumed, false));
    }

    // Upstream's compression-site choice can make the rewritten address one
    // byte longer than the scanned token when the input already compressed an
    // equivalent zero run elsewhere. C asserts or overwrites the remainder in
    // that case; the safe port leaves the valid input representation unchanged.
    let original = input[..consumed].to_vec();
    let canonical = canonize_ip6(input, hexparts);
    let internal_len = canonical.bytes.len();
    if internal_len > consumed {
        input[..consumed].copy_from_slice(&original);
        return Some(ScanOutcome::new(consumed, consumed, false));
    }

    input[..internal_len].copy_from_slice(&canonical.bytes);
    if internal_len < consumed {
        input[internal_len] = 0;
    }

    Some(ScanOutcome::new(consumed, canonical.visible_len, true))
}

/// Returns the length of a valid bracketed IPv6 reference prefix, or zero.
#[must_use]
pub fn span_ip6_reference(input: impl BnfInput) -> usize {
    map_bnf_input(input, |host| {
        if byte_at(host, 0) != b'[' {
            return 0;
        }
        let Some((len, _, _)) = span_canonic_ip6(&host[1..]) else {
            return 0;
        };
        if len > 0 && byte_at(host, len + 1) == b']' {
            len + 2
        } else {
            0
        }
    })
}

/// Scans a bracketed IPv6 reference and canonizes the address inside the
/// brackets in place.
#[must_use]
pub fn scan_ip6_reference(input: &mut [u8]) -> Option<ScanOutcome> {
    if byte_at(input, 0) != b'[' {
        return None;
    }

    let (address_len, canonize, hexparts) = span_canonic_ip6(&input[1..])?;
    if address_len == 0 || byte_at(input, address_len + 1) != b']' {
        return None;
    }
    let consumed = address_len + 2;

    if !canonize {
        return Some(ScanOutcome::new(consumed, consumed, false));
    }

    // See scan_ip6_address: never let an upstream canonization edge case
    // overwrite bytes beyond the scanned reference.
    let original_address = input[1..1 + address_len].to_vec();
    let canonical = canonize_ip6(&mut input[1..], hexparts);
    let internal_len = canonical.bytes.len();
    if internal_len > address_len {
        input[1..1 + address_len].copy_from_slice(&original_address);
        return Some(ScanOutcome::new(consumed, consumed, false));
    }

    input[1..1 + internal_len].copy_from_slice(&canonical.bytes);
    input[internal_len + 1] = b']';
    if internal_len + 2 < consumed {
        input[internal_len + 2] = 0;
    }

    let visible_len = input[..consumed]
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(consumed);

    Some(ScanOutcome::new(consumed, visible_len, true))
}

/// Returns the length of a valid IPv4 address, IPv6 address, or bracketed
/// IPv6 reference prefix.
#[must_use]
pub fn span_ip_address(input: impl BnfInput) -> usize {
    map_bnf_input(input, |host| {
        if host.is_empty() {
            return 0;
        }

        if is_digit(byte_at(host, 0)) {
            let len = parse_ip4_prefix(host).map_or(0, |(len, _, _)| len);
            if len != 0 {
                return len;
            }
        }

        if byte_at(host, 0) == b'[' {
            span_ip6_reference(host)
        } else {
            span_canonic_ip6(host).map_or(0, |(len, _, _)| len)
        }
    })
}

/// Scans a valid IPv4 address, IPv6 address, or bracketed IPv6 reference.
#[must_use]
pub fn scan_ip_address(input: &mut [u8]) -> Option<ScanOutcome> {
    if input.is_empty() {
        return None;
    }

    if input[0] == b'[' {
        return scan_ip6_reference(input);
    }

    if is_digit(input[0]) {
        if let Some(outcome) = scan_ip4_address(input) {
            return Some(outcome);
        }
    }

    scan_ip6_address(input)
}

fn domain_label_span(host: &[u8], start: usize) -> usize {
    if !is_alphanum(byte_at(host, start)) {
        return 0;
    }

    let mut len = 1usize;
    while is_alphanum(byte_at(host, start + len)) || byte_at(host, start + len) == b'-' {
        len += 1;
    }

    if is_alphanum(byte_at(host, start + len - 1)) {
        len
    } else {
        0
    }
}

fn domain_labels_span(host: &[u8]) -> Option<(usize, usize)> {
    if host.is_empty() {
        return None;
    }

    let mut n = 0usize;
    let mut labels = 0usize;

    loop {
        let mut len = domain_label_span(host, n);
        if len == 0 {
            return None;
        }

        labels += 1;

        if byte_at(host, n + len) != b'.' {
            if !is_alpha(byte_at(host, n)) {
                return None;
            }
            let c = byte_at(host, n + len);
            if is_alphanum(c) || c == b'-' || c == b'.' {
                return None;
            }
            return Some((n + len, labels));
        }

        len += 1;
        if !is_alphanum(byte_at(host, n + len)) {
            if !is_alpha(byte_at(host, n)) {
                return None;
            }
            let c = byte_at(host, n + len);
            if is_alphanum(c) || c == b'-' || c == b'.' {
                return None;
            }
            return Some((n + len, labels));
        }

        n += len;
    }
}

/// Returns the length of a valid domain-name prefix, or zero.
#[must_use]
pub fn span_domain(input: impl BnfInput) -> usize {
    map_bnf_input(input, |host| {
        domain_labels_span(host).map_or(0, |(len, _)| len)
    })
}

/// Scans a valid domain name.
///
/// When a multi-label name ends in a dot, the dot is removed in place with a
/// NUL byte while `consumed` still includes that original dot.
#[must_use]
pub fn scan_domain(input: &mut [u8]) -> Option<ScanOutcome> {
    let (consumed, labels) = domain_labels_span(input)?;
    let strip_dot = labels > 1 && byte_at(input, consumed - 1) == b'.';
    let canonized_len = if strip_dot {
        input[consumed - 1] = 0;
        consumed - 1
    } else {
        consumed
    };

    Some(ScanOutcome::new(consumed, canonized_len, strip_dot))
}

/// Returns the length of a valid host prefix: IPv4 address, domain name, or
/// bracketed IPv6 reference.
#[must_use]
pub fn span_host(input: impl BnfInput) -> usize {
    map_bnf_input(input, |host| {
        if host.is_empty() {
            return 0;
        }

        if byte_at(host, 0) == b'[' {
            return span_ip6_reference(host);
        }

        if is_digit(byte_at(host, 0)) {
            if let Some((len, _, _)) = parse_ip4_prefix(host) {
                return len;
            }
        }

        domain_labels_span(host).map_or(0, |(len, _)| len)
    })
}

/// Scans a valid host prefix and applies the corresponding IP/domain
/// canonization in place.
#[must_use]
pub fn scan_host(input: &mut [u8]) -> Option<ScanOutcome> {
    if input.is_empty() {
        return None;
    }

    if input[0] == b'[' {
        return scan_ip6_reference(input);
    }

    if is_digit(input[0]) {
        if let Some(outcome) = scan_ip4_address(input) {
            return Some(outcome);
        }
    }

    scan_domain(input)
}

fn input_slice(input: impl BnfInput) -> Option<Vec<u8>> {
    input.as_bnf_bytes().map(|b| c_prefix(b).to_vec())
}

fn is_entire(input: impl BnfInput, span: impl FnOnce(&[u8]) -> usize) -> bool {
    map_bnf_input(input, |s| {
        let len = span(s);
        len > 0 && len == s.len()
    })
}

/// Returns true if the complete input is a valid IPv4 address.
#[must_use]
pub fn host_is_ip4_address(input: impl BnfInput) -> bool {
    is_entire(input, |s| parse_ip4_prefix(s).map_or(0, |(len, _, _)| len))
}

/// Returns true if the complete input is a valid IPv6 address.
#[must_use]
pub fn host_is_ip6_address(input: impl BnfInput) -> bool {
    is_entire(input, |s| span_canonic_ip6(s).map_or(0, |(len, _, _)| len))
}

/// Returns true if the complete input is a bracketed IPv6 reference.
#[must_use]
pub fn host_is_ip6_reference(input: impl BnfInput) -> bool {
    is_entire(input, |s| span_ip6_reference(s))
}

/// Deprecated upstream typo alias for [`host_is_ip6_reference`].
#[must_use]
pub fn host_ip6_reference(input: impl BnfInput) -> bool {
    host_is_ip6_reference(input)
}

/// Returns true if the complete input is an IPv4 address, IPv6 address, or
/// bracketed IPv6 reference.
#[must_use]
pub fn host_is_ip_address(input: impl BnfInput) -> bool {
    is_entire(input, |s| span_ip_address(s))
}

/// Returns true if the complete input is a valid domain name.
#[must_use]
pub fn host_is_domain(input: impl BnfInput) -> bool {
    is_entire(input, |s| domain_labels_span(s).map_or(0, |(len, _)| len))
}

/// Returns true if the complete input is a valid host name or IP address.
#[must_use]
pub fn host_is_valid(input: impl BnfInput) -> bool {
    is_entire(input, |s| span_host(s))
}

fn ascii_case_prefix_eq(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.len() >= prefix.len()
        && bytes[..prefix.len()]
            .iter()
            .zip(prefix)
            .all(|(&a, &b)| a.eq_ignore_ascii_case(&b))
}

/// Returns true when the host denotes a local address.
///
/// This recognizes IPv4 loopback (`127/8`), `::1`, `[::1]`, `localhost`, and
/// `localhost.localdomain` with optional trailing dot, as upstream does.
#[must_use]
pub fn host_is_local(input: impl BnfInput) -> bool {
    let Some(host) = input_slice(input) else {
        return false;
    };

    if host_is_ip6_reference(host.as_slice()) {
        return host == b"[::1]";
    }
    if host_is_ip6_address(host.as_slice()) {
        return host == b"::1";
    }
    if host_is_ip4_address(host.as_slice()) {
        return host.starts_with(b"127.");
    }

    let n = domain_labels_span(&host).map_or(0, |(len, _)| len);
    n >= 9
        && ascii_case_prefix_eq(&host, b"localhost")
        && (n == 9
            || ((n == 10 || n == 21 || n == 22)
                && ascii_case_prefix_eq(&host[9..n], &b".localdomain."[..n - 9])))
}

/// Returns true when the complete input is in the `invalid.` domain.
#[must_use]
pub fn host_has_domain_invalid(input: impl BnfInput) -> bool {
    map_bnf_input(input, |host| {
        let mut n = domain_labels_span(host).map_or(0, |(len, _)| len);
        if n < 7 || n != host.len() {
            return false;
        }

        if byte_at(host, n - 1) == b'.' {
            n -= 1;
        }

        if n == 7 {
            ascii_case_prefix_eq(&host[..n], b"invalid")
        } else {
            n >= 8 && ascii_case_prefix_eq(&host[n - 8..n], b".invalid")
        }
    })
}

fn convert_ipv6_text(text: &str) -> Option<([u8; 16], usize)> {
    let address = Ipv6Addr::from_str(text).ok()?;
    let octets = address.octets();
    let mut out = [0u8; 16];

    let v4_mapped = octets[..10] == [0; 10] && octets[10] == 0xff && octets[11] == 0xff;
    let v4_compatible =
        octets[..12] == [0; 12] && octets[12..16] != [0, 0, 0, 0] && octets[12..16] != [0, 0, 0, 1];

    if v4_mapped || v4_compatible {
        out[..4].copy_from_slice(&octets[12..16]);
        Some((out, 4))
    } else {
        out.copy_from_slice(&octets);
        Some((out, 16))
    }
}

fn convert_ip_address(host: &[u8]) -> Option<([u8; 16], usize)> {
    let ipv6_reference_len = span_ip6_reference(host);
    if ipv6_reference_len == host.len() && ipv6_reference_len > 2 {
        let inner = &host[1..ipv6_reference_len - 1];
        if let Ok(text) = str::from_utf8(inner) {
            return convert_ipv6_text(text);
        }
        return None;
    }

    let ipv6_len = span_canonic_ip6(host).map_or(0, |(len, _, _)| len);
    if ipv6_len == host.len() && ipv6_len > 0 {
        if let Ok(text) = str::from_utf8(host) {
            return convert_ipv6_text(text);
        }
        return None;
    }

    let (ipv4_len, _, parts) = parse_ip4_prefix(host)?;
    if ipv4_len != host.len() {
        return None;
    }

    let mut out = [0u8; 16];
    for (index, (start, len)) in parts.iter().copied().enumerate() {
        out[index] = ipv4_value(host, start, len);
    }
    Some((out, 4))
}

fn ascii_casecmp(a: &[u8], b: &[u8]) -> Ordering {
    let len = a.len().min(b.len());
    for index in 0..len {
        let ac = a[index].to_ascii_lowercase();
        let bc = b[index].to_ascii_lowercase();
        if ac != bc {
            return ac.cmp(&bc);
        }
    }
    a.len().cmp(&b.len())
}

/// Compares two host names or IP addresses.
///
/// Valid IP addresses are compared in binary form. IPv4-mapped and
/// IPv4-compatible IPv6 addresses compare equal to the corresponding IPv4
/// address. Other host names compare case-insensitively as bytes. `None`
/// sorts before `Some`, matching upstream null-pointer ordering.
#[must_use]
pub fn host_cmp<A: BnfInput, B: BnfInput>(a: A, b: B) -> Ordering {
    let a_bytes = a.as_bnf_bytes().map(c_prefix);
    let b_bytes = b.as_bnf_bytes().map(c_prefix);

    match (a_bytes, b_bytes) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => {
            let a_ip = convert_ip_address(a);
            let b_ip = convert_ip_address(b);

            if let (Some((a_addr, a_len)), Some((b_addr, b_len))) = (a_ip, b_ip) {
                a_len
                    .cmp(&b_len)
                    .then_with(|| a_addr[..a_len].cmp(&b_addr[..b_len]))
            } else {
                ascii_casecmp(a, b)
            }
        }
    }
}
