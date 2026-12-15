//! Domain-name validation, normalization, search expansion, and reverse
//! lookup naming.

use std::net::IpAddr;

use crate::error::SresError;
use crate::wire::{MAX_LABEL_LEN, MAX_NAME_WIRE_LEN};

/// Maximum textual input length accepted by upstream Sofia resolver APIs.
///
/// The RFC wire-format limit of 255 octets is stricter and is enforced by
/// [`validate_domain`]. This constant is retained as a porting reference and
/// for tests mirroring `torture_sresolv.c`.
pub const SRES_MAXDNAME: usize = 1024;

/// Returns true when `name` is explicitly absolute (ends in a dot).
pub fn is_absolute(name: &str) -> bool {
    name.ends_with('.')
}

/// Validates a domain name for use by this resolver.
///
/// Names may be absolute or relative. Labels are limited to 63 octets, the
/// complete wire representation to 255 octets, and labels may contain ASCII
/// letters, digits, hyphens, and underscores. Underscores are required for
/// service names such as `_sip._udp`. Other ASCII punctuation, whitespace,
/// control characters, and non-ASCII text are rejected; callers using
/// internationalized names must convert them to punycode first.
pub fn validate_domain(name: &str) -> Result<(), SresError> {
    if name.is_empty() {
        return Err(SresError::invalid_domain(name, "name is empty"));
    }
    if name == "." {
        return Ok(());
    }
    if name.len() > SRES_MAXDNAME {
        return Err(SresError::NameTooLong { len: name.len() });
    }

    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        return Ok(());
    }

    let mut wire_len = 1_usize; // Root terminator.
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(SresError::invalid_domain(name, "empty label"));
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(SresError::invalid_domain(
                name,
                format!("label is longer than {MAX_LABEL_LEN} octets"),
            ));
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(SresError::invalid_domain(
                name,
                "labels may contain only ASCII letters, digits, hyphen, and underscore",
            ));
        }
        wire_len += label.len() + 1;
    }

    if wire_len > MAX_NAME_WIRE_LEN {
        return Err(SresError::NameTooLong { len: wire_len });
    }
    Ok(())
}

/// Canonicalizes a domain name as lowercase ASCII with a trailing dot.
///
/// The root name canonicalizes to `.`. Relative input is interpreted as a
/// complete name for canonicalization purposes; use [`expand_search`] when
/// resolver search semantics are desired.
pub fn canonicalize_domain(name: &str) -> Result<String, SresError> {
    validate_domain(name)?;
    if name == "." {
        return Ok(".".to_owned());
    }

    let without_dot = name.strip_suffix('.').unwrap_or(name);
    let mut canonical = without_dot.to_ascii_lowercase();
    canonical.push('.');
    Ok(canonical)
}

/// Returns a display form without the final root dot. The root name remains
/// `.`.
pub fn strip_final_dot(name: &str) -> &str {
    if name == "." {
        name
    } else {
        name.strip_suffix('.').unwrap_or(name)
    }
}

/// Splits a domain name into labels in left-to-right order.
///
/// Absolute and relative spellings produce the same labels. The root name
/// produces an empty vector.
pub fn split_labels(name: &str) -> Result<Vec<String>, SresError> {
    validate_domain(name)?;
    if name == "." {
        return Ok(Vec::new());
    }
    Ok(name
        .strip_suffix('.')
        .unwrap_or(name)
        .split('.')
        .map(str::to_ascii_lowercase)
        .collect())
}

/// Expands a possibly relative name using resolver search domains.
///
/// This follows the conventional `resolv.conf` ordering: when the input has
/// at least `ndots` dots it is tried as an absolute name first, otherwise
/// search-domain variants are tried first. The unqualified name as an
/// absolute name is always included exactly once as a fallback. An input
/// already ending in a dot produces only that absolute name.
pub fn expand_search(
    name: &str,
    search_domains: &[String],
    ndots: usize,
) -> Result<Vec<String>, SresError> {
    validate_domain(name)?;
    if is_absolute(name) {
        return Ok(vec![canonicalize_domain(name)?]);
    }

    let unqualified = canonicalize_domain(name)?;
    let dots = name.as_bytes().iter().filter(|byte| **byte == b'.').count();
    let mut expanded = Vec::new();
    let mut push_unique = |candidate: String| {
        if !expanded
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&candidate))
        {
            expanded.push(candidate);
        }
    };

    if dots >= ndots {
        push_unique(unqualified.clone());
    }

    for domain in search_domains {
        validate_domain(domain)?;
        let canonical_suffix = canonicalize_domain(domain)?;
        let suffix = strip_final_dot(&canonical_suffix);
        if suffix == "." || suffix.is_empty() {
            push_unique(unqualified.clone());
        } else {
            let candidate =
                format!("{}.{suffix}.", name.trim_end_matches('.')).to_ascii_lowercase();
            // Two individually valid names can still exceed the 255-octet
            // wire limit when concatenated. Such a candidate can never be
            // queried successfully, so do not emit it.
            if validate_domain(&candidate).is_ok() {
                push_unique(candidate);
            }
        }
    }

    push_unique(unqualified);
    Ok(expanded)
}

/// Formats the reverse-lookup domain for an IP address.
///
/// IPv4 uses `in-addr.arpa`. IPv6 uses nibble-reversed `ip6.arpa` unless
/// `ip6_dotint` is enabled, in which case Sofia's compatibility suffix
/// `ip6.int` is used.
pub fn reverse_name(address: IpAddr, ip6_dotint: bool) -> String {
    match address {
        IpAddr::V4(ipv4) => {
            let octets = ipv4.octets();
            format!(
                "{}.{}.{}.{}.in-addr.arpa.",
                octets[3], octets[2], octets[1], octets[0]
            )
        }
        IpAddr::V6(ipv6) => {
            let mut reversed = String::new();
            for nibble in ipv6.octets().iter().rev().flat_map(|octet| {
                [
                    char::from_digit(u32::from(octet & 0x0f), 16).unwrap(),
                    char::from_digit(u32::from(octet >> 4), 16).unwrap(),
                ]
            }) {
                reversed.push(nibble);
                reversed.push('.');
            }
            let suffix = if ip6_dotint { "ip6.int" } else { "ip6.arpa" };
            format!("{reversed}{suffix}.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn canonicalization_lowercases_and_adds_final_dot() {
        assert_eq!(canonicalize_domain("ExAmPle.Com").unwrap(), "example.com.");
        assert_eq!(canonicalize_domain("ExAmPle.Com.").unwrap(), "example.com.");
        assert_eq!(canonicalize_domain(".").unwrap(), ".");
    }

    #[test]
    fn validation_rejects_empty_labels_and_long_labels() {
        assert!(validate_domain("example..com").is_err());
        assert!(validate_domain(&format!("{}.com", "a".repeat(64))).is_err());
        assert!(validate_domain("white space.example").is_err());
        assert!(validate_domain("_sip._udp.example.com").is_ok());
    }

    #[test]
    fn validation_rejects_wire_names_over_255_octets() {
        let label = "a".repeat(63);
        let name = format!("{label}.{label}.{label}.{label}");
        assert!(validate_domain(&name).is_err());
    }

    #[test]
    fn torture_name_longer_than_sres_maxdname_is_rejected() {
        let name = "a".repeat(2048);
        assert!(matches!(
            validate_domain(&name),
            Err(SresError::NameTooLong { .. })
        ));
    }

    #[test]
    fn labels_are_split_without_root_or_case() {
        assert_eq!(
            split_labels("_SIP._UDP.Example.COM.").unwrap(),
            vec!["_sip", "_udp", "example", "com"]
        );
        assert!(split_labels(".").unwrap().is_empty());
    }

    #[test]
    fn search_expansion_uses_ndots_ordering() {
        let search = vec!["example.com".to_owned(), "example.net".to_owned()];
        assert_eq!(
            expand_search("host", &search, 1).unwrap(),
            vec!["host.example.com.", "host.example.net.", "host."]
        );
        assert_eq!(
            expand_search("host.sub", &search, 1).unwrap(),
            vec![
                "host.sub.",
                "host.sub.example.com.",
                "host.sub.example.net."
            ]
        );
        assert_eq!(expand_search("host.", &search, 1).unwrap(), vec!["host."]);
    }

    #[test]
    fn search_expansion_omits_candidates_over_wire_limit() {
        let label = "a".repeat(63);
        let search = vec![format!("{label}.{label}.{label}.example")];
        let expanded = expand_search(&label, &search, 1).unwrap();
        assert_eq!(expanded, vec![format!("{label}.")]);
    }

    #[test]
    fn reverse_names_match_rfc_layouts() {
        assert_eq!(
            reverse_name(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), false),
            "1.2.0.192.in-addr.arpa."
        );
        assert_eq!(
            reverse_name(IpAddr::V6(Ipv6Addr::LOCALHOST), false),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa."
        );
        assert!(reverse_name(IpAddr::V6(Ipv6Addr::LOCALHOST), true).ends_with("ip6.int."));
        let upstream = "3ffe:1200:3012:c000:0a08:20ff:fe7d:e7ac"
            .parse::<Ipv6Addr>()
            .unwrap();
        assert_eq!(
            reverse_name(IpAddr::V6(upstream), true),
            "c.a.7.e.d.7.e.f.f.f.0.2.8.0.a.0.0.0.0.c.2.1.0.3.0.0.2.1.e.f.f.3.ip6.int."
        );
    }
}
