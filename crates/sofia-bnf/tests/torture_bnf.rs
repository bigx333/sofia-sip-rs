//! Rust port of every test vector in upstream `libsofia-sip-ua/bnf/torture_bnf.c`.
//!
//! Upstream scanner tests compare C strings after in-place canonization. The
//! helpers below therefore interpret the first NUL byte in the mutable buffer
//! as the end of the visible string, while independently checking the
//! remainder at the scanner's original consumed offset.

use std::cmp::Ordering;

use sofia_bnf::*;

fn count_bnf(flags: u8) -> usize {
    (0..128usize).filter(|&i| BNF_TABLE[i] & flags != 0).count()
}

fn c_prefix(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b == 0) {
        Some(index) => &bytes[..index],
        None => bytes,
    }
}

fn assert_scan(
    scanner: fn(&mut [u8]) -> Option<ScanOutcome>,
    input: &str,
    canonic: &str,
    output: &str,
) {
    let mut buffer = input.as_bytes().to_vec();
    let outcome = scanner(&mut buffer).expect("scanner should accept input");

    assert_eq!(
        outcome.consumed,
        input.len() - output.len(),
        "consumed length"
    );
    assert_eq!(
        &buffer[outcome.consumed..],
        output.as_bytes(),
        "unparsed output for {input:?}"
    );
    assert_eq!(
        c_prefix(&buffer),
        canonic.as_bytes(),
        "canonized C-string for {input:?}"
    );
}

fn assert_scan_error(scanner: fn(&mut [u8]) -> Option<ScanOutcome>, input: &str) {
    let mut buffer = input.as_bytes().to_vec();
    assert_eq!(
        scanner(&mut buffer),
        None,
        "scanner should reject {input:?}"
    );
}

#[test]
fn torture_character_predicates_and_class_counts() {
    assert!(is_token(b'a'));
    assert!(is_token(b'b'));

    const ALPHANUM: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const SIP_TOKEN: &str =
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-.!%*_+`'~";
    const SIP_PARAM: &str =
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-.!%*_+`'~[:]/";
    const URL_UNRESERVED: &str =
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_.!~*'()";

    assert_eq!(span_token(SIP_TOKEN), SIP_TOKEN.len());
    assert_eq!(count_bnf(BNF_TOKEN), SIP_TOKEN.len() + 1);
    assert_eq!(span_param(SIP_PARAM), SIP_PARAM.len());
    assert_eq!(count_bnf(BNF_PARAM), SIP_PARAM.len() + 1);

    let unreserved_and_escape = format!("{URL_UNRESERVED}%");
    assert_eq!(
        span_unreserved(&unreserved_and_escape),
        unreserved_and_escape.len()
    );
    assert_eq!(count_bnf(BNF_UNRESERVED), unreserved_and_escape.len());

    let word = format!("{ALPHANUM}-.!%*_+`'~()<>:\\\"/[]?{{}}");
    assert_eq!(span_word(&word), word.len());
}

#[test]
fn torture_linear_whitespace_spans() {
    assert_eq!(span_lws("  \r\n \r\nLoppuu"), 5);
    assert_eq!(span_lws("  \r\r \nLoppuu"), 2);
    assert_eq!(span_lws("  \n\r \nLoppuu"), 2);
    assert_eq!(span_lws("  \r \nLoppuu"), 4);
    assert_eq!(span_lws("  \n\t \nLoppuu"), 5);
    assert_eq!(span_lws("  \r\n\t \nLoppuu"), 6);
}

#[test]
fn torture_ip4_spans() {
    assert_eq!(span_ip4_address("127.255.249.000,"), 15);
    assert_eq!(span_ip4_address("0.00.000.000:,"), 12);

    assert_eq!(span_ip4_address("256.00.000.000:,"), 0);
    assert_eq!(span_ip4_address("255.00.000.0000,"), 0);
    assert_eq!(span_ip4_address("255.00.000.199."), 0);
}

#[test]
fn torture_ip4_scanning_and_canonization() {
    assert_scan(scan_ip4_address, "010.250.020.000,", "10.250.20.0", ",");
    assert_scan(scan_ip4_address, "0.00.000.000:,", "0.0.0.0", ":,");

    assert_scan_error(scan_ip4_address, "256.00.000.000:,");
    assert_scan_error(scan_ip4_address, "255.00.000.0000,");
    assert_scan_error(scan_ip4_address, "255.00.000.199.");
}

#[test]
fn torture_ip6_spans() {
    assert_eq!(span_ip6_address("dead:beef:feed:ded:0:1:2:3"), 26);
    assert_eq!(span_ip6_address("::beef:feed:ded:0:1:2:3"), 23);
    assert_eq!(span_ip6_address("::255.0.0.0,"), 11);
    assert_eq!(span_ip6_address("::,"), 2);

    assert_eq!(span_ip_address("[dead:beef:feed:ded:0:1:2:3]"), 28);
    assert_eq!(span_ip_address("::255.0.0.0,"), 11);
    assert_eq!(span_ip_address("[::255.0.0.0]:"), 13);

    assert_eq!(span_ip6_address("dead:beef:feed::0ded:0:1:2:3"), 28);
    assert_eq!(
        span_ip6_address("dead:beef:feed::0ded:0000:0001:0002:0003"),
        40
    );

    assert_eq!(
        span_ip6_address("dead:beef:feed::0ded::0000:0001:0002:0003"),
        0
    );
    assert_eq!(
        span_ip6_address("::dead:beef:feed::0ded:0000:0001:0002:0003"),
        0
    );
    assert_eq!(span_ip6_address("dead:beef:feed:ded:0:1:2:3:4"), 0);
    assert_eq!(span_ip6_address("dead:beef:feed:00ded:0:1:2:3"), 0);
    assert_eq!(span_ip6_address("dead:beef:feed:ded:0:1:2:127.0.0.1"), 0);
    assert_eq!(span_ip6_address(":255.0.0.0,"), 0);
    assert_eq!(span_ip6_address("255.0.0.0,"), 0);

    assert_eq!(span_ip_address("::255.0.0.0:5060"), 11);
    assert_eq!(span_ip6_address("[dead:beef:feed:ded:0:1:2:3]"), 0);
    assert_eq!(span_ip6_reference("[dead:beef:feed:ded:0:1:2:3]:1"), 28);
    assert_eq!(span_ip_address("[dead:beef:feed:ded:0:1:2:3]:1"), 28);
    assert_eq!(span_ip_address("[127.0.0.1]:1"), 0);
}

#[test]
fn torture_ip6_scanning_and_canonization() {
    assert_scan(
        scan_ip6_address,
        "dead:beef:feed:ded:0:1:2:3,",
        "dead:beef:feed:ded::1:2:3",
        ",",
    );
    assert_scan(
        scan_ip6_address,
        "::beef:feed:ded:0:1:2:3;",
        "::beef:feed:ded:0:1:2:3;",
        ";",
    );
    assert_scan(
        scan_ip6_address,
        "::beef:feed:ded:0:0:2:3;",
        "0:beef:feed:ded::2:3",
        ";",
    );
    assert_scan(scan_ip6_address, "::255.00.0.0,", "::255.0.0.0", ",");
    assert_scan(scan_ip6_address, "::,", "::,", ",");
    assert_scan(scan_ip6_address, "0:0:0:0:0:0:0:0,", "::", ",");
    assert_scan(scan_ip6_address, "0:0:0:0:0:0:0.0.0.0,", "::", ",");
    assert_scan(scan_ip6_address, "0:0:0:0:0:0:0.0.0.1,", "::1", ",");
    assert_scan(
        scan_ip6_address,
        "dead:beef:feed::0ded:0:1:2:3",
        "dead:beef:feed:ded::1:2:3",
        "",
    );
    assert_scan(
        scan_ip6_address,
        "dead:beef:feed::0ded:0000:0001:0002:0003+",
        "dead:beef:feed:ded::1:2:3",
        "+",
    );
    assert_scan(scan_ip6_address, "1:0:0:2:0:0:0:3,", "1:0:0:2::3", ",");
    assert_scan(scan_ip6_address, "1:0:0:2:0:0:3:4,", "1::2:0:0:3:4", ",");
    assert_scan(scan_ip6_address, "1::2:0:0:0:3,", "1:0:0:2::3", ",");
}

#[test]
fn ipv6_canonization_never_overruns_scanned_prefix() {
    // Upstream selects the first longest zero run without regard to the
    // compression site used by the input. For this input that produces one
    // more byte than was scanned; the Rust port must leave the already valid
    // compressed token unchanged rather than panic or overwrite its remainder.
    for input in ["0:1::2:3:4:5:6", "0:1::2:3:4:5:6,"] {
        let mut buffer = input.as_bytes().to_vec();
        let outcome = scan_ip6_address(&mut buffer).expect("valid IPv6 address");
        assert_eq!(outcome.consumed, 14);
        assert_eq!(&buffer, input.as_bytes());
    }

    let input = "[0:1::2:3:4:5:6],";
    let mut buffer = input.as_bytes().to_vec();
    let outcome = scan_ip6_reference(&mut buffer).expect("valid IPv6 reference");
    assert_eq!(outcome.consumed, 16);
    assert_eq!(&buffer, input.as_bytes());
}

#[test]
fn torture_ip6_scanning_errors() {
    assert_scan_error(
        scan_ip6_address,
        "dead:beef:feed::0ded::0000:0001:0002:0003",
    );
    assert_scan_error(
        scan_ip6_address,
        "::dead:beef:feed::0ded:0000:0001:0002:0003",
    );
    assert_scan_error(scan_ip6_address, "dead:beef:feed:ded:0:1:2:3:4");
    assert_scan_error(scan_ip6_address, "dead:beef:feed:00ded:0:1:2:3");
    assert_scan_error(scan_ip6_address, "dead:beef:feed:ded:0:1:2:127.0.0.1");
    assert_scan_error(scan_ip6_address, ":255.0.0.0,");
    assert_scan_error(scan_ip6_address, "255.0.0.0,");
    assert_scan_error(scan_ip6_address, "dead:beef:feed:ded:0:1:2:3:4:5,");
}

#[test]
fn ipv6_reference_canonized_len_stops_at_first_nul() {
    // This matches upstream byte mutation exactly: the embedded IPv4 tail is
    // compacted before the bracket is reinserted, so the bracket can be after
    // the first NUL and therefore outside the visible C string.
    let input = "[::255.00.0.0],";
    let mut buffer = input.as_bytes().to_vec();
    let outcome = scan_ip6_reference(&mut buffer).expect("valid IPv6 reference");

    assert_eq!(outcome.consumed, 14);
    assert_eq!(outcome.canonized_len, 12);
    assert_eq!(&buffer[..outcome.canonized_len], b"[::255.0.0.0");
    assert_eq!(buffer[outcome.canonized_len], 0);
    assert_eq!(buffer[outcome.consumed], b',');
}

#[test]
fn torture_ip6_reference_scanning_errors() {
    assert_scan_error(
        scan_ip6_reference,
        "[dead:beef:feed::0ded::0000:0001:0002:0003]:",
    );
    assert_scan_error(
        scan_ip6_reference,
        "[::dead:beef:feed::0ded:0000:0001:0002:0003]+",
    );
    assert_scan_error(scan_ip6_reference, "[dead:beef:feed:ded:0:1:2:3:4]+");
    assert_scan_error(scan_ip6_reference, "[dead:beef:feed:00ded:0:1:2:3]+");
    assert_scan_error(scan_ip6_reference, "[dead:beef:feed:ded:0:1:2:127.0.0.1]");
    assert_scan_error(scan_ip6_reference, "[:255.0.0.0],");
    assert_scan_error(scan_ip6_reference, "[255.0.0.0],");
    assert_scan_error(scan_ip6_reference, "[dead:beef:feed:ded:0:1:2:]");
}

#[test]
fn torture_null_host_predicates() {
    assert!(!host_is_ip4_address(None::<&str>));
    assert!(!host_is_ip6_address(None::<&str>));
    assert!(!host_ip6_reference(None::<&str>));
    assert!(!host_is_ip_address(None::<&str>));
    assert!(!host_is_domain(None::<&str>));
    assert!(!host_is_valid(None::<&str>));
    assert!(!host_has_domain_invalid(None::<&str>));
}

#[test]
fn torture_host_spans() {
    assert_eq!(span_host("rama"), 4);
    assert_eq!(span_host("ra-ma.1-2.3-4.a4-9."), 19);
    assert_eq!(span_host("a.1.b"), 5);
    assert_eq!(span_host("127.255.249.000.a,"), 17);
    assert_eq!(span_host("127.255.249.000,"), 15);
    assert_eq!(span_host("0.00.000.000:,"), 12);
    assert_eq!(span_host("127.255.249.000,"), 15);
    assert_eq!(span_host("[dead:beef:feed:ded:0:1:2:3]:1"), 28);
    assert_eq!(span_host("[dead:beef:feed:ded::1:2:3]:1"), 27);
    assert_eq!(span_host("[::127.0.0.1]:1"), 13);
}

#[test]
fn torture_host_scanning() {
    assert_scan(scan_host, "rama", "rama", "");
    assert_scan(scan_host, "rama.", "rama.", "");
    assert_scan(scan_ip4_address, "127.255.249.000,", "127.255.249.0", ",");
    assert_scan(scan_host, "127.255.249.000,", "127.255.249.0", ",");
    assert_scan(scan_host, "a.1.b.", "a.1.b", "");
    assert_scan(scan_host, "ra-ma.1-2.3-4.a4-9.", "ra-ma.1-2.3-4.a4-9", "");
    assert_scan(scan_host, "127.255.249.000.a,", "127.255.249.000.a,", ",");
    assert_scan(scan_host, "0.00.000.000:,", "0.0.0.0", ":,");
    assert_scan(scan_host, "127.255.249.000,", "127.255.249.0", ",");
    assert_scan(
        scan_host,
        "[dead:beef:feed:ded:0:1:2:3]:1",
        "[dead:beef:feed:ded::1:2:3]",
        ":1",
    );
    assert_scan(scan_host, "[::127.0.0.1]:1", "[::127.0.0.1]:1", ":1");
}

#[test]
fn torture_invalid_host_spans() {
    assert_eq!(span_host("256.00.000.000:,"), 0);
    assert_eq!(span_host("255.00.000.0000,"), 0);
    assert_eq!(span_host("255.00.000.199."), 0);
    assert_eq!(span_host("[127.0.0.1]:1"), 0);
    assert_eq!(span_domain("rama.1"), 0);
    assert_eq!(span_domain("-ma.1-2.3-4.a4-9."), 0);
    assert_eq!(span_domain("a..b"), 0);
    assert_eq!(span_domain("a.b.-"), 0);
    assert_eq!(span_domain("a.b-"), 0);
}

#[test]
fn torture_host_is_local() {
    assert!(!host_is_local("126.0.0.0"));
    assert!(host_is_local("127.0.0.0"));
    assert!(host_is_local("127.0.0.2"));
    assert!(!host_is_local("0.0.0.0"));
    assert!(host_is_local("::1"));
    assert!(host_is_local("::1"));
    assert!(!host_is_local("::1:3fff"));
    assert!(host_is_local("[::1]"));
    assert!(!host_is_local("localdomain.domain.org"));
    assert!(!host_is_local("localhost.domain.org"));
    assert!(host_is_local("localhost"));
    assert!(host_is_local("localhost.localdomain"));
    assert!(host_is_local("localhost."));
    assert!(host_is_local("localhost.localdomain."));
    assert!(!host_is_local("localhost.localdomain.org"));
}

#[test]
fn torture_host_has_domain_invalid() {
    assert!(host_has_domain_invalid("invalid"));
    assert!(host_has_domain_invalid("invalid."));
    assert!(host_has_domain_invalid("1.invalid"));
    assert!(host_has_domain_invalid("1.invalid."));
    assert!(!host_has_domain_invalid("1invalid"));
    assert!(!host_has_domain_invalid("valid."));
    assert!(!host_has_domain_invalid("1-.invalid."));
}

#[test]
fn torture_host_is_domain() {
    assert!(!host_is_domain("127.0.0.1"));
    assert!(host_is_domain("3.com"));
    assert!(host_is_domain("127.0.0.com"));
    assert!(!host_is_domain("actra.0.1"));
}

#[test]
fn torture_host_cmp() {
    assert_eq!(host_cmp("127.0.0.1", "127.0.0.01"), Ordering::Equal);
    assert_ne!(
        host_cmp(
            "[0ffff:0ffff:0ffff:0ffff:0ffff:0ffff:255.255.255.255]",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        ),
        Ordering::Equal
    );

    assert_eq!(
        host_cmp(
            "[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        ),
        Ordering::Equal
    );
    assert_eq!(host_cmp("::1", "::001"), Ordering::Equal);
    assert_eq!(host_cmp("[::1]", "::1"), Ordering::Equal);
    assert_eq!(host_cmp("[::1]", "::0.0.0.1"), Ordering::Equal);
    assert_eq!(host_cmp("::ffff:127.0.0.1", "127.0.0.1"), Ordering::Equal);
    assert_eq!(
        host_cmp("::ffff:127.0.0.1", "::ffff:7f00:1"),
        Ordering::Equal
    );
    assert_eq!(
        host_cmp("::ffff:127.0.0.1", "::ffff:7f00:1"),
        Ordering::Equal
    );
    assert_eq!(
        host_cmp("[::ffff:127.0.0.1]", "[::7f00:1]"),
        Ordering::Equal
    );

    assert_ne!(host_cmp("::", "0.0.0.0"), Ordering::Equal);
    assert_ne!(host_cmp("::1", "0.0.0.1"), Ordering::Equal);
}

#[test]
fn upstream_character_class_compatibility_edges() {
    // These are table-bit consequences in upstream `_bnf_table`, not strict
    // RFC grammar assignments.
    assert!(is_token(b'$'));
    assert!(!is_rfc3261_token(b'$'));
    assert_eq!(span_token("$tail"), 5);
    assert_eq!(span_rfc3261_token("$tail"), 0);

    assert!(is_unreserved(b'%'));
    assert!(is_mark(b'%'));
    assert!(!is_url_mark(b'%'));

    assert!(is_user(b'/'));
    assert!(!is_user(b':'));
    assert!(is_userinfo(b':'));
    assert!(!is_rfc3986_userinfo(b'?'));
    assert!(is_rfc3986_userinfo(b':'));
}

#[test]
fn upstream_ipv6_acceptance_edges_are_preserved() {
    // span_canonic_ip6() stops before counting more than eight hexparts. These
    // forms are not valid RFC 4291 addresses, but upstream Sofia-SIP accepts
    // the complete strings at the referenced commit.
    for invalid_but_upstream_accepted in
        ["::1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8::", "1:2:3:4:5:6:7::8"]
    {
        assert_eq!(
            span_ip6_address(invalid_but_upstream_accepted),
            invalid_but_upstream_accepted.len()
        );
    }

    // Upstream marks a hexpart for canonization whenever its second byte is
    // zero. For the full-width address below, that emits the longest zero
    // compression even though "10" is not a zero hexpart.
    assert_scan(
        scan_ip6_address,
        "10:2:3:4:5:6:7:8,",
        "::2:3:4:5:6:7:8",
        ",",
    );
}

#[test]
fn quoted_comment_and_additional_whitespace_spans() {
    assert_eq!(span_quoted("\"quoted\""), 8);
    assert_eq!(span_quoted("\"a\\\"b\"tail"), 6);
    assert_eq!(span_quoted("not-quoted"), 0);
    assert_eq!(span_quoted("\"unterminated"), 0);
    assert_eq!(span_quoted("\"unterminated\\"), 0);
    assert_eq!(span_quoted("\"unterminated\0\"tail"), 0);
    assert_eq!(span_quoted("\"escaped\\\0\"tail"), 0);

    assert_eq!(span_comment("(comment)"), 9);
    assert_eq!(span_comment("(nested(comment))tail"), 17);
    assert_eq!(span_comment("(escaped\\))tail"), 11);
    assert_eq!(span_comment("(unterminated"), 0);
    assert_eq!(span_comment("(unterminated\0)tail"), 0);
    assert_eq!(span_comment("x(comment)"), 0);

    assert_eq!(span_crlf("\r\n\r\nnext"), 4);
    assert_eq!(span_sws(" \t\r\n value"), 5);
    assert_eq!(span_ws(" \tvalue"), 2);
    assert_eq!(span_non_ws("abc def"), 3);
    assert_eq!(span_non_crlf("abc\r\n"), 3);
    assert_eq!(span_non_lws("abc def"), 3);
    assert_eq!(span_non_ws(b"abc\0 def"), 3);
    assert_eq!(span_non_crlf(b"abc\0\r\n"), 3);
    assert_eq!(span_non_lws(b"abc\0 def"), 3);
}

#[test]
fn uri_userinfo_password_and_hnv_spans() {
    assert_eq!(span_uric("abc%20def;/?@&=+$,tail"), 22);
    assert_eq!(span_uric("abc%2xdef"), 3);
    assert_eq!(span_uric("abc%2"), 3);
    assert!(is_uric(b'@'));
    assert!(is_uric(b'%'));

    assert!(is_hnv_unreserved(b'['));
    assert!(is_hnv_unreserved(b']'));
    assert!(is_hnv_unreserved(b'/'));
    assert!(is_hnv_unreserved(b'?'));
    assert!(is_hnv_unreserved(b':'));
    assert!(is_hnv_unreserved(b'+'));
    assert!(is_hnv_unreserved(b'$'));

    assert_eq!(span_userinfo("user&=+$,;?/%41@host"), 15);
    assert_eq!(span_password("pass&=+$,%41;not-password"), 12);
    assert!(is_password(b','));
    assert!(!is_password(b';'));
    assert!(is_userinfo(b';'));

    assert_eq!(span_hnv("x-roadmap/[v1]?+$,=eq"), 17);
    assert_eq!(span_url_scheme("sip+1.0:rest"), 7);
}

#[test]
fn rfc3986_strict_predicates_are_explicitly_available() {
    assert!(is_rfc3986_unreserved(b'~'));
    assert!(is_rfc3986_unreserved(b'_'));
    assert!(!is_rfc3986_unreserved(b'!'));
    assert!(is_rfc3986_reserved(b'#'));
    assert!(is_rfc3986_reserved(b'['));
    assert!(is_rfc3986_reserved(b'!'));
    assert!(!is_rfc3986_reserved(b'a'));

    assert!(is_uri_reserved(b'@'));
    assert!(is_uri_reserved(b'&'));
    assert!(!is_uri_reserved(b'#'));
}
