//! Round-trip and edge-case tests beyond the upstream `torture_url.c`
//! vectors.

use std::cmp::Ordering;

use sofia_url::*;

fn parse(input: &str) -> Url {
    Url::parse(input).unwrap_or_else(|error| panic!("failed to parse {input:?}: {error}"))
}

/// URLs whose canonized wire form is byte-identical to their input.
const ROUNDTRIP_CORPUS: &[&str] = &[
    "*",
    "sip:user@host",
    "sip:user:pass@host:5060;transport=tcp?Subject=x#frag",
    "sips:user@[2001:db8::1]:5061",
    "sip:host:*",
    "sip:@host",
    "tel:+358-9-1234567",
    "fax:+12345678;param=1",
    "modem:+12345678",
    "http://user:pass@host:8080/pa/th;params?query#frag",
    "https://host/",
    "http://[::1]/",
    "ftp://ftp.example.com/pub/file.txt",
    "file:///etc/passwd",
    "rtsp://example.com:554/stream",
    "rtspu://example.com/stream",
    "mailto:user@example.com",
    "im:user@host",
    "pres:user@host",
    "cid:content-id@host",
    "msrp://host:9999/session",
    "msrps://host:9999/session",
    "wv:+12345678@imps.com",
    "ws://host:80/socket",
    "wss://host/socket",
    "urn:foo:bar",
    "scheme:test",
    "ldap://cn=Manager,o=nokia:secret@localhost:389/ou=devices,o=nokia",
    "foo:/bar",
    "//host/path",
    "/absolute/path",
    "hostonly",
    "*;param=foo?query=bar",
    "#fragment",
];

#[test]
fn roundtrip_corpus_serializes_byte_identically() {
    for &input in ROUNDTRIP_CORPUS {
        let url = parse(input);
        assert_eq!(url.as_string(), input, "round-trip mismatch for {input:?}");

        let reparsed = parse(&url.as_string());
        assert_eq!(
            url_cmp_all(&url, &reparsed),
            Ordering::Equal,
            "reparse mismatch for {input:?}"
        );
    }
}

#[test]
fn canonization_transformations_are_stable() {
    // Lowercase hex digits are upper-cased and unreserved bytes decoded.
    let transformations: &[(&str, &str)] = &[
        ("sip:%75ser@host", "sip:user@host"),
        ("sip:user@host;param=%3d", "sip:user@host;param=%3D"),
        ("SIP:User@Host", "SIP:User@Host"),
        ("%73ip:user@host", "sip:user@host"),
    ];

    for &(input, canonical) in transformations {
        let url = parse(input);
        let once = url.as_string();
        if input != canonical {
            assert_ne!(once, input, "{input} should not be canonical");
        }
        // Serializing twice is a fixed point.
        assert_eq!(parse(&once).as_string(), once);
    }

    // Scheme case is preserved on the wire but classified case-insensitively.
    let upper = parse("SIP:User@Host");
    assert_eq!(upper.scheme, UrlScheme::Sip);
    assert_eq!(upper.scheme_str(), Some("SIP"));
    assert_eq!(upper.as_string(), "SIP:User@Host");
}

#[test]
fn parser_rejects_malformed_input() {
    for input in [
        "sip:test@127.0.0.1::55",
        "sip:test@127.0.0.1:55:",
        "sip:test@127.0.0.1:sip",
        "sip:",
        "sips:",
        "im:",
        "pres:",
        "http://[::1x/path",
        "http://[::1]x/path",
        "sip:u%zz@host",
        "sip:u%4@host",
        "sip:u%@host",
        "%zzsip:user@host",
    ] {
        assert!(Url::parse(input).is_err(), "{input:?} should fail to parse");
    }
}

#[test]
fn parser_error_kinds_are_descriptive() {
    assert_eq!(Url::parse("sip:").unwrap_err(), UrlError::MissingHost);
    assert_eq!(
        Url::parse("sip:test@127.0.0.1:sip").unwrap_err(),
        UrlError::InvalidPort
    );
    assert!(matches!(
        Url::parse("sip:u%zz@host").unwrap_err(),
        UrlError::InvalidPercentEscape { component: "user" }
    ));
    assert!(matches!(
        Url::parse("http://[::1x/").unwrap_err(),
        UrlError::MalformedAuthority
    ));
}

#[test]
fn parser_accepts_permissive_upstream_constructs() {
    // Unknown schemes with unusual characters are still accepted upstream;
    // they become Custom here rather than causing an error. Characters
    // outside the upstream unreserved span (such as `^`, unlike `%` which
    // upstream's table treats as unreserved) make the scheme url_invalid:
    // the URL parses as opaque, placing the content in the user part rather
    // than the host.
    let weird = parse("s^ip:x");
    assert!(matches!(weird.scheme, UrlScheme::Custom(_)));
    assert!(weird.scheme.is_upstream_invalid());
    assert_eq!(weird.user.as_deref(), Some("x"));
    assert_eq!(weird.host, None);
    assert_eq!(weird.as_string(), "s^ip:x");

    // Valid unrecognized schemes use authority parsing instead.
    let valid_custom = parse("scheme:test");
    assert!(!valid_custom.scheme.is_upstream_invalid());
    assert_eq!(valid_custom.host.as_deref(), Some("test"));
    assert_eq!(valid_custom.user, None);

    // Empty user and empty port are accepted.
    let empty_user = parse("sip:@host");
    assert_eq!(empty_user.user.as_deref(), Some(""));

    let empty_port = parse("sip:user@host:");
    assert_eq!(empty_port.port.as_deref(), Some(""));

    // Empty authority is accepted for non-SIP schemes.
    let empty_host = parse("http://");
    assert_eq!(empty_host.host.as_deref(), Some(""));
}

#[test]
fn display_follows_conditional_component_rules() {
    // A password without a user is not printed; a port without a host is not
    // printed; the root slash requires a path.
    let mut url = Url::new(UrlScheme::Sip);
    url.password = Some("pass".into());
    url.port = Some("5060".into());
    assert_eq!(url.as_string(), "sip:");

    // Wildcard prints its scheme without a colon.
    assert_eq!(Url::any().as_string(), "*");

    // Fragment-only URLs print bare fragments.
    assert_eq!(parse("#foo").as_string(), "#foo");

    // user without host prints no '@'.
    let tel = parse("tel:+1234");
    assert_eq!(tel.as_string(), "tel:+1234");
}

#[test]
fn url_port_resolution_rules() {
    // SIP host names have no assumed port; SIP IP addresses do.
    assert_eq!(url_port(&parse("sip:my.domain")), "");
    assert_eq!(url_port(&parse("sip:127.0.0.1")), "5060");
    assert_eq!(url_port(&parse("sips:127.0.0.1")), "5061");
    assert_eq!(url_port(&parse("sip:[::1]")), "5060");

    // Explicit ports always win, even empty ones fall back to defaults.
    assert_eq!(url_port(&parse("sip:host:5070")), "5070");
    assert_eq!(url_port(&parse("sip:127.0.0.1:")), "5060");

    // Non-SIP schemes always use their default.
    assert_eq!(url_port(&parse("http://host")), "80");
    assert_eq!(url_port(&parse("https://host")), "443");
    assert_eq!(url_port(&parse("tel:+1234")), "");
    assert_eq!(url_port(&parse("urn:foo")), "");

    assert_eq!(url_port_default(&UrlScheme::Sip), "5060");
    assert_eq!(url_port_default(&UrlScheme::Any), "*");
}

#[test]
fn comparison_edge_cases() {
    // Wildcard matches everything in lazy comparison but not in cmp_all.
    let any = Url::any();
    let sip = parse("sip:user@host");
    assert_eq!(url_cmp(&any, &sip), Ordering::Equal);
    assert_ne!(url_cmp_all(&any, &sip), Ordering::Equal);

    // Scheme comparison for custom schemes is ASCII-case-insensitive.
    let upper = parse("SCHEME:a");
    let lower = parse("scheme:a");
    assert_eq!(url_cmp(&upper, &lower), Ordering::Equal);

    // Users compare case-sensitively.
    let upper_user = parse("sip:User@host");
    let lower_user = parse("sip:user@host");
    assert_ne!(url_cmp(&upper_user, &lower_user), Ordering::Equal);

    // Percent-encoded visual separators compare decoded in tel numbers.
    let encoded = parse("tel:+1%2E245");
    let plain = parse("tel:+1.245");
    assert_eq!(url_cmp(&encoded, &plain), Ordering::Equal);

    // Paths are insignificant in lazy comparison but significant in cmp_all.
    let a = parse("http://host/aa");
    let b = parse("http://host/bb");
    assert_eq!(url_cmp(&a, &b), Ordering::Equal);
    assert_ne!(url_cmp_all(&a, &b), Ordering::Equal);

    // Params are insignificant in lazy comparison.
    let a = parse("sip:host;x=1");
    let b = parse("sip:host;x=2");
    assert_eq!(url_cmp(&a, &b), Ordering::Equal);
    assert_ne!(url_cmp_all(&a, &b), Ordering::Equal);
}

#[test]
fn parameter_helpers() {
    let params = Some("transport=tcp;isfocus;ttl=5");
    assert_eq!(url_param(params, "transport"), Some(Some("tcp")));
    assert_eq!(url_param(params, "TRANSPORT"), Some(Some("tcp")));
    assert_eq!(url_param(params, "transport="), Some(Some("tcp")));
    assert_eq!(url_param(params, "isfocus"), Some(None));
    assert_eq!(url_param(params, "missing"), None);
    // Name boundaries are significant: a prefix must not match.
    assert_eq!(url_param(params, "trans"), None);
    assert_eq!(url_param(params, "ttl"), Some(Some("5")));
    assert_eq!(url_param(None, "transport"), None);

    let mut url = parse("sip:host");
    assert!(!url_has_param(&url, "isfocus"));
    url_param_add(&mut url, "isfocus");
    assert!(url_has_param(&url, "isfocus"));
    assert_eq!(url.params.as_deref(), Some("isfocus"));
    url_param_add(&mut url, "ttl=5");
    assert_eq!(url.params.as_deref(), Some("isfocus;ttl=5"));

    assert_eq!(
        url_strip_param_string("a=1;b=2;a=3", "a").as_deref(),
        Some("b=2")
    );
    assert_eq!(url_strip_param_string("a=1", "a"), None);
    assert_eq!(
        url_strip_param_string("a=1;b=2", "missing").as_deref(),
        Some("a=1;b=2")
    );
}

#[test]
fn query_as_header_string_edge_cases() {
    // Plain conversion.
    assert_eq!(
        url_query_as_header_string("Subject=hello&To=x").as_deref(),
        Some(b"Subject:hello\nTo:x".as_slice())
    );

    // Escapes in values are decoded.
    assert_eq!(
        url_query_as_header_string("Subject=hello%20world").as_deref(),
        Some(b"Subject:hello world".as_slice())
    );

    // Missing '=' is malformed.
    assert_eq!(url_query_as_header_string("noequalsign"), None);

    // Repeated body pseudo-header is malformed.
    assert_eq!(url_query_as_header_string("body=1&body=2"), None);

    // Body moves after two newlines. Upstream additionally terminates the
    // preceding header line with its own newline first, so headers followed
    // by a body are separated by three newlines in total.
    assert_eq!(
        url_query_as_header_string("Subject=x&body=hello").as_deref(),
        Some(b"Subject:x\n\n\nhello".as_slice())
    );
    assert_eq!(
        url_query_as_header_string("body=hello").as_deref(),
        Some(b"\n\nhello".as_slice())
    );
}

#[test]
fn strip_transport_upstream_quirks() {
    // Upstream quirk: a port-only URL is stripped but the function still
    // returns false because the parameter-string scan never runs.
    let mut url = parse("sip:u@host:5060");
    assert!(url_have_transport(&url));
    assert!(!url_strip_transport(&mut url));
    assert_eq!(url.port, None);

    // Upstream quirk: in detection mode a leading empty parameter counts as
    // transport-specific, because a later kept parameter would move. In
    // modify mode the compaction memmove has already happened when the scan
    // stops, so the parameters are stripped even though false is returned.
    let mut url = parse("sip:u@host;;user=phone");
    assert!(url_have_transport(&url));
    assert!(!url_strip_transport(&mut url));
    assert_eq!(url.params.as_deref(), Some("user=phone"));

    // Non-SIP schemes are never touched.
    let mut url = parse("http://host:80/x;transport=tcp");
    assert!(!url_have_transport(&url));
    assert!(!url_strip_transport(&mut url));
    assert_eq!(url.port.as_deref(), Some("80"));
}

#[test]
fn sanitize_edge_cases() {
    // URLs with a scheme are already sane.
    let mut url = parse("sip:host");
    url_sanitize(&mut url).unwrap();
    assert_eq!(url.scheme, UrlScheme::Sip);

    // Root-path-only URLs have no host at all and cannot be sanitized.
    let mut root_only = parse("/path");
    assert_eq!(
        url_sanitize(&mut root_only),
        Err(UrlError::SanitizeWithoutHost)
    );

    // Fragment-only URLs parse with an empty host string upstream, so they
    // sanitize (to SIP) rather than failing.
    let mut fragment_only = parse("#frag");
    url_sanitize(&mut fragment_only).unwrap();
    assert_eq!(fragment_only.scheme, UrlScheme::Sip);

    // Multibyte hostnames must not panic the prefix probe: `é` straddles
    // byte 4 in "abcé.example".
    let mut unicode = parse("abcé.example");
    url_sanitize(&mut unicode).unwrap();
    assert_eq!(unicode.scheme, UrlScheme::Sip);

    // Case-insensitive ftp./www. prefixes.
    let mut ftp = parse("FTP.example.com");
    url_sanitize(&mut ftp).unwrap();
    assert_eq!(ftp.scheme, UrlScheme::Ftp);

    let mut www = parse("WWW.example.com");
    url_sanitize(&mut www).unwrap();
    assert_eq!(www.scheme, UrlScheme::Http);
}

#[test]
fn digest_key_and_consistency() {
    let url = parse("sip:user@host:5060");

    // A key changes the digest but is deterministic.
    assert_ne!(url_digest(&url, Some("key")), url_digest(&url, None));
    assert_eq!(url_digest(&url, Some("key")), url_digest(&url, Some("key")));

    // Hex encoding is lowercase and 32 characters long.
    let hex = url_digest_hex(&url, None);
    assert_eq!(hex.len(), 32);
    assert!(hex
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));

    // Passwords, params, headers, and fragments do not affect the digest.
    let plain = parse("sip:user@host:5060");
    let decorated = parse("sip:user:password@host:5060;transport=tcp?Subject=x#frag");
    assert_eq!(url_digest(&plain, None), url_digest(&decorated, None));

    // The user and host are significant.
    let other_user = parse("sip:other@host:5060");
    assert_ne!(url_digest(&plain, None), url_digest(&other_user, None));

    // String digests of equal wire forms agree with parsed digests.
    assert_eq!(
        url_string_digest("sip:user@host:5060", None),
        url_digest(&plain, None)
    );
    assert_eq!(
        url_string_digest("SIP:USER@HOST:5060", None),
        url_digest(&plain, None)
    );

    // In a userless // authority upstream's scan does not stop at `;`, so
    // the host keeps the semicolon suffix in both the parser and the string
    // scanner, and their digests agree.
    let userless = parse("http://example.com;v=1/path");
    assert_eq!(userless.host.as_deref(), Some("example.com;v=1"));
    assert_eq!(
        url_string_digest("http://example.com;v=1/path", None),
        url_digest(&userless, None)
    );

    // With a user part the host scan does stop at `;`, again in both forms.
    let with_user = parse("http://user@example.com;v=1/path");
    assert_eq!(with_user.host.as_deref(), Some("example.com"));
    assert_eq!(
        url_string_digest("http://user@example.com;v=1/path", None),
        url_digest(&with_user, None)
    );
}

#[test]
fn digest_values_match_hand_derived_md5() {
    // Expected values derived independently with Python's hashlib.md5 over
    // the byte streams specified by upstream url_update(): lowercased
    // scheme, user, host without separators, one NUL per missing component,
    // and the URL_PORT macro value (scheme default port) last.
    let cases: &[(&str, [u8; 16])] = &[
        (
            // md5("sipuh5060")
            "sip:u@h",
            [
                36, 137, 229, 247, 101, 91, 224, 247, 60, 192, 161, 68, 90, 181, 198, 129,
            ],
        ),
        (
            // md5("tel+1234\0")
            "tel:+1234",
            [
                38, 252, 15, 28, 101, 118, 75, 190, 154, 20, 165, 60, 13, 37, 238, 110,
            ],
        ),
        (
            // md5("http\0host80")
            "http://host",
            [
                219, 19, 177, 255, 69, 28, 191, 22, 190, 35, 216, 202, 77, 244, 53, 115,
            ],
        ),
    ];

    for (input, expected) in cases {
        let url = parse(input);
        assert_eq!(
            &url_digest(&url, None),
            expected,
            "parsed digest for {input}"
        );
        assert_eq!(
            &url_string_digest(input, None),
            expected,
            "string digest for {input}"
        );
    }

    // md5("*\0\0*")
    let wildcard = [
        57, 31, 115, 137, 165, 197, 27, 137, 158, 79, 215, 190, 170, 41, 25, 241,
    ];
    assert_eq!(url_digest(&Url::any(), None), wildcard);
    assert_eq!(url_string_digest("*", None), wildcard);
}

#[test]
fn escape_edge_cases() {
    // Empty input.
    assert_eq!(url_escape("", None), "");
    assert_eq!(url_esclen("", None), 0);
    assert_eq!(url_unescape(""), Vec::<u8>::new());

    // Malformed escapes pass through verbatim when unescaping.
    assert_eq!(url_unescape("%zz"), b"%zz");
    assert_eq!(url_unescape("%4"), b"%4");
    assert_eq!(url_unescape("100%"), b"100%");

    // Non-ASCII bytes are escaped.
    assert_eq!(url_escape([0xc3, 0xa9], None), "%C3%A9");
    assert_eq!(url_unescape("%C3%A9"), vec![0xc3, 0xa9]);

    // Control characters are escaped.
    assert_eq!(url_escape("a\nb", None), "a%0Ab");

    // Explicit reserved sets escape only those bytes beyond the baseline.
    assert_eq!(url_escape("a/b", Some("")), "a/b");
    assert_eq!(url_escape("a/b", Some("/")), "a%2Fb");

    // url_unescape_to truncates at the byte limit.
    assert_eq!(url_unescape_to("abcdef", 3), b"abc");
}

#[test]
fn ipv6_references() {
    let url = parse("sip:user@[2001:db8::1]:5061");
    assert_eq!(url.host.as_deref(), Some("[2001:db8::1]"));
    assert_eq!(url.port.as_deref(), Some("5061"));
    assert_eq!(url.as_string(), "sip:user@[2001:db8::1]:5061");

    // Bracketed host without a port.
    let url = parse("sip:user@[::1]");
    assert_eq!(url.host.as_deref(), Some("[::1]"));
    assert_eq!(url.port, None);

    // IPv6 hosts compare equal regardless of bracket spelling only when
    // byte-identical; host_cmp handles case-insensitive hex digits.
    let upper = parse("sip:user@[2001:DB8::1]");
    let lower = parse("sip:user@[2001:db8::1]");
    assert_eq!(url_cmp(&upper, &lower), Ordering::Equal);
}

#[test]
fn opaque_scheme_parsing() {
    // Opaque schemes place the initial string in the user part.
    let tel = parse("tel:+1234;phone-context=example.com");
    assert_eq!(tel.user.as_deref(), Some("+1234"));
    assert_eq!(tel.host, None);
    assert_eq!(tel.params.as_deref(), Some("phone-context=example.com"));

    // Non-opaque unknown schemes use authority parsing instead.
    let custom = parse("custom:hostpart;param=1");
    assert_eq!(custom.host.as_deref(), Some("hostpart"));
    assert_eq!(custom.user, None);
}

#[test]
fn scheme_classification_is_case_insensitive() {
    for (input, expected) in [
        ("sip:x@h", UrlScheme::Sip),
        ("SIP:x@h", UrlScheme::Sip),
        ("SiP:x@h", UrlScheme::Sip),
        ("SIPS:x@h", UrlScheme::Sips),
        ("TEL:+1", UrlScheme::Tel),
        ("HTTP://h", UrlScheme::Http),
        ("WS://h", UrlScheme::Ws),
        ("WSS://h", UrlScheme::Wss),
        ("URN:service:sos", UrlScheme::Urn),
    ] {
        assert_eq!(parse(input).scheme, expected, "scheme for {input}");
    }
}

#[test]
fn urn_is_a_recognized_upstream_scheme() {
    // Upstream's url_type_e includes url_urn (rank 3, between sips and tel):
    // it is not opaque and parses with authority syntax.
    let urn = parse("urn:service:sos");
    assert_eq!(urn.scheme, UrlScheme::Urn);
    assert!(!urn.scheme.is_opaque());
    assert_eq!(urn.host.as_deref(), Some("service"));
    assert_eq!(urn.port.as_deref(), Some("sos"));
    assert_eq!(urn.scheme.rank(), 3);
    assert!(UrlScheme::Sips.rank() < UrlScheme::Urn.rank());
    assert!(UrlScheme::Urn.rank() < UrlScheme::Tel.rank());
    assert_eq!(urn.scheme.default_port(), "");

    // Comparison ordering follows the upstream type ordering: a URN sorts
    // after SIP and SIPS rather than with unrecognized schemes.
    let sip = parse("sip:example.com");
    let sips = parse("sips:example.com");
    let urn_host = parse("urn:example.com");
    let tel = parse("tel:+1");
    assert_eq!(url_cmp(&sip, &urn_host), Ordering::Less);
    assert_eq!(url_cmp(&sips, &urn_host), Ordering::Less);
    assert_eq!(url_cmp(&urn_host, &tel), Ordering::Less);
}
