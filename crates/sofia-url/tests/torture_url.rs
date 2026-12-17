//! Rust port of the substantive test vectors in upstream
//! `libsofia-sip-ua/url/torture_url.c`.
//!
//! Upstream's tag-list tests exercise C varargs memory ownership rather than
//! URL behavior. Their URL scan inputs are covered by the parsing and
//! round-trip tests here; the closed, typed Rust tag representation in
//! `sofia-su` has no lossless C-compatible URL tag variant to duplicate.

use std::cmp::Ordering;

use sofia_url::*;

const RESERVED: &str = ";/?:@&=+$,";
const DELIMS: &str = "<>#%\"";
const UNWISE: &str = "{}|\\^[]`";
const EXCLUDED: &str = ";/?:@&=+$,<>#%\"{}|\\^[]`";
const UNRESERVED: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()";

fn parse(input: &str) -> Url {
    Url::parse(input).unwrap_or_else(|error| panic!("failed to parse {input:?}: {error}"))
}

fn assert_digest_matches_string(url: &Url, input: &str) {
    assert_eq!(
        url_digest(url, None),
        url_string_digest(input, None),
        "parsed/string digest mismatch for {input:?}"
    );
}

fn manual_url(scheme: UrlScheme) -> Url {
    Url::new(scheme)
}

#[test]
fn torture_quote_escaping_and_canonization() {
    let as_string = parse("sip:joe@example.com").as_string();
    assert_eq!(as_string, "sip:joe@example.com");

    assert_eq!(EXCLUDED.len(), 23);
    assert_eq!(UNRESERVED.len(), 71);

    assert!(!url_reserved_p("foo"));
    assert!(!url_reserved_p(""));
    assert!(url_reserved_p("foobar:bar"));

    assert_eq!(
        url_esclen(format!("a{EXCLUDED}"), Some("")),
        1 + RESERVED.len() + 3 * (DELIMS.len() + UNWISE.len())
    );
    assert_eq!(
        url_esclen(format!("a{EXCLUDED}"), Some(&format!("{DELIMS}{UNWISE}"))),
        1 + RESERVED.len() + 3 * (DELIMS.len() + UNWISE.len())
    );
    assert_eq!(
        url_esclen(format!("a{EXCLUDED}"), Some(EXCLUDED)),
        1 + 3 * EXCLUDED.len()
    );
    assert_eq!(
        url_esclen(format!("a{EXCLUDED}"), None),
        1 + 3 * EXCLUDED.len()
    );

    let escaped = url_escape(format!("a{EXCLUDED}"), None);
    assert_eq!(
        escaped,
        "a%3B%2F%3F%3A%40%26%3D%2B%24%2C\
         %3C%3E%23%25%22\
         %7B%7D%7C%5C%5E%5B%5D%60"
            .replace(' ', "")
    );
    assert_eq!(url_unescape(&escaped), format!("a{EXCLUDED}").as_bytes());

    assert_eq!(url_esclen(UNRESERVED, None), UNRESERVED.len());
    assert_eq!(url_escape(UNRESERVED, None), UNRESERVED);
    assert_eq!(url_unescape(UNRESERVED), UNRESERVED.as_bytes());

    let escaped_digest_input = "%53ip:%75@%48";
    let parsed = parse(escaped_digest_input);
    assert_digest_matches_string(&parsed, escaped_digest_input);

    let canonical_digest_input = "sip:u@h";
    let canonical = parse(canonical_digest_input);
    assert_eq!(url_digest(&canonical, None), url_digest(&parsed, None));
    assert_digest_matches_string(&canonical, canonical_digest_input);

    let input = "%73ip:q%74est%01:%01%02%00@host%2enokia.com;%70aram=%01%02";
    let canonical = "sip:qtest%01:%01%02%00@host.nokia.com;param=%01%02";
    let url = parse(input);
    assert_eq!(url.as_string(), canonical);
    assert_digest_matches_string(&url, input);
    assert_digest_matches_string(&url, canonical);
}

#[test]
fn telephone_subscriber_phone_context_remains_in_user_part() {
    let url = parse("sip:1234;phone-context=example.com@gateway.example;transport=udp");
    assert_eq!(url.user.as_deref(), Some("1234;phone-context=example.com"));
    assert_eq!(url.host.as_deref(), Some("gateway.example"));
    assert_eq!(url.params.as_deref(), Some("transport=udp"));
    assert_eq!(
        url.as_string(),
        "sip:1234;phone-context=example.com@gateway.example;transport=udp"
    );
}

#[test]
fn torture_quote_component_specific_canonization() {
    let sip_input = concat!(
        "sip:&=+$,;?/:&=+$,@[::1]:56001;param=+$,/:@&;another=@%40%2F",
        "?header=;/?:@&=+$,&%3b%2f%3f%3a%40%26%3d%2b%24%2c"
    );
    let url = parse(sip_input);
    assert_eq!(url.user.as_deref(), Some("&=+$,;?/"));
    assert_eq!(url.host.as_deref(), Some("[::1]"));
    assert_eq!(url.params.as_deref(), Some("param=+$,/:@&;another=@%40/"));
    assert_eq!(
        url.headers.as_deref(),
        Some("header=;/?:@&=+$,&%3B%2F%3F%3A%40%26%3D%2B%24%2C")
    );
    assert_digest_matches_string(&url, sip_input);

    let http_input = concat!(
        "http://&=+$,;:&=+$,;@host:8080/foo%2F%3B%3D",
        ";param=+$,%2f%3b%3d/bar;param=:@&;another=@",
        "?query=;/?:@&=+$,"
    );
    let url = parse(http_input);
    assert_eq!(url.user.as_deref(), Some("&=+$,;"));
    assert_eq!(url.password.as_deref(), Some("&=+$,;"));
    assert_eq!(
        url.path.as_deref(),
        Some("foo%2F%3B%3D;param=+$,%2F%3B%3D/bar;param=:@&;another=@")
    );
    assert_digest_matches_string(&url, http_input);
}

#[test]
fn torture_any_unknown_and_fragment_urls() {
    assert_eq!(url_scheme(&UrlScheme::Any), Some("*"));
    assert_eq!(url_scheme(&UrlScheme::Mailto), Some("mailto"));
    assert_eq!(url_scheme(&UrlScheme::Im), Some("im"));
    assert_eq!(url_scheme(&UrlScheme::Cid), Some("cid"));
    assert_eq!(url_scheme(&UrlScheme::Msrp), Some("msrp"));
    assert_eq!(url_scheme(&UrlScheme::Msrps), Some("msrps"));
    assert_eq!(url_scheme(&UrlScheme::Custom("urn".into())), Some("urn"));

    let any = Url::any();
    let parsed = parse("*");
    assert_eq!(url_cmp(&any, &parsed), Ordering::Equal);
    assert_eq!(parsed.scheme, UrlScheme::Any);
    assert_eq!(url_digest(&parsed, None), url_string_digest("*", None));

    let unknown = parse("error");
    assert_eq!(unknown.scheme, UrlScheme::Unknown);
    assert_eq!(unknown.host.as_deref(), Some("error"));

    let custom = parse("scheme:test");
    assert_eq!(custom.scheme, UrlScheme::Custom("scheme".into()));

    let star_host = parse("*;param=foo?query=bar");
    assert_eq!(star_host.scheme, UrlScheme::Unknown);
    assert_eq!(star_host.host.as_deref(), Some("*"));
    assert_eq!(star_host.params.as_deref(), Some("param=foo"));
    assert_eq!(star_host.headers.as_deref(), Some("query=bar"));

    let fragment_only = parse("#foo");
    assert_eq!(fragment_only.scheme, UrlScheme::Unknown);
    assert_eq!(fragment_only.fragment.as_deref(), Some("foo"));

    let empty = parse("");
    assert_eq!(empty.scheme, UrlScheme::Unknown);
}

#[test]
fn torture_sip_url0_and_query_conversion() {
    let input = "sip:pekka%2Epessi@nokia%2Ecom;method=%4D%45%53%53%41%47%45?body=CANNED%20MSG";
    let url = parse(input);

    assert_eq!(url.scheme, UrlScheme::Sip);
    assert!(!url.root);
    assert_eq!(url.scheme_str(), Some("sip"));
    assert_eq!(url.user.as_deref(), Some("pekka.pessi"));
    assert_eq!(url.password, None);
    assert_eq!(url.host.as_deref(), Some("nokia.com"));
    assert_eq!(url.port, None);
    assert_eq!(url.path, None);
    assert_eq!(url.params.as_deref(), Some("method=MESSAGE"));
    assert_eq!(url.headers.as_deref(), Some("body=CANNED%20MSG"));
    assert_eq!(url.fragment, None);

    assert_eq!(
        url_query_as_header_string(url.headers.as_deref().unwrap()).as_deref(),
        Some(b"\n\nCANNED MSG".as_slice())
    );
}

#[test]
fn torture_sip_full_roundtrip_and_digest() {
    let input = "sip:user:pass@host:32;param=1?From=foo@bar&To=bar@baz#unf";
    let url = parse(input);

    let mut expected = manual_url(UrlScheme::Sip);
    expected.user = Some("user".into());
    expected.password = Some("pass".into());
    expected.host = Some("host".into());
    expected.port = Some("32".into());
    expected.params = Some("param=1".into());
    expected.headers = Some("From=foo@bar&To=bar@baz".into());
    expected.fragment = Some("unf".into());

    assert_eq!(url_cmp(&expected, &url), Ordering::Equal);
    assert_eq!(url.scheme, UrlScheme::Sip);
    assert_eq!(url.as_string(), input);
    assert_eq!(expected.as_string(), input);
    assert_digest_matches_string(&url, input);

    let input2 = "sip:user/path;tel-param:pass@host:32;param=1%3d%3d1?From=foo@bar&To=bar@baz#unf";
    let url2 = parse(input2);
    assert_eq!(url2.user.as_deref(), Some("user/path;tel-param"));
    assert_eq!(url2.params.as_deref(), Some("param=1%3D%3D1"));
    assert_eq!(
        url_query_as_header_string(url2.headers.as_deref().unwrap()).as_deref(),
        Some(b"From:foo@bar\nTo:bar@baz".as_slice())
    );
    assert_digest_matches_string(&url2, input2);

    let sips_input = "sips:user:pass@host:32;param=1?From=foo@bar&To=bar@baz#unf";
    let sips = parse(sips_input);
    assert_eq!(sips.scheme, UrlScheme::Sips);
    assert_eq!(sips.as_string(), sips_input);
    assert_digest_matches_string(&sips, sips_input);
}

#[test]
fn torture_sip_ports_and_permissive_user_characters() {
    assert_eq!(parse("SIP:test@127.0.0.1:55").scheme, UrlScheme::Sip);
    assert_eq!(parse("SIP:test@127.0.0.1:").scheme, UrlScheme::Sip);

    for invalid in [
        "sip:test@127.0.0.1::55",
        "sip:test@127.0.0.1:55:",
        "sip:test@127.0.0.1:sip",
    ] {
        assert!(Url::parse(invalid).is_err(), "{invalid} should fail");
    }

    let strange = parse("SIP:#**00**#;foo=/bar@127.0.0.1");
    assert_eq!(strange.scheme, UrlScheme::Sip);
    assert_eq!(strange.user.as_deref(), Some("#**00**#;foo=/bar"));

    for invalid in [
        "SIP:#**00**#;foo=/bar@#127.0.0.1",
        "SIP:#**00**#;foo=/bar;127.0.0.1",
    ] {
        assert!(Url::parse(invalid).is_err(), "{invalid} should fail");
    }

    for length in 32..=256 {
        let param = format!("x={}", "x".repeat(length - 2));
        let input = format!("sip:test@host;{param}");
        let url = parse(&input);
        assert_eq!(url.as_string(), input);
    }
}

#[test]
fn torture_parameter_manipulation_and_transport_stripping() {
    let params = "ttl;transport=tcp;ttl=15;ttl=;method=INVITE;ttl";
    assert_eq!(
        url_strip_param_string(params, "ttl").as_deref(),
        Some("transport=tcp;method=INVITE")
    );

    let cases = [
        ("sip:u:p@host:5060;maddr=127.0.0.1;transport=tcp", None),
        (
            "sip:u:p@host:5060;user=phone;ttl=1;isfocus",
            Some("user=phone;isfocus"),
        ),
        (
            "sip:u:p@host:5060;maddr=127.0.0.1;user=phone",
            Some("user=phone"),
        ),
        (
            "sip:u:p@host:5060;user=phone;transport=tcp",
            Some("user=phone"),
        ),
        ("sip:u:p@host;user=phone;;", Some("user=phone")),
        (
            "sip:u:p@host:5060;ttl=1;isfocus;transport=udp;",
            Some("isfocus"),
        ),
    ];

    for (input, expected_params) in cases {
        let mut url = parse(input);
        if input == "sip:u:p@host;user=phone;;" {
            assert!(!url_have_transport(&url));
        } else {
            assert!(url_have_transport(&url), "transport expected in {input}");
        }
        assert!(url_strip_transport(&mut url), "strip should modify {input}");
        assert_eq!(url.params.as_deref(), expected_params, "params for {input}");
        assert!(!url_have_transport(&url));
    }
}

#[test]
fn torture_sip_comparison_vectors() {
    let quoted = parse("sip:%22foo%22@172.21.55.55:5060");
    assert_eq!(quoted.user.as_deref(), Some("%22foo%22"));

    let a = parse("sip:172.21.55.55:5060");
    let b = parse("sip:172.21.55.55");
    assert_eq!(url_cmp(&a, &b), Ordering::Equal);
    assert_eq!(url_cmp_all(&a, &b), Ordering::Equal);

    let a = parse("sips:172.21.55.55:5060");
    let b = parse("sips:172.21.55.55");
    assert_ne!(url_cmp(&a, &b), Ordering::Equal);
    assert_eq!(url_cmp_all(&a, &b), Ordering::Less);

    let a = parse("sips:172.21.55.55:5061");
    assert_eq!(url_cmp(&a, &b), Ordering::Equal);
    assert_eq!(url_cmp_all(&a, &b), Ordering::Equal);

    let a = parse("sip:my.domain:5060");
    let b = parse("sip:my.domain");
    assert_eq!(url_cmp(&a, &b), Ordering::Greater);
    assert_eq!(url_cmp_all(&a, &b), Ordering::Greater);

    let a = parse("sips:my.domain:5061");
    let b = parse("sips:my.domain");
    assert_eq!(url_cmp(&a, &b), Ordering::Greater);
    assert_eq!(url_cmp_all(&a, &b), Ordering::Greater);

    let a = parse("sip:my.domain");
    let b = parse("SIP:MY.DOMAIN");
    assert_eq!(url_cmp(&a, &b), Ordering::Equal);
    assert_eq!(url_cmp_all(&a, &b), Ordering::Equal);
}

#[test]
fn torture_wv_urls() {
    assert_eq!(url_scheme(&UrlScheme::Wv), Some("wv"));
    let input = "wv:+12345678@imps.com";
    let url = parse(input);

    let mut expected = manual_url(UrlScheme::Wv);
    expected.user = Some("+12345678".into());
    expected.host = Some("imps.com".into());

    assert_eq!(url_cmp(&expected, &url), Ordering::Equal);
    assert_eq!(url.scheme, UrlScheme::Wv);
    assert_eq!(url.as_string(), input);
    assert_digest_matches_string(&url, input);

    let managers = parse("wv:/managers@imps.com");
    assert_eq!(managers.user.as_deref(), Some("/managers"));
}

#[test]
fn torture_tel_urls_and_visual_separator_comparison() {
    assert_eq!(url_scheme(&UrlScheme::Tel), Some("tel"));
    let input = "tel:+12345678;param=1;param=2?From=foo@bar&To=bar@baz#unf";
    let url = parse(input);

    let mut expected = manual_url(UrlScheme::Tel);
    expected.user = Some("+12345678".into());
    expected.params = Some("param=1;param=2".into());
    expected.headers = Some("From=foo@bar&To=bar@baz".into());
    expected.fragment = Some("unf".into());

    assert_eq!(url_cmp(&expected, &url), Ordering::Equal);
    assert_eq!(url.scheme, UrlScheme::Tel);
    assert_eq!(url.as_string(), input);
    assert_digest_matches_string(&url, input);

    let a = parse("tel:+1.245.62357");
    let b = parse("tel:+(1).245.62357");
    assert_eq!(url_cmp(&a, &b), Ordering::Equal);
    assert_eq!(url_cmp_all(&a, &b), Ordering::Equal);
}

#[test]
fn torture_fax_and_modem_urls() {
    for (scheme, name) in [(UrlScheme::Fax, "fax"), (UrlScheme::Modem, "modem")] {
        assert_eq!(url_scheme(&scheme), Some(name));
        let input = format!("{name}:+12345678;param=1;param=2?From=foo@bar&To=bar@baz#unf");
        let url = parse(&input);

        let mut expected = manual_url(scheme.clone());
        expected.user = Some("+12345678".into());
        expected.params = Some("param=1;param=2".into());
        expected.headers = Some("From=foo@bar&To=bar@baz".into());
        expected.fragment = Some("unf".into());

        assert_eq!(url_cmp(&expected, &url), Ordering::Equal);
        assert_eq!(url.scheme, scheme);
        assert_eq!(url.as_string(), input);
        assert_digest_matches_string(&url, &input);
    }
}

#[test]
fn torture_file_url_with_empty_authority() {
    let input = "file:///foo/bar";
    let url = parse(input);

    let mut expected = manual_url(UrlScheme::File);
    expected.root = true;
    expected.host = Some(Default::default());
    expected.path = Some("foo/bar".into());

    assert_eq!(url.host.as_deref(), Some(""));
    assert_eq!(url_cmp(&expected, &url), Ordering::Equal);
    assert_eq!(url.scheme, UrlScheme::File);
    assert_eq!(url.as_string(), input);
    assert_digest_matches_string(&url, input);
}

#[test]
fn torture_unknown_ldap_url() {
    let input = "ldap://cn=Manager,o=nokia:secret@localhost:389/ou=devices,o=nokia";
    let url = parse(input);

    assert_eq!(url.user.as_deref(), Some("cn=Manager,o=nokia:secret"));
    assert_eq!(url.password, None);
    assert_eq!(url.host.as_deref(), Some("localhost"));
    assert_eq!(url.port.as_deref(), Some("389"));
    assert_eq!(url.path.as_deref(), Some("ou=devices,o=nokia"));
    assert_eq!(url.scheme, UrlScheme::Custom("ldap".into()));
    assert_eq!(url.scheme_str(), Some("ldap"));
    assert_eq!(url.as_string(), input);
    assert_digest_matches_string(&url, input);
}

#[test]
fn torture_rtsp_urls() {
    assert_eq!(url_scheme(&UrlScheme::Rtsp), Some("rtsp"));
    assert_eq!(url_scheme(&UrlScheme::Rtspu), Some("rtspu"));

    for (scheme, input) in [
        (UrlScheme::Rtsp, "rtsp://example.com:42/barfoo.rm"),
        (UrlScheme::Rtspu, "rtspu://example.com:42/barfoo.rm"),
    ] {
        let url = parse(input);
        let mut expected = manual_url(scheme.clone());
        expected.root = true;
        expected.host = Some("example.com".into());
        expected.port = Some("42".into());
        expected.path = Some("barfoo.rm".into());

        assert_eq!(url_cmp(&expected, &url), Ordering::Equal);
        assert_eq!(url.scheme, scheme);
        assert_eq!(url.as_string(), input);
        assert_digest_matches_string(&url, input);
    }
}

#[test]
fn torture_http_urls() {
    assert_eq!(url_scheme(&UrlScheme::Http), Some("http"));
    assert_eq!(url_scheme(&UrlScheme::Https), Some("https"));

    let input = "http://user:pass@host:32/foo;param=1/bar;param=3?From=foo@bar&To=bar@baz#unf";
    let url = parse(input);

    let mut expected = manual_url(UrlScheme::Http);
    expected.root = true;
    expected.user = Some("user".into());
    expected.password = Some("pass".into());
    expected.host = Some("host".into());
    expected.port = Some("32".into());
    expected.path = Some("foo;param=1/bar;param=3".into());
    expected.headers = Some("From=foo@bar&To=bar@baz".into());
    expected.fragment = Some("unf".into());

    assert_eq!(url_cmp(&expected, &url), Ordering::Equal);
    assert_eq!(url.scheme, UrlScheme::Http);
    assert_eq!(url.as_string(), input);
    assert_digest_matches_string(&expected, input);

    let query_only = parse("http://some.host?query");
    assert_eq!(query_only.host.as_deref(), Some("some.host"));
    assert_eq!(query_only.headers.as_deref(), Some("query"));
    assert_eq!(query_only.params, None);

    let ipv6 = parse("http://[::1]/test;ing?here");
    assert_eq!(ipv6.host.as_deref(), Some("[::1]"));
    assert_eq!(ipv6.path.as_deref(), Some("test;ing"));
    assert_eq!(ipv6.headers.as_deref(), Some("here"));
    assert_digest_matches_string(&ipv6, "http://[::1]/test;ing?here");
}

#[test]
fn torture_sanitizing() {
    for (input, scheme, output) in [
        ("www.hut.fi", UrlScheme::Http, "http://www.hut.fi"),
        ("ftp.hut.fi", UrlScheme::Ftp, "ftp://ftp.hut.fi"),
        (
            "iptel.hut.fi/humppa",
            UrlScheme::Http,
            "http://iptel.hut.fi/humppa",
        ),
        ("test.host", UrlScheme::Sip, "sip:test.host"),
    ] {
        let mut url = parse(input);
        url_sanitize(&mut url).expect("sanitize should succeed");
        assert_eq!(url.scheme, scheme);
        assert_eq!(url.as_string(), output);
    }
}

#[test]
fn torture_url_tag_scan_inputs_are_valid_urls() {
    // These are the exact URL strings passed through upstream urltag_scan()
    // and URLTAG_URL() in test_tags().
    for input in [
        "http://www.nokia.com",
        "http://goodfeel.nokia.com",
        "http://forum.nokia.com",
        "http://www.research.nokia.com",
        "urn:foo",
        "urn:bar",
    ] {
        let url = parse(input);
        assert_eq!(url.as_string(), input);
    }
}
