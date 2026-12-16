use sofia_iptsec::{
    auth_digest_a1, auth_digest_a1sess, auth_digest_challenge_from_msg_auth,
    auth_digest_credentials, auth_digest_response, auth_digest_response_from_msg_auth,
    auth_digest_response_get, auth_digest_sessionkey, auth_digest_verify, auth_unquote,
    digest_eq_constant_time, AuthResponse, DigestAlgorithm, Qop,
};
use sofia_msg::MsgAuth;

fn parse_auth(input: &str) -> MsgAuth {
    MsgAuth::parse(input.as_bytes()).expect(input)
}

fn parse_response(input: &str) -> AuthResponse {
    let auth = parse_auth(input);
    auth_digest_response_from_msg_auth(&auth).expect(input)
}

fn verify_vector(
    input: &str,
    password: &str,
    method: &str,
    body: &[u8],
    expected_sessionkey: Option<&str>,
    expected_response: &str,
) {
    let response = parse_response(input);
    let sessionkey = auth_digest_sessionkey(&response, password).unwrap();
    if let Some(expected_sessionkey) = expected_sessionkey {
        assert_eq!(sessionkey, expected_sessionkey);
    }
    assert_eq!(
        auth_digest_response(&response, &sessionkey, method, body).unwrap(),
        expected_response
    );
    if response.response.is_some() {
        assert_eq!(
            auth_digest_verify(&response, password, method, body).unwrap(),
            response.response.as_deref() == Some(expected_response)
        );
    }
}

#[test]
fn parses_challenge_parameters() {
    let auth = parse_auth(
        "Digest realm=\"garage.sr.ntc.nokia.com\", \
         nonce=\"MjAwMS0wMS0yMSAxNTowODo1OA==\", \
         algorithm=MD5, qop=\"auth\"",
    );
    let challenge = auth_digest_challenge_from_msg_auth(&auth).unwrap();
    assert_eq!(challenge.realm.as_deref(), Some("garage.sr.ntc.nokia.com"));
    assert_eq!(
        challenge.nonce.as_deref(),
        Some("MjAwMS0wMS0yMSAxNTowODo1OA==")
    );
    assert_eq!(challenge.algorithm, DigestAlgorithm::Md5);
    assert_eq!(challenge.qop, Some(Qop::Auth));
    assert_eq!(challenge.qop_options, vec![Qop::Auth]);
    assert!(!challenge.stale);
}

#[test]
fn parses_uppercase_response_and_qop_list_challenge() {
    let response = parse_response(
        "DIGEST USERNAME=\"digest\", \
         REALM=\"garage.sr.ntc.nokia.com\", \
         NONCE=\"MjAwMS0wMS0yMSAxNTowODo1OA==\", \
         RESPONSE=\"d9d7f1ae99a013cb05f319f0f678251d\", \
         URI=\"sip:garage.sr.ntc.nokia.com\"",
    );
    assert_eq!(response.username.as_deref(), Some("digest"));
    assert_eq!(response.realm.as_deref(), Some("garage.sr.ntc.nokia.com"));
    assert_eq!(
        response.response.as_deref(),
        Some("d9d7f1ae99a013cb05f319f0f678251d")
    );
    assert_eq!(response.qop, None);

    let challenge = auth_digest_challenge_from_msg_auth(&parse_auth(
        "Digest realm=\"IndigoSw\", domain=\"indigosw.com aol.com\", \
         nonce=\"V2VkIEF1ZyAxNSAxNzoxNzozNyBCU1QgMjAwMVtCQDE3OWU4Yg==\", \
         opaque=\"Nzg5MWU3YjZiNDQ0YzI2Zg==\", stale=false, \
         algorithm=md5, qop=\"auth, auth-int\"",
    ))
    .unwrap();
    assert_eq!(challenge.qop_options, vec![Qop::Auth, Qop::AuthInt]);
    assert_eq!(challenge.qop, Some(Qop::AuthInt));
}

#[test]
fn rfc2617_section_3_5_vector() {
    verify_vector(
        "Digest username=\"Mufasa\", realm=\"testrealm@host.com\", \
         nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", \
         cnonce=\"0a4f113b\", nc=\"00000001\", qop=\"auth\", \
         algorithm=\"md5\", uri=\"/dir/index.html\"",
        "Circle Of Life",
        "GET",
        b"",
        Some("939e7578ed9e3c518a452acee763bce9"),
        "6629fae49393a05397450978507c4ef1",
    );
}

#[test]
fn rfc2069_vector_without_qop() {
    // RFC 2069's printed example response is a known erratum. The correct
    // digest for the documented inputs is 19493237..., not the printed
    // e966c932...; upstream keeps this block disabled with `if (0)`.
    verify_vector(
        "Digest username=\"Mufasa\", realm=\"testrealm@host.com\", \
         nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", \
         uri=\"/dir/index.html\", \
         response=\"e966c932a9242554e42c8ee200cec7f6\", \
         opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"",
        "CircleOfLife",
        "GET",
        b"",
        None,
        "1949323746fe6a43ef61f9606e7febea",
    );
}

#[test]
fn rfc7616_md5_and_sha256_vectors() {
    let nonce = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v";
    let cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
    for (algorithm, expected) in [
        ("MD5", "8ca523f5e9506fed4657c9700eebdbec"),
        (
            "SHA-256",
            "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1",
        ),
    ] {
        let input = format!(
            "Digest username=\"Mufasa\", realm=\"http-auth@example.org\", \
             uri=\"/dir/index.html\", algorithm={algorithm}, nonce=\"{nonce}\", \
             nc=00000001, cnonce=\"{cnonce}\", qop=auth"
        );
        verify_vector(&input, "Circle of Life", "GET", b"", None, expected);
    }
}

#[test]
fn upstream_indigo_vector() {
    verify_vector(
        "Digest username=\"user1\", realm=\"nokia-proxy\", \
         nonce=\"0YXwH29PCT4lEz8+YJipQg==\", \
         uri=\"sip:nokia@62.254.248.33\", \
         response=\"dd22a698b1a9510c4237c52e0e2cbfac\", algorithm=MD5, \
         cnonce=\"V2VkIEF1ZyAxNSAxNzozNDowNyBHTVQrMDE6MDAgMjAwMVtCQDI0YmZhYQ==\", \
         opaque=\"WiMlvw==\", qop=auth, nc=000000002",
        "secret",
        "BYE",
        b"",
        None,
        "dd22a698b1a9510c4237c52e0e2cbfac",
    );
}

#[test]
fn upstream_opera_and_worldcom_vectors_without_qop() {
    verify_vector(
        "Digest username=\"samuel.privat.saturday@opera.ntc.nokia.com\", \
         realm=\"opera.ntc.nokia.com\", nonce=\"InyiWI+qIdvDKkO2jFK7mg==\", \
         algorithm=MD5, uri=\"sip:opera.ntc.nokia.com\", \
         response=\"4b4edab897dafce8d9af4b37abcdc086\"",
        "1123456789ABCDEF",
        "REGISTER",
        b"",
        None,
        "4b4edab897dafce8d9af4b37abcdc086",
    );

    verify_vector(
        "Digest realm=\"WCOM\", username=\"jari\", \
         nonce=\"ce2292f3f748fbe239bda9e852e8b986\", \
         response=\"ea692d202019d41a75c70df4b2401e2f\", \
         uri=\"sip:1234@209.132.126.82\"",
        "pass",
        "REGISTER",
        b"",
        None,
        "ea692d202019d41a75c70df4b2401e2f",
    );
}

#[test]
fn upstream_etri_and_test1_vectors() {
    verify_vector(
        "Digest username=\"myhuh\", realm=\"nokia-proxy\", \
         nonce=\"wB7JBwIb/XhtgfGp1VuPoQ==\", uri=\"sip:194.2.188.133\", \
         response=\"32960a62bdc202171ca5a294dc229a6d\", opaque=\"wkJxwA==\"",
        "myhuh",
        "REGISTER",
        b"",
        None,
        "32960a62bdc202171ca5a294dc229a6d",
    );

    // The upstream test deliberately keeps the wire response
    // e86db25d... while asserting that the correct calculation is db41913e...
    verify_vector(
        "digest username=\"test1\",realm=\"nokia-proxy\",\
         nonce=\"GjbLsrozHC6Lx95C57vGlw==\",opaque=\"HN22wQ==\",\
         uri=\"sip:10.21.32.63\",response=\"e86db25d96713482e35378504caaba6b\",\
         algorithm=\"MD5\"",
        "test1",
        "REGISTER",
        b"",
        None,
        "db41913e8964dde69a1519739f35a302",
    );
}

const PRESENCE_BODY: &[u8] = concat!(
    "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n",
    "<presence>\n",
    "<presentity uri=\"sip:3000@194.2.188.133\"/>\n",
    "<atom atomid=\"BQpTalFpkMyF9hOlR8olWQ==\">\n",
    "<address uri=\"sip:3000@194.2.188.133\" priority=\" 0\">\n",
    "<status status=\"open\"/>\n",
    "<class class=\"business\"/>\n",
    "<duplex duplex=\"full\"/>\n",
    "<feature feature=\"voicemail\"/>\n",
    "<mobility mobility=\"fixed\"/>\n",
    "<note>\n",
    "</note>\n",
    "</address>\n",
    "</atom>\n",
    "</presence>\n"
)
.as_bytes();

#[test]
fn upstream_auth_int_entity_body_vector() {
    verify_vector(
        "Digest username=\"test\", realm=\"nokia-proxy\", \
         nonce=\"3wWGOvaWn3n+hFv8PK2ABQ==\", \
         cnonce=\"11RkhFg9EdaIRD36w0EMVA==\", opaque=\"+GNywA==\", \
         uri=\"sip:3000@194.2.188.133\", algorithm=MD5, \
         response=\"26e8b9aaacfca2d68770fab1ec04e2c7\", \
         qop=auth-int, nc=00000001",
        "test",
        "REGISTER",
        PRESENCE_BODY,
        None,
        "26e8b9aaacfca2d68770fab1ec04e2c7",
    );
}

#[test]
fn derived_sess_and_sha256_family_vectors() {
    let cases = [
        (
            "MD5-sess",
            Some("5edb191b66dce1584c16cb7e7346fcee"),
            "auth",
            "8e3825c57e897f5a0dec6c2d4e5059d0",
        ),
        (
            "MD5-sess",
            Some("5edb191b66dce1584c16cb7e7346fcee"),
            "auth-int",
            "0c9976da714ad8905eb2720abe326a63",
        ),
        (
            "SHA-256",
            Some("3ba6cd94661c5ef34598040c868f13b8775df29109986be50ad35ae537dd3aa4"),
            "auth",
            "5abdd07184ba512a22c53f41470e5eea7dcaa3a93a59b630c13dfe0a5dc6e38b",
        ),
        (
            "SHA-256",
            Some("3ba6cd94661c5ef34598040c868f13b8775df29109986be50ad35ae537dd3aa4"),
            "auth-int",
            "73ef36480ea6a777c5d2f7cdcdb7882040806d8cd3340b7d5125792a82921f90",
        ),
        (
            "SHA-256-sess",
            Some("3d8dcdf9970b84181198a6b904b57f63717e82a721f450ca062b7585335de785"),
            "auth",
            "b8822e12417cb7750f4e2b8515f0dcf25b7dd26993e80bee1426201446a7f59b",
        ),
        (
            "SHA-256-sess",
            Some("3d8dcdf9970b84181198a6b904b57f63717e82a721f450ca062b7585335de785"),
            "auth-int",
            "6d80a12b361a15d2f54b18e8db571f74a1d8c7cfa25cc3f04a34cb2e7575b0d8",
        ),
    ];

    for (algorithm, expected_sessionkey, qop, expected) in cases {
        let input = format!(
            "Digest username=\"Mufasa\", realm=\"testrealm@host.com\", \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", cnonce=\"0a4f113b\", \
             nc=\"00000001\", qop=\"{qop}\", algorithm=\"{algorithm}\", \
             uri=\"/dir/index.html\""
        );
        verify_vector(
            &input,
            "Circle Of Life",
            "GET",
            b"",
            expected_sessionkey,
            expected,
        );
    }
}

#[test]
fn a1_helpers_validate_inputs_and_hash_session_form() {
    let mut response = parse_response(
        "Digest username=\"Mufasa\", realm=\"testrealm@host.com\", \
         nonce=\"nonce\", cnonce=\"cnonce\", uri=\"/\", algorithm=MD5-sess",
    );
    let a1 = auth_digest_a1(&response, "Circle Of Life").unwrap();
    assert_eq!(a1, "939e7578ed9e3c518a452acee763bce9");
    let lowercase = auth_digest_a1sess(&response, &a1).unwrap();
    assert_eq!(
        auth_digest_a1sess(&response, a1.to_ascii_uppercase()).unwrap(),
        lowercase
    );

    response.username = None;
    assert!(auth_digest_a1(&response, "secret").is_err());
}

#[test]
fn constant_time_digest_comparison_is_ascii_case_insensitive() {
    assert!(digest_eq_constant_time(
        "6629fae49393a05397450978507c4ef1",
        "6629FAE49393A05397450978507C4EF1"
    ));
    assert!(!digest_eq_constant_time("abcdef", "abcdeg"));
    assert!(!digest_eq_constant_time("abcdef", "abcdef00"));
}

#[test]
fn credentials_match_unquoted_realm_and_opaque() {
    let first = parse_auth("Digest username=\"u\", realm=\"wrong\", nonce=\"n\"");
    let second = parse_auth("Digest username=\"u\", realm=\"a\\\"b\", nonce=\"n\", opaque=\"x\"");
    let headers = [&first, &second];
    assert!(auth_digest_credentials(headers, "a\"b", Some("x")).is_some_and(|auth| auth == &second));
    assert!(auth_digest_credentials([&first, &second], "a\"b", Some("wrong")).is_none());
    assert_eq!(auth_unquote("\"a\\\"b\""), "a\"b");
}

#[test]
fn semantic_values_beginning_with_quotes_are_not_unquoted_twice() {
    verify_vector(
        "Digest username=\"u\", realm=\"\\\"realm\\\"\", nonce=\"n\", uri=\"sip:x\"",
        "p",
        "REGISTER",
        b"",
        Some("297c30b68abffe8a5d719c2d70b5593b"),
        "e6bd51a50d7dae344e381e4fa7b60e99",
    );
}

#[test]
fn unsupported_algorithm_or_qop_is_an_error() {
    let auth =
        parse_auth("Digest username=\"u\", realm=\"r\", nonce=\"n\", uri=\"/\", algorithm=SHA-512");
    assert!(auth_digest_response_get(&auth.params).is_err());

    let auth = parse_auth(
        "Digest username=\"u\", realm=\"r\", nonce=\"n\", uri=\"/\", qop=\"auth,auth-int\"",
    );
    assert!(auth_digest_response_get(&auth.params).is_err());
}
