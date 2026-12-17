use sofia_http::{HttpHeader, HttpMessage, HttpMethod};
use sofia_iptsec::{
    auth_client_add_challenge, auth_client_authenticate_http, auth_client_authenticate_sip,
    auth_digest_response_from_msg_auth, auth_digest_verify, auth_unquote, AuthClient,
    AuthCredentials,
};
use sofia_msg::{msg_params_find, MsgAuth};
use sofia_sip::{SipHeaderValue, SipMessage, SipMethod};

fn parse_auth(input: &str) -> MsgAuth {
    MsgAuth::parse(input.as_bytes()).expect(input)
}

fn param(auth: &MsgAuth, name: &str) -> Option<String> {
    msg_params_find(&auth.params, name.as_bytes())
        .map(|value| auth_unquote(std::str::from_utf8(value).unwrap()))
}

fn sip_challenge_message() -> SipMessage {
    SipMessage::parse(
        b"SIP/2.0 401 Unauthorized\r\n\
          Call-ID:0e3dc2b2-dcc6-1226-26ac-258b5ce429ab\r\n\
          CSeq:32439043 REGISTER\r\n\
          WWW-Authenticate:DIGEST algorithm=MD5,nonce=\"h7wIpP+atU+/+Zau5UwLMA==\",realm=\"ims3.so.noklab.net\"\r\n\
          Content-Length:0\r\n\
          \r\n",
    )
    .unwrap()
}

fn sip_401_with_challenge(challenge: &str) -> SipMessage {
    SipMessage::parse(
        format!(
            "SIP/2.0 401 Unauthorized\r\nWWW-Authenticate: {challenge}\r\nContent-Length:0\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap()
}

fn sip_authorization(message: &SipMessage, proxy: bool) -> MsgAuth {
    message
        .headers
        .iter()
        .find_map(|header| match (&header.value, proxy) {
            (SipHeaderValue::Authorization(auth), false) => Some(auth.clone()),
            (SipHeaderValue::ProxyAuthorization(auth), true) => Some(auth.clone()),
            _ => None,
        })
        .expect("missing authorization header")
}

fn http_authorization(message: &HttpMessage, proxy: bool) -> MsgAuth {
    message
        .headers
        .iter()
        .find_map(|header| match (header, proxy) {
            (HttpHeader::Authorization(auth), false) => Some(auth.clone()),
            (HttpHeader::ProxyAuthorization(auth), true) => Some(auth.clone()),
            _ => None,
        })
        .expect("missing authorization header")
}

#[test]
fn upstream_sip_client_response_vectors() {
    let challenge_message = sip_challenge_message();
    let mut client = AuthClient::new();
    assert_eq!(client.add_sip_challenges(&challenge_message).unwrap(), 1);
    assert_eq!(
        client.add_credentials(AuthCredentials::new(
            "DIGEST",
            "\"ims3.so.noklab.net\"",
            "surf3.private@ims3.so.noklab.net",
            "1234",
        )),
        1
    );

    let mut request =
        SipMessage::request_str(SipMethod::Register, "sip:ims3.so.noklab.net").unwrap();
    assert!(auth_client_authenticate_sip(&mut client, &mut request).unwrap());
    let authorization = sip_authorization(&request, false);
    assert_eq!(
        param(&authorization, "response").as_deref(),
        Some("860f5ecc9990772e16937750ced9594d")
    );
    assert_eq!(param(&authorization, "cnonce"), None);
    assert_eq!(param(&authorization, "nc"), None);

    let mut second =
        SipMessage::request_str(SipMethod::Register, "sip:surf3@ims3.so.noklab.net").unwrap();
    assert!(client.authenticate_sip(&mut second).unwrap());
    let authorization = sip_authorization(&second, false);
    assert_eq!(
        param(&authorization, "response").as_deref(),
        Some("9ce0d6a5869b4e09832d5b705453cbfc")
    );
}

fn digest_challenge(realm: &str, nonce: &str, qop: Option<&str>, stale: bool) -> MsgAuth {
    let qop = qop.map_or_else(String::new, |qop| format!(", qop=\"{qop}\""));
    let stale = if stale { ", stale=true" } else { "" };
    parse_auth(&format!(
        "Digest realm=\"{realm}\", nonce=\"{nonce}\", algorithm=MD5{qop}{stale}"
    ))
}

#[test]
fn nonce_count_increments_and_resets_on_stale_or_new_nonce() {
    let mut client = AuthClient::new();
    assert!(auth_client_add_challenge(
        &mut client,
        &digest_challenge("example", "nonce-a", Some("auth"), false),
        false,
    )
    .unwrap());
    client.add_credentials(AuthCredentials::new("Digest", "example", "user", "pass"));

    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    assert!(client.authenticate_sip(&mut request).unwrap());
    let first = sip_authorization(&request, false);
    assert_eq!(param(&first, "nc").as_deref(), Some("00000001"));
    let first_cnonce = param(&first, "cnonce").unwrap();

    assert!(client.authenticate_sip(&mut request).unwrap());
    let second = sip_authorization(&request, false);
    assert_eq!(param(&second, "nc").as_deref(), Some("00000002"));
    assert_eq!(
        param(&second, "cnonce").as_deref(),
        Some(first_cnonce.as_str())
    );

    assert!(auth_client_add_challenge(
        &mut client,
        &digest_challenge("example", "nonce-b", Some("auth"), true),
        false,
    )
    .unwrap());
    assert!(client.authenticate_sip(&mut request).unwrap());
    let third = sip_authorization(&request, false);
    assert_eq!(param(&third, "nc").as_deref(), Some("00000001"));
    assert_ne!(
        param(&third, "cnonce").as_deref(),
        Some(first_cnonce.as_str())
    );

    // Upstream returns false for a fresh nonce that is not marked stale, but
    // still stores it and resets the nonce count internally.
    assert!(!auth_client_add_challenge(
        &mut client,
        &digest_challenge("example", "nonce-c", Some("auth"), false),
        false,
    )
    .unwrap());
    assert!(client.authenticate_sip(&mut request).unwrap());
    let fourth = sip_authorization(&request, false);
    assert_eq!(param(&fourth, "nonce").as_deref(), Some("nonce-c"));
    assert_eq!(param(&fourth, "nc").as_deref(), Some("00000001"));
}

#[test]
fn client_prefers_auth_int_when_server_offers_auth_and_auth_int() {
    let mut client = AuthClient::new();
    client
        .add_challenge(
            &parse_auth(
                "Digest realm=\"example\", nonce=\"nonce\", algorithm=MD5, qop=\"auth, auth-int\"",
            ),
            false,
        )
        .unwrap();
    client.add_credentials(AuthCredentials::new("Digest", "example", "user", "pass"));
    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    request.body = b"entity".as_slice().into();
    assert!(client.authenticate_sip(&mut request).unwrap());
    let authorization = sip_authorization(&request, false);
    assert_eq!(param(&authorization, "qop").as_deref(), Some("auth-int"));
    let response = auth_digest_response_from_msg_auth(&authorization).unwrap();
    assert!(auth_digest_verify(&response, "pass", "REGISTER", b"entity").unwrap());
}

#[test]
fn authentication_info_nextnonce_replaces_nonce_and_resets_count() {
    let mut client = AuthClient::new();
    client
        .add_challenge(
            &digest_challenge("example", "nonce-a", Some("auth"), false),
            false,
        )
        .unwrap();
    client.add_credentials(AuthCredentials::new("Digest", "example", "user", "pass"));
    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    assert!(client.authenticate_sip(&mut request).unwrap());
    assert_eq!(
        param(&sip_authorization(&request, false), "nc").as_deref(),
        Some("00000001")
    );

    assert_eq!(
        client.add_authentication_info(&[b"nextnonce=\"nonce-next\"".to_vec().into()], false),
        1
    );
    assert!(client.authenticate_sip(&mut request).unwrap());
    let authorization = sip_authorization(&request, false);
    assert_eq!(
        param(&authorization, "nonce").as_deref(),
        Some("nonce-next")
    );
    assert_eq!(param(&authorization, "nc").as_deref(), Some("00000001"));
}

#[test]
fn credentials_debug_redacts_password() {
    let credentials = AuthCredentials::new("Digest", "realm", "user", "super-secret");
    let rendered = format!("{credentials:?}");
    assert!(!rendered.contains("super-secret"));
    assert!(rendered.contains("<redacted>"));
}

#[test]
fn unsupported_challenge_algorithms_do_not_hide_supported_alternatives() {
    let response = SipMessage::parse(
        b"SIP/2.0 401 Unauthorized\r\n\
          WWW-Authenticate: Digest realm=\"example\",nonce=\"unsupported\",algorithm=SHA-512\r\n\
          WWW-Authenticate: Basic realm=\"example\"\r\n\
          Content-Length:0\r\n\
          \r\n",
    )
    .unwrap();
    let mut client = AuthClient::new();
    assert_eq!(client.add_sip_challenges(&response).unwrap(), 1);
    client.add_credentials(AuthCredentials::new("Basic", "example", "user", "pass"));

    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    assert!(client.authenticate_sip(&mut request).unwrap());
    let authorization = sip_authorization(&request, false);
    assert!(authorization.scheme.eq_ignore_ascii_case(b"Basic"));
}

#[test]
fn alternative_schemes_in_same_realm_use_the_credentialed_scheme() {
    let mut client = AuthClient::new();
    assert!(client
        .add_challenge(&parse_auth("Basic realm=\"example\""), false)
        .unwrap());
    assert!(client
        .add_challenge(
            &digest_challenge("example", "digest-nonce", Some("auth"), false),
            false,
        )
        .unwrap());
    client.add_credentials(AuthCredentials::new("Digest", "example", "user", "pass"));
    assert!(client.has_authorization());

    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    assert!(client.authenticate_sip(&mut request).unwrap());
    let authorization = sip_authorization(&request, false);
    assert!(authorization.scheme.eq_ignore_ascii_case(b"Digest"));
}

#[test]
fn ambiguous_proxy_nextnonce_is_not_applied_to_other_realms() {
    let mut client = AuthClient::new();
    assert!(client
        .add_challenge(
            &digest_challenge("proxy-a", "nonce-a", Some("auth"), false),
            true,
        )
        .unwrap());
    assert!(client
        .add_challenge(
            &digest_challenge("proxy-b", "nonce-b", Some("auth"), false),
            true,
        )
        .unwrap());
    client.add_credentials(AuthCredentials::new("Digest", "proxy-a", "user", "pass"));
    client.add_credentials(AuthCredentials::new("Digest", "proxy-b", "user", "pass"));

    let info = vec![b"nextnonce=\"shared-nonce\"".to_vec().into()];
    assert_eq!(client.add_authentication_info(&info, true), 0);

    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    assert!(client.authenticate_sip(&mut request).unwrap());
    let nonces = request
        .headers
        .iter()
        .filter_map(|header| match &header.value {
            SipHeaderValue::ProxyAuthorization(auth) => param(auth, "nonce"),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(nonces, vec!["nonce-a".to_owned(), "nonce-b".to_owned()]);
}

#[test]
fn server_realms_from_old_responses_do_not_mask_missing_credentials() {
    let mut client = AuthClient::new();
    let first = sip_401_with_challenge(
        "Digest realm=\"realm-a\",nonce=\"nonce-a\",algorithm=MD5,qop=\"auth\"",
    );
    assert_eq!(client.add_sip_challenges(&first).unwrap(), 1);
    client.add_credentials(AuthCredentials::new("Digest", "realm-a", "user", "pass"));
    assert!(client.has_authorization());

    let second = sip_401_with_challenge(
        "Digest realm=\"realm-b\",nonce=\"nonce-b\",algorithm=MD5,qop=\"auth\"",
    );
    assert_eq!(client.add_sip_challenges(&second).unwrap(), 1);
    assert!(!client.has_authorization());

    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    assert!(!client.authenticate_sip(&mut request).unwrap());
    assert!(!request
        .headers
        .iter()
        .any(|header| matches!(header.value, SipHeaderValue::Authorization(_))));
}

#[test]
fn alternative_server_realms_allow_one_credentialed_http_retry() {
    let mut client = AuthClient::new();
    assert!(client
        .add_challenge(
            &digest_challenge("realm-one", "nonce-one", Some("auth"), false),
            false,
        )
        .unwrap());
    assert!(client
        .add_challenge(
            &digest_challenge("realm-two", "nonce-two", Some("auth"), false),
            false,
        )
        .unwrap());
    client.add_credentials(AuthCredentials::new("Digest", "realm-two", "user", "pass"));
    assert!(client.has_authorization());

    let mut request = HttpMessage::request(HttpMethod::Get, "/protected").unwrap();
    assert!(client.authenticate_http(&mut request).unwrap());
    let authorization = http_authorization(&request, false);
    assert_eq!(param(&authorization, "realm").as_deref(), Some("realm-two"));
}

#[test]
fn unsupported_required_proxy_challenge_blocks_partial_retry() {
    let response = SipMessage::parse(
        concat!(
            "SIP/2.0 407 Proxy Authentication Required\r\n",
            "Proxy-Authenticate: Digest realm=\"proxy-a\",nonce=\"nonce-a\",algorithm=MD5,qop=\"auth\"\r\n",
            "Proxy-Authenticate: Digest realm=\"proxy-b\",nonce=\"nonce-b\",algorithm=SHA-512\r\n",
            "Content-Length:0\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut client = AuthClient::new();
    client.add_sip_challenges(&response).unwrap();
    client.add_credentials(AuthCredentials::new("Digest", "proxy-a", "user", "pass"));

    assert!(!client.has_authorization());
    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    assert!(!client.authenticate_sip(&mut request).unwrap());
    assert!(!request
        .headers
        .iter()
        .any(|header| matches!(header.value, SipHeaderValue::ProxyAuthorization(_))));
}

#[test]
fn unsupported_digest_alternative_does_not_erase_supported_offer() {
    let response = SipMessage::parse(
        concat!(
            "SIP/2.0 407 Proxy Authentication Required\r\n",
            "Proxy-Authenticate: Digest realm=\"proxy\",nonce=\"nonce-md5\",algorithm=MD5,qop=\"auth\"\r\n",
            "Proxy-Authenticate: Digest realm=\"proxy\",nonce=\"nonce-sha512\",algorithm=SHA-512\r\n",
            "Content-Length:0\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let mut client = AuthClient::new();
    client.add_sip_challenges(&response).unwrap();
    client.add_credentials(AuthCredentials::new("Digest", "proxy", "user", "pass"));

    assert!(client.has_authorization());
    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    assert!(client.authenticate_sip(&mut request).unwrap());
    let authorization = sip_authorization(&request, true);
    assert_eq!(param(&authorization, "algorithm").as_deref(), Some("MD5"));
}

#[test]
fn server_and_proxy_realms_are_independent() {
    let server_challenge = parse_auth("Digest algorithm=MD5,nonce=\"same\",realm=\"[::1]\"");
    let proxy_challenge = parse_auth("Digest algorithm=MD5,nonce=\"same\",realm=\"\\\"realm\\\"\"");
    let mut client = AuthClient::new();
    assert!(client.add_challenge(&server_challenge, false).unwrap());
    assert!(client.add_challenge(&proxy_challenge, true).unwrap());
    client.add_credentials(AuthCredentials::new(
        "Digest",
        "[::1]",
        "server-user",
        "server-pass",
    ));
    client.add_credentials(AuthCredentials::new(
        "Digest",
        "\"realm\"",
        "proxy-user",
        "proxy-pass",
    ));

    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    assert!(client.authenticate_sip(&mut request).unwrap());
    let server = sip_authorization(&request, false);
    let proxy = sip_authorization(&request, true);
    assert_eq!(param(&server, "username").as_deref(), Some("server-user"));
    assert_eq!(param(&proxy, "username").as_deref(), Some("proxy-user"));
    assert_eq!(param(&server, "realm").as_deref(), Some("[::1]"));
    assert_eq!(param(&proxy, "realm").as_deref(), Some("\"realm\""));
}

#[test]
fn missing_credentials_or_unknown_scheme_do_not_authorize() {
    let mut client = AuthClient::new();
    client
        .add_challenge(&digest_challenge("example", "nonce", None, false), false)
        .unwrap();
    let mut request = SipMessage::request_str(SipMethod::Register, "sip:example").unwrap();
    assert!(!client.authenticate_sip(&mut request).unwrap());
    assert!(!request
        .headers
        .iter()
        .any(|header| matches!(header.value, SipHeaderValue::Authorization(_))));

    client.add_credentials(AuthCredentials::new(
        "Digest",
        "other-realm",
        "user",
        "pass",
    ));
    assert!(!client.authenticate_sip(&mut request).unwrap());

    assert!(!client
        .add_challenge(
            &parse_auth("Not-Digest realm=\"example\", zip=\"zap\""),
            false
        )
        .unwrap());
}

#[test]
fn http_digest_client_cycle_and_replacement() {
    let response = HttpMessage::parse(
        b"HTTP/1.1 401 Unauthorized\r\n\
          WWW-Authenticate: Digest realm=\"testrealm@host.com\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", algorithm=MD5, qop=\"auth\"\r\n\
          Content-Length: 0\r\n\
          \r\n",
    )
    .unwrap();
    let mut client = AuthClient::new();
    assert_eq!(client.add_http_challenges(&response).unwrap(), 1);
    client.add_credentials(AuthCredentials::new(
        "Digest",
        "testrealm@host.com",
        "Mufasa",
        "Circle Of Life",
    ));

    let mut request = HttpMessage::request(HttpMethod::Get, "/dir/index.html").unwrap();
    assert!(auth_client_authenticate_http(&mut client, &mut request).unwrap());
    let first = http_authorization(&request, false);
    assert_eq!(param(&first, "username").as_deref(), Some("Mufasa"));
    assert_eq!(param(&first, "uri").as_deref(), Some("/dir/index.html"));
    assert_eq!(param(&first, "nc").as_deref(), Some("00000001"));

    assert!(client.authenticate_http(&mut request).unwrap());
    let second = http_authorization(&request, false);
    assert_eq!(param(&second, "nc").as_deref(), Some("00000002"));
    assert_eq!(
        request
            .headers
            .iter()
            .filter(|header| matches!(header, HttpHeader::Authorization(_)))
            .count(),
        1
    );
}

#[test]
fn http_basic_client_credentials() {
    let mut client = AuthClient::new();
    client
        .add_challenge(&parse_auth("Basic realm=\"simple\""), false)
        .unwrap();
    client.add_credentials(AuthCredentials::new("Basic", "simple", "user1", "secret"));
    let mut request = HttpMessage::request(HttpMethod::Get, "/protected").unwrap();
    assert!(client.authenticate_http(&mut request).unwrap());
    let authorization = http_authorization(&request, false);
    assert_eq!(authorization.scheme, b"Basic");
    assert_eq!(
        authorization.params,
        vec![sofia_msg::MsgParam::from_slice(b"dXNlcjE6c2VjcmV0")]
    );
}
