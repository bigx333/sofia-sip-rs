use sofia_http::{HttpMessage, HttpMethod};
use sofia_iptsec::{
    auth_digest_response, auth_digest_response_from_msg_auth, auth_digest_sessionkey,
    auth_mod_check_http_at, auth_mod_check_sip_at, auth_unquote, AuthClient, AuthCredentials,
    AuthModule, AuthPasswd, AuthPasswdStore, DigestAlgorithm, Qop,
};
use sofia_msg::{msg_params_find, MsgAuth};
use sofia_sip::{SipHeaderValue, SipMessage, SipMethod, SipStartLine};

const NOW: u64 = 1_700_000_000;

fn param(auth: &MsgAuth, name: &str) -> Option<String> {
    msg_params_find(&auth.params, name.as_bytes())
        .map(|value| auth_unquote(std::str::from_utf8(value).unwrap()))
}

fn sip_request() -> SipMessage {
    SipMessage::request_str(SipMethod::Register, "sip:ims3.so.noklab.net").unwrap()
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
        .expect("missing authorization")
}

fn replace_sip_authorization(message: &mut SipMessage, replacement: MsgAuth, proxy: bool) {
    for header in &mut message.headers {
        let matches = match (&mut header.value, proxy) {
            (SipHeaderValue::Authorization(auth), false) => {
                *auth = replacement.clone();
                true
            }
            (SipHeaderValue::ProxyAuthorization(auth), true) => {
                *auth = replacement.clone();
                true
            }
            _ => false,
        };
        if matches {
            return;
        }
    }
    panic!("missing authorization");
}

fn digest_module(realm: &str) -> AuthModule {
    AuthModule::digest(realm)
        .with_user("user1", "", "secret")
        .with_qop(Qop::Auth)
        .with_master_key("server test key")
}

fn authorize_sip(
    module: &mut AuthModule,
    proxy: bool,
    now: u64,
    user: &str,
    pass: &str,
) -> (AuthClient, SipMessage) {
    let request = sip_request();
    authorize_sip_request(module, proxy, now, user, pass, request)
}

fn authorize_sip_request(
    module: &mut AuthModule,
    proxy: bool,
    now: u64,
    user: &str,
    pass: &str,
    mut request: SipMessage,
) -> (AuthClient, SipMessage) {
    let challenge = module.check_sip_at(&request, proxy, now);
    assert_eq!(challenge.status, if proxy { 407 } else { 401 });
    let challenge = challenge.challenge.expect("missing challenge");
    let mut client = AuthClient::new();
    assert!(client.add_challenge(&challenge, proxy).unwrap());
    client.add_credentials(AuthCredentials::new(
        "Digest",
        module.realm().to_owned(),
        user,
        pass,
    ));
    assert!(client.authenticate_sip(&mut request).unwrap());
    (client, request)
}

#[test]
fn sip_digest_challenge_response_cycle_and_nextnonce() {
    let mut module = digest_module("ims3.so.noklab.net");
    let (mut client, mut request) = authorize_sip(&mut module, false, NOW, "user1", "secret");

    let first_nonce = param(&sip_authorization(&request, false), "nonce").unwrap();
    let status = module.check_sip_at(&request, false, NOW);
    assert_eq!(status.status, 0, "{} {}", status.status, status.phrase);
    assert_eq!(status.user.as_deref(), Some("user1"));
    assert!(!status.stale);
    let info = status
        .authentication_info
        .expect("MD5 authentication should include nextnonce");
    assert_eq!(info.len(), 1);
    let nextnonce = msg_params_find(&info, b"nextnonce")
        .map(|value| auth_unquote(std::str::from_utf8(value).unwrap()))
        .unwrap();
    assert_ne!(nextnonce, first_nonce);

    assert_eq!(client.add_authentication_info(&info, false), 1);
    assert!(client.authenticate_sip(&mut request).unwrap());
    let authorization = sip_authorization(&request, false);
    assert_eq!(
        param(&authorization, "nonce").as_deref(),
        Some(nextnonce.as_str())
    );
    assert_eq!(param(&authorization, "nc").as_deref(), Some("00000001"));
    let status = module.check_sip_at(&request, false, NOW);
    assert_eq!(status.status, 0);
    assert!(status.nextnonce);

    assert!(client.authenticate_sip(&mut request).unwrap());
    let expired_nextnonce = module.check_sip_at(&request, false, NOW + 301);
    assert_eq!(expired_nextnonce.status, 401);
    assert!(expired_nextnonce.stale);
}

#[test]
fn auth_int_protects_body_and_forbidden_rejects_bad_response() {
    let mut module = digest_module("ims3.so.noklab.net")
        .with_qop_options(vec![Qop::AuthInt])
        .with_forbidden(true);
    let mut request = sip_request();
    request.body = b"<presence/>".as_slice().into();
    let (_client, mut request) =
        authorize_sip_request(&mut module, false, NOW, "user1", "secret", request);
    let status = module.check_sip_at(&request, false, NOW);
    assert_eq!(status.status, 0);

    // Make a cryptographically valid nc=2 credential over the original body,
    // then mutate the body. Replay validation therefore does not mask the
    // auth-int entity-hash failure.
    let original_body = request.body.clone();
    let mut response =
        auth_digest_response_from_msg_auth(&sip_authorization(&request, false)).unwrap();
    response.nc = Some("00000002".to_owned());
    let sessionkey = auth_digest_sessionkey(&response, "secret").unwrap();
    response.response =
        Some(auth_digest_response(&response, sessionkey, "REGISTER", &original_body).unwrap());
    replace_sip_authorization(&mut request, response.to_msg_auth(), false);
    request.body = b"forged".as_slice().into();
    let status = module.check_sip_at(&request, false, NOW);
    assert_eq!(status.status, 403);

    // A credential calculated for a different method is likewise forbidden.
    let mut response =
        auth_digest_response_from_msg_auth(&sip_authorization(&request, false)).unwrap();
    response.nc = Some("00000003".to_owned());
    let sessionkey = auth_digest_sessionkey(&response, "secret").unwrap();
    response.response =
        Some(auth_digest_response(&response, sessionkey, "OPTIONS", &request.body).unwrap());
    replace_sip_authorization(&mut request, response.to_msg_auth(), false);
    assert_eq!(module.check_sip_at(&request, false, NOW).status, 403);
}

#[test]
fn digest_uri_must_match_the_request_target() {
    let mut module = digest_module("ims3.so.noklab.net").with_forbidden(true);
    let (_client, mut request) = authorize_sip(&mut module, false, NOW, "user1", "secret");
    let SipStartLine::Request(request_line) = &mut request.start_line else {
        panic!("missing request line");
    };
    request_line.uri = "sip:other.example".parse().unwrap();
    assert_eq!(module.check_sip_at(&request, false, NOW).status, 400);
}

#[test]
fn response_qop_must_be_one_of_the_server_offered_options() {
    let mut module = digest_module("ims3.so.noklab.net")
        .with_qop_options(vec![Qop::AuthInt])
        .with_forbidden(true);
    let mut request = sip_request();
    request.body = b"entity".as_slice().into();
    let (_client, request) =
        authorize_sip_request(&mut module, false, NOW, "user1", "secret", request);
    assert_eq!(module.check_sip_at(&request, false, NOW).status, 0);

    let mut response =
        auth_digest_response_from_msg_auth(&sip_authorization(&request, false)).unwrap();
    response.qop = Some(Qop::Auth);
    response.nc = Some("00000002".to_owned());
    let sessionkey = auth_digest_sessionkey(&response, "secret").unwrap();
    response.response =
        Some(auth_digest_response(&response, sessionkey, "REGISTER", &request.body).unwrap());
    let mut downgraded = request.clone();
    replace_sip_authorization(&mut downgraded, response.to_msg_auth(), false);
    assert_eq!(module.check_sip_at(&downgraded, false, NOW).status, 400);

    // Omitting qop entirely is also a downgrade when the challenge offered
    // qop, even if the legacy RFC 2069 digest itself is mathematically valid.
    let mut legacy =
        auth_digest_response_from_msg_auth(&sip_authorization(&request, false)).unwrap();
    legacy.qop = None;
    legacy.cnonce = None;
    legacy.nc = None;
    let sessionkey = auth_digest_sessionkey(&legacy, "secret").unwrap();
    legacy.response =
        Some(auth_digest_response(&legacy, sessionkey, "REGISTER", &request.body).unwrap());
    let mut legacy_request = request.clone();
    replace_sip_authorization(&mut legacy_request, legacy.to_msg_auth(), false);
    assert_eq!(module.check_sip_at(&legacy_request, false, NOW).status, 400);
}

#[test]
fn response_algorithm_must_match_server_challenge() {
    let mut module = digest_module("ims3.so.noklab.net")
        .with_algorithm(DigestAlgorithm::Sha256)
        .with_forbidden(true);
    let (_client, request) = authorize_sip(&mut module, false, NOW, "user1", "secret");
    let mut response =
        auth_digest_response_from_msg_auth(&sip_authorization(&request, false)).unwrap();
    response.algorithm = DigestAlgorithm::Md5;
    let sessionkey = auth_digest_sessionkey(&response, "secret").unwrap();
    response.response =
        Some(auth_digest_response(&response, sessionkey, "REGISTER", &request.body).unwrap());
    let mut downgraded = request.clone();
    replace_sip_authorization(&mut downgraded, response.to_msg_auth(), false);
    assert_eq!(module.check_sip_at(&downgraded, false, NOW).status, 400);
}

#[test]
fn response_with_qop_list_is_a_400_bad_request() {
    let mut module = digest_module("ims3.so.noklab.net").with_forbidden(true);
    let (_client, request) = authorize_sip(&mut module, false, NOW, "user1", "secret");
    let mut authorization = sip_authorization(&request, false);
    let index = authorization
        .params
        .iter()
        .position(|param| param.starts_with(b"qop="))
        .unwrap();
    authorization.params[index] = b"qop=\"auth,auth-int\"".to_vec().into();
    let mut bad_request = request.clone();
    replace_sip_authorization(&mut bad_request, authorization, false);
    assert_eq!(module.check_sip_at(&bad_request, false, NOW).status, 400);
}

#[test]
fn qop_auth_does_not_include_entity_body() {
    let mut module = digest_module("ims3.so.noklab.net");
    let (_client, mut request) = authorize_sip(&mut module, false, NOW, "user1", "secret");
    request.body = b"changed after signing".as_slice().into();
    let status = module.check_sip_at(&request, false, NOW);
    assert_eq!(status.status, 0);
}

#[test]
fn nonce_expiration_replay_and_max_ncount_rechallenge_as_stale() {
    let mut module = digest_module("ims3.so.noklab.net")
        .with_expires(90)
        .with_max_ncount(1);
    let (mut client, mut request) = authorize_sip(&mut module, false, NOW, "user1", "secret");
    assert_eq!(module.check_sip_at(&request, false, NOW).status, 0);

    // Replaying the same nonce+cnonce+nc pair is stale even without a maximum.
    let replay = module.check_sip_at(&request, false, NOW);
    assert_eq!(replay.status, 401);
    assert!(replay.stale);
    assert_eq!(
        param(replay.challenge.as_ref().unwrap(), "stale").as_deref(),
        Some("true")
    );

    // nc=2 exceeds max_ncount=1 and is stale as well.
    assert!(client.authenticate_sip(&mut request).unwrap());
    assert_eq!(
        param(&sip_authorization(&request, false), "nc").as_deref(),
        Some("00000002")
    );
    let maxed = module.check_sip_at(&request, false, NOW);
    assert_eq!(maxed.status, 401);
    assert!(maxed.stale);

    // An otherwise valid nonce becomes stale after its lifetime. Feeding the
    // stale challenge back to the client produces a fresh nonce at nc=1.
    let (mut expiration_client, mut expiration_request) =
        authorize_sip(&mut module, false, NOW, "user1", "secret");
    let expired = module.check_sip_at(&expiration_request, false, NOW + 91);
    assert_eq!(expired.status, 401);
    assert!(expired.stale);
    assert!(expiration_client
        .add_challenge(expired.challenge.as_ref().unwrap(), false)
        .unwrap());
    assert!(expiration_client
        .authenticate_sip(&mut expiration_request)
        .unwrap());
    assert_eq!(
        param(&sip_authorization(&expiration_request, false), "nc").as_deref(),
        Some("00000001")
    );
    assert_eq!(
        module
            .check_sip_at(&expiration_request, false, NOW + 91)
            .status,
        0
    );
}

#[test]
fn missing_digest_fields_are_400_but_realm_or_opaque_mismatch_is_401() {
    let mut module = digest_module("ims3.so.noklab.net").with_opaque("opaque==");
    let (_client, request) = authorize_sip(&mut module, false, NOW, "user1", "secret");
    assert_eq!(module.check_sip_at(&request, false, NOW).status, 0);
    let good = sip_authorization(&request, false);

    for name in ["username", "nonce", "uri", "response", "cnonce", "nc"] {
        let mut bad = good.clone();
        bad.params
            .retain(|param| !param.as_slice().starts_with(format!("{name}=").as_bytes()));
        let mut bad_request = request.clone();
        replace_sip_authorization(&mut bad_request, bad, false);
        let status = module.check_sip_at(&bad_request, false, NOW);
        assert_eq!(status.status, 400, "missing {name}");
    }

    for name in ["realm", "opaque"] {
        let mut bad = good.clone();
        bad.params
            .retain(|param| !param.as_slice().starts_with(format!("{name}=").as_bytes()));
        let mut bad_request = request.clone();
        replace_sip_authorization(&mut bad_request, bad, false);
        let status = module.check_sip_at(&bad_request, false, NOW);
        assert_eq!(status.status, 401, "missing {name}");
        assert!(!status.stale);
    }
}

#[test]
fn server_requires_configured_opaque_even_if_client_challenge_omitted_it() {
    let mut module = digest_module("ims3.so.noklab.net").with_opaque("opaque==");
    let request = sip_request();
    let challenge = module.check_sip_at(&request, false, NOW);
    assert_eq!(challenge.status, 401);
    let mut client_challenge = challenge.challenge.unwrap();
    client_challenge
        .params
        .retain(|param| !param.starts_with(b"opaque="));

    let mut client = AuthClient::new();
    client.add_challenge(&client_challenge, false).unwrap();
    client.add_credentials(AuthCredentials::new(
        "Digest",
        "ims3.so.noklab.net",
        "user1",
        "secret",
    ));
    let mut request = sip_request();
    assert!(client.authenticate_sip(&mut request).unwrap());
    let mut authorization = sip_authorization(&request, false);
    assert_eq!(param(&authorization, "opaque"), None);
    assert_eq!(module.check_sip_at(&request, false, NOW).status, 401);

    authorization
        .params
        .push(b"opaque=\"opaque==\"".to_vec().into());
    replace_sip_authorization(&mut request, authorization, false);
    assert_eq!(module.check_sip_at(&request, false, NOW).status, 0);
}

#[test]
fn bad_nonce_wrong_password_and_unknown_user_are_rejected() {
    let mut module = digest_module("ims3.so.noklab.net").with_forbidden(true);
    let (_client, request) = authorize_sip(&mut module, false, NOW, "user1", "secret");
    let mut bad_nonce = sip_authorization(&request, false);
    let index = bad_nonce
        .params
        .iter()
        .position(|param| param.starts_with(b"nonce="))
        .unwrap();
    bad_nonce.params[index] = b"nonce=\"AAAA\"".to_vec().into();
    let mut bad_request = request.clone();
    replace_sip_authorization(&mut bad_request, bad_nonce, false);
    assert_eq!(module.check_sip_at(&bad_request, false, NOW).status, 401);

    let (_wrong_client, wrong_password) = authorize_sip(&mut module, false, NOW, "user1", "wrong");
    assert_eq!(module.check_sip_at(&wrong_password, false, NOW).status, 403);

    let (_unknown_client, unknown_user) =
        authorize_sip(&mut module, false, NOW, "nobody", "secret");
    assert_eq!(module.check_sip_at(&unknown_user, false, NOW).status, 403);
}

#[test]
fn empty_realm_proxy_cycle_uses_proxy_authorization() {
    let mut module = AuthModule::digest("")
        .with_user("user1", "", "secret")
        .with_master_key("server test key");
    let (_client, request) = authorize_sip(&mut module, true, NOW, "user1", "secret");
    assert!(request
        .headers
        .iter()
        .any(|header| matches!(header.value, SipHeaderValue::ProxyAuthorization(_))));
    let status = module.check_sip_at(&request, true, NOW);
    assert_eq!(status.status, 0);
}

#[test]
fn basic_server_cycle_accepts_normal_and_long_credentials() {
    let long_user = "very-long-user-name-that-surely-exceeds-the-static-buffer";
    let long_pass = "at-least-when-used-with-the-even-longer-password";
    let mut module = AuthModule::basic("ims3.so.noklab.net")
        .with_user("user1", "", "secret")
        .with_user(long_user, "", long_pass);

    for (user, pass) in [("user1", "secret"), (long_user, long_pass)] {
        let request = sip_request();
        let challenge = module.check_sip_at(&request, false, NOW);
        assert_eq!(challenge.status, 401);
        let challenge = challenge.challenge.unwrap();
        assert_eq!(challenge.scheme, b"Basic");
        let mut client = AuthClient::new();
        assert!(client.add_challenge(&challenge, false).unwrap());
        client.add_credentials(AuthCredentials::new(
            "Basic",
            "ims3.so.noklab.net",
            user,
            pass,
        ));
        let mut request = sip_request();
        assert!(client.authenticate_sip(&mut request).unwrap());
        let status = module.check_sip_at(&request, false, NOW);
        assert_eq!(status.status, 0);
        assert_eq!(status.user.as_deref(), Some(user));
    }
}

#[test]
fn md5_sess_cycle_succeeds_without_nextnonce() {
    let mut module = digest_module("ims3.so.noklab.net")
        .with_algorithm(DigestAlgorithm::Md5Sess)
        .with_qop_options(vec![Qop::Auth]);
    let (_client, request) = authorize_sip(&mut module, false, NOW, "user1", "secret");
    let status = module.check_sip_at(&request, false, NOW);
    assert_eq!(status.status, 0);
    assert!(status.authentication_info.is_none());
}

#[test]
fn md5_sess_without_qop_includes_cnonce_but_not_nonce_count() {
    let mut module = AuthModule::digest("ims3.so.noklab.net")
        .with_user("user1", "", "secret")
        .with_algorithm(DigestAlgorithm::Md5Sess)
        .with_master_key("server test key");
    let (_client, request) = authorize_sip(&mut module, false, NOW, "user1", "secret");
    let authorization = sip_authorization(&request, false);
    assert!(param(&authorization, "cnonce").is_some());
    assert_eq!(param(&authorization, "nc"), None);
    assert_eq!(module.check_sip_at(&request, false, NOW).status, 0);
}

#[test]
fn sha256_and_sha256_sess_server_cycles() {
    for algorithm in [DigestAlgorithm::Sha256, DigestAlgorithm::Sha256Sess] {
        let mut module = digest_module("ims3.so.noklab.net")
            .with_algorithm(algorithm)
            .with_qop_options(vec![Qop::AuthInt]);
        let mut request = sip_request();
        request.body = b"entity".as_slice().into();
        let (_client, request) =
            authorize_sip_request(&mut module, false, NOW, "user1", "secret", request);
        let status = module.check_sip_at(&request, false, NOW);
        assert_eq!(status.status, 0, "{algorithm}");
        let authorization = sip_authorization(&request, false);
        assert_eq!(
            param(&authorization, "algorithm").as_deref(),
            Some(algorithm.as_str())
        );
    }
}

#[test]
fn precomputed_ha1_entries_authenticate_for_md5_and_sha256() {
    for (algorithm, ha1) in [
        (DigestAlgorithm::Md5, "4cbc2aff0b5b2b33675c0731c0db1c14"),
        (
            DigestAlgorithm::Sha256,
            "81737ea5f4485d6848778c1284e215be58202d10e6d92085e588521c21a32cc2",
        ),
    ] {
        let mut store = AuthPasswdStore::new();
        store.add_ha1("user2", "realm", ha1);
        let mut module = AuthModule::digest("realm")
            .with_store(store)
            .with_algorithm(algorithm)
            .with_qop(Qop::Auth)
            .with_master_key("server test key");
        let (_client, request) = authorize_sip(&mut module, false, NOW, "user2", "secret");
        assert_eq!(module.check_sip_at(&request, false, NOW).status, 0);
    }
}

#[test]
fn successful_status_carries_password_entry_identity() {
    let mut store = AuthPasswdStore::new();
    store.add_passwd(AuthPasswd {
        user: "user1".to_owned(),
        realm: String::new(),
        password: Some("secret".to_owned()),
        ha1: None,
        ident: Some("identity-data".to_owned()),
    });
    let mut module = AuthModule::digest("ims3.so.noklab.net")
        .with_store(store)
        .with_qop(Qop::Auth)
        .with_master_key("server test key");
    let (_client, request) = authorize_sip(&mut module, false, NOW, "user1", "secret");
    let status = module.check_sip_at(&request, false, NOW);
    assert_eq!(status.status, 0);
    assert_eq!(status.ident.as_deref(), Some("identity-data"));
}

#[test]
fn anonymous_user_can_authenticate_when_enabled() {
    let mut module = AuthModule::digest("ims3.so.noklab.net")
        .with_anonymous(true)
        .with_qop(Qop::Auth)
        .with_master_key("server test key");
    let (_client, request) = authorize_sip(&mut module, false, NOW, "anonymous", "");
    let status = module.check_sip_at(&request, false, NOW);
    assert_eq!(status.status, 0);
    assert!(status.anonymous);
}

#[test]
fn http_digest_and_basic_server_cycles() {
    let mut digest = digest_module("example.org");
    let request = HttpMessage::request(HttpMethod::Get, "/protected").unwrap();
    let challenge = auth_mod_check_http_at(&mut digest, &request, false, NOW);
    assert_eq!(challenge.status, 401);
    let mut client = AuthClient::new();
    client
        .add_challenge(challenge.challenge.as_ref().unwrap(), false)
        .unwrap();
    client.add_credentials(AuthCredentials::new(
        "Digest",
        "example.org",
        "user1",
        "secret",
    ));
    let mut request = HttpMessage::request(HttpMethod::Get, "/protected").unwrap();
    assert!(client.authenticate_http(&mut request).unwrap());
    assert_eq!(
        auth_mod_check_http_at(&mut digest, &request, false, NOW).status,
        0
    );

    let mut basic = AuthModule::basic("example.org").with_user("user1", "", "secret");
    let request = HttpMessage::request(HttpMethod::Get, "/protected").unwrap();
    let challenge = auth_mod_check_http_at(&mut basic, &request, false, NOW);
    assert_eq!(challenge.status, 401);
    let mut client = AuthClient::new();
    client
        .add_challenge(challenge.challenge.as_ref().unwrap(), false)
        .unwrap();
    client.add_credentials(AuthCredentials::new(
        "Basic",
        "example.org",
        "user1",
        "secret",
    ));
    let mut request = HttpMessage::request(HttpMethod::Get, "/protected").unwrap();
    assert!(client.authenticate_http(&mut request).unwrap());
    assert_eq!(
        auth_mod_check_http_at(&mut basic, &request, false, NOW).status,
        0
    );
}

#[test]
fn escaped_equivalent_http_digest_uri_matches_canonical_target() {
    let mut module = AuthModule::digest("example.org")
        .with_user("user1", "", "secret")
        .with_qop(Qop::Auth)
        .with_master_key("server test key");
    let request = HttpMessage::request(HttpMethod::Get, "/dir/%69ndex.html").unwrap();
    let challenge = auth_mod_check_http_at(&mut module, &request, false, NOW);
    let mut client = AuthClient::new();
    client
        .add_challenge(challenge.challenge.as_ref().unwrap(), false)
        .unwrap();
    client.add_credentials(AuthCredentials::new(
        "Digest",
        "example.org",
        "user1",
        "secret",
    ));
    let mut request = HttpMessage::request(HttpMethod::Get, "/dir/%69ndex.html").unwrap();
    assert!(client.authenticate_http(&mut request).unwrap());

    let mut authorization = request
        .headers
        .iter()
        .find_map(|header| match header {
            sofia_http::HttpHeader::Authorization(auth) => Some(auth.clone()),
            _ => None,
        })
        .unwrap();
    let mut response = auth_digest_response_from_msg_auth(&authorization).unwrap();
    response.uri = Some("/dir/%69ndex.html".to_owned());
    let sessionkey = auth_digest_sessionkey(&response, "secret").unwrap();
    response.response =
        Some(auth_digest_response(&response, sessionkey, "GET", &request.body).unwrap());
    authorization = response.to_msg_auth();
    for header in &mut request.headers {
        if let sofia_http::HttpHeader::Authorization(auth) = header {
            *auth = authorization.clone();
        }
    }

    assert_eq!(
        auth_mod_check_http_at(&mut module, &request, false, NOW).status,
        0
    );
}

#[test]
fn non_requests_are_bad_requests() {
    let mut module = digest_module("ims3.so.noklab.net");
    let response = SipMessage::response(200, None);
    assert_eq!(
        auth_mod_check_sip_at(&mut module, &response, false, NOW).status,
        400
    );
}
