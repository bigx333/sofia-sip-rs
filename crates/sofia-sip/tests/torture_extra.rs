use sofia_sip::core::RetryAfter;
use sofia_sip::ext::{Identity, ReasonValue, SecurityMechanism};
use sofia_sip::headers::{SipHeader, SipHeaderValue};
use sofia_sip::message::SipMessage;
use sofia_sip::method::{RequestLine, SipMethod, SipVersion, StatusLine};
use sofia_sip::util::{sip_aor_strip, sip_record_route_create, sip_security_verify_compare};
use sofia_sip::{NameAddr, RouteEntry, Via};

fn text(bytes: impl AsRef<[u8]>) -> String {
    String::from_utf8(bytes.as_ref().to_vec()).unwrap()
}

#[test]
fn accept_and_mime_vectors_match_upstream() {
    let accept =
        sofia_msg::Accept::parse(b"image / jpeg ; q = 0.6,, image/png, image/*, */*  ").unwrap();
    assert_eq!(accept.entries.len(), 4);
    assert_eq!(accept.entries[0].media_type, b"image/jpeg");
    assert_eq!(accept.entries[0].params, vec![b"q=0.6".to_vec()]);
    assert_eq!(accept.entries[0].q.as_deref(), Some(b"0.6".as_slice()));
    assert_eq!(accept.entries[1].media_type, b"image/png");
    assert_eq!(accept.entries[2].media_type, b"image/*");
    assert_eq!(accept.entries[3].media_type, b"*/*");

    let encoding = sofia_msg::AcceptEncoding::parse(b"gzip;q=1.0,deflate;q=1.0").unwrap();
    assert_eq!(encoding.entries.len(), 2);
    assert_eq!(encoding.entries[0].token, b"gzip");
    assert_eq!(encoding.entries[0].q.as_deref(), Some(b"1.0".as_slice()));
    assert_eq!(encoding.entries[1].token, b"deflate");
    let SipHeaderValue::AcceptEncoding(empty) =
        SipHeader::parse(b"Accept-Encoding", b",").unwrap().value
    else {
        panic!("typed Accept-Encoding")
    };
    assert!(empty.entries.is_empty());
    let SipHeaderValue::AcceptEncoding(empty) =
        SipHeader::parse(b"Accept-Encoding", b"").unwrap().value
    else {
        panic!("typed Accept-Encoding")
    };
    assert!(empty.entries.is_empty());

    let language = sofia_msg::AcceptLanguage::parse(b"fi;q=1.0,sv;q=1.0").unwrap();
    assert_eq!(language.entries[0].token, b"fi");
    assert_eq!(language.entries[1].token, b"sv");

    let disposition =
        sofia_msg::ContentDisposition::parse(b"sip-cgi ; action = store;handling=required  ")
            .unwrap();
    assert_eq!(disposition.disposition_type, b"sip-cgi");
    assert_eq!(
        disposition.params,
        vec![b"action=store".to_vec(), b"handling=required".to_vec()]
    );
    assert!(disposition.required);
    assert!(!disposition.optional);

    let content_type = sofia_msg::ContentType::parse(b"application/sdp ; charset = utf-8").unwrap();
    assert_eq!(content_type.media_type, b"application/sdp");
    assert_eq!(content_type.main_type, b"application");
    assert_eq!(content_type.subtype, b"sdp");
    assert_eq!(content_type.params, vec![b"charset=utf-8".to_vec()]);
}

#[test]
fn authenticate_vectors_match_upstream() {
    let auth = sofia_msg::MsgAuth::parse(
        b"Digest realm=\"Registered_Subscribers\",\ndomain=\"sip:206.229.26.61\",\nnonce=\"20dfb7e5a77abee7a02dbe53efe42cdd\", opaque=\"423767123y723742376423762376423784623782a794e58\",\nstale=FALSE,algorithm=MD5",
    )
    .unwrap();
    assert_eq!(auth.scheme, b"Digest");
    assert_eq!(auth.params.len(), 6);
    assert!(auth.encode().len() >= 128);

    let wire = concat!(
        "SIP/2.0 401 Unauthorized\r\n",
        "Date: Wed, 07 Jan 2009 22:24:39 GMT\r\n",
        "WWW-Authenticate: Kerberos realm=\"SIP Communications Service\", targetname=\"sip/OCS1.flux.local\", version=3\r\n",
        "WWW-Authenticate: NTLM realm=\"SIP Communications Service\", targetname=\"OCS1.flux.local\", version=3\r\n",
        "From: <sip:192.168.43.1:5069>;epid=1234567890;tag=48BXgr379e85j\r\n",
        "To: <sip:1234@192.168.43.20:5061>;transport=tls;tag=B57737091022903031FF204696B79CC4\r\n",
        "Call-ID: cf12f708-57ac-122c-ad90-6f23d7babf4f\r\n",
        "CSeq: 109565202 REGISTER\r\n",
        "Via: SIP/2.0/TLS 192.168.43.1:5069;branch=z9hG4bK47ZUrFK0v5eQa;received=192.168.43.1;ms-received-port=54059;ms-received-cid=E500\r\n",
        "Content-Length: 0\r\n",
        "\r\n"
    );
    let message = SipMessage::parse(wire).unwrap();
    assert!(message.errors.is_empty(), "errors: {:?}", message.errors);
    let www = message
        .headers_named("WWW-Authenticate")
        .collect::<Vec<_>>();
    assert_eq!(www.len(), 2);
    let SipHeaderValue::WwwAuthenticate(first) = &www[0].value else {
        panic!("typed authenticate")
    };
    let SipHeaderValue::WwwAuthenticate(second) = &www[1].value else {
        panic!("typed authenticate")
    };
    assert_eq!(first.scheme, b"Kerberos");
    assert_eq!(second.scheme, b"NTLM");
}

#[test]
fn warning_vector_preserves_ipv6_escapes_and_canonical_encoding() {
    let warning =
        sofia_msg::Warning::parse(b"399 host:5060 \"Ok\", 399 [::1]:39999 \"foo\\\" bar\"")
            .unwrap();
    assert_eq!(warning.entries.len(), 2);
    assert_eq!(warning.entries[0].code, 399);
    assert_eq!(warning.entries[0].host, b"host");
    assert_eq!(warning.entries[0].port.as_deref(), Some(b"5060".as_slice()));
    assert_eq!(warning.entries[0].text, b"Ok");
    assert_eq!(warning.entries[1].host, b"[::1]");
    assert_eq!(
        warning.entries[1].port.as_deref(),
        Some(b"39999".as_slice())
    );
    assert_eq!(warning.entries[1].text, br#"foo" bar"#);
    assert_eq!(
        text(
            warning.entries[1..]
                .iter()
                .map(|entry| {
                    let mut one = sofia_msg::Warning::default();
                    one.entries.push(entry.clone());
                    one.encode()
                })
                .collect::<Vec<_>>()
                .concat()
        ),
        r#"399 [::1]:39999 "foo\" bar""#
    );
}

#[test]
fn retry_after_exact_canonical_encoding() {
    let retry = RetryAfter::parse(b"1800(foo); duration = 3600").unwrap();
    assert_eq!(retry.delta, 1800);
    assert_eq!(retry.comment.as_deref(), Some(b"foo".as_slice()));
    assert_eq!(retry.duration.as_deref(), Some(b"3600".as_slice()));
    assert_eq!(retry.encode(), b"1800 (foo) ;duration=3600");
}

#[test]
fn folded_reason_torture_message_matches_upstream_entries() {
    let wire = concat!(
        "BYE sip:foo@bar SIP/2.0\r\n",
        "To: <sip:foo@bar>;tag=deadbeef\r\n",
        "From: <sip:bar@foo>;\r\n",
        "Call-ID: 0ha0isndaksdj@10.1.2.3\r\n",
        "CSeq: 8 SUBSCRIBE\r\n",
        "Via: SIP/2.0/UDP 135.180.130.133\r\n",
        "Reason: SIP ;cause=200 ;text=\"Call completed elsewhere\"\r\n",
        "Reason: Q.850 ;cause=16 ;text=\"Terminated\"\r\n ,,",
        "SIP ; cause = 600 ;text\t\r\n =  \"Busy Everywhere\" \t \r\n",
        "Reason: SIP ;cause=580 ;text=\"Precondition Failure\"\r\n",
        "Content-Length: 0\r\n",
        "\r\n"
    );
    let message = SipMessage::parse(wire).unwrap();
    assert_eq!(message.errors.len(), 1, "errors: {:?}", message.errors);
    assert_eq!(message.errors[0].name, "From");
    let entries = message
        .headers_named("Reason")
        .flat_map(|header| match &header.value {
            SipHeaderValue::Reason(values) => values.iter().collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect::<Vec<_>>();
    let observed = entries
        .iter()
        .map(|reason| {
            (
                reason.protocol.clone(),
                reason.cause.clone().unwrap_or_default(),
                reason.text.clone().unwrap_or_default(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        observed,
        vec![
            (
                b"SIP".to_vec(),
                b"200".to_vec(),
                br#""Call completed elsewhere""#.to_vec()
            ),
            (
                b"Q.850".to_vec(),
                b"16".to_vec(),
                br#""Terminated""#.to_vec()
            ),
            (
                b"SIP".to_vec(),
                b"600".to_vec(),
                br#""Busy Everywhere""#.to_vec()
            ),
            (
                b"SIP".to_vec(),
                b"580".to_vec(),
                br#""Precondition Failure""#.to_vec()
            ),
        ]
    );

    assert!(ReasonValue::parse_list(br#""nSIP";cause=200;text="Ok""#).is_err());
    assert!(ReasonValue::parse_list(b",").is_err());
    assert!(ReasonValue::parse_list(br#"cause=16;text="call cleared""#).is_err());
    assert!(ReasonValue::parse_list(br#"SIP;cause=200;;text="Ok""#).is_err());
    assert!(ReasonValue::parse_list(br#"SIP cause=200;text="Ok""#).is_err());
    assert!(ReasonValue::parse_list(br#"SIP ;cause=200;text="Ok";"#).is_err());
}

#[test]
fn route_like_headers_follow_upstream_ipv6_and_bracket_rules() {
    assert!(SipHeader::parse(b"Path", b"<sip:foo@[bar:50>;lr").is_err());
    let path = SipHeader::parse(b"Path", b"<sip:foo@[baa::1]:5060>;lr").unwrap();
    assert!(matches!(path.value, SipHeaderValue::Path(_)));
    assert!(SipHeader::parse(b"Service-Route", b"<sip:foo@[baa::1]>;lr bar, sip:foo").is_err());
    let service = SipHeader::parse(b"Service-Route", b"sip:foo@[baa::1]:5060;lr").unwrap();
    assert!(matches!(service.value, SipHeaderValue::ServiceRoute(_)));
    assert_eq!(text(service.value.encode()), "<sip:foo@[baa::1]:5060>;lr");

    let r0 = RouteEntry::parse(b"<sip:0@foo.bar:555;lr>").unwrap();
    let r1 = RouteEntry::parse(b"<sip:1@foo.bar:666;maddr=127.0.0.1>").unwrap();
    let created = sip_record_route_create(&r0.url, Some(&r1.url));
    assert_eq!(created.url.user.as_deref(), Some("0"));
    assert_eq!(created.url.port.as_deref(), Some("666"));
    assert_eq!(created.url.params.as_deref(), Some("maddr=127.0.0.1"));
    let created = sip_record_route_create(&r1.url, Some(&r0.url));
    assert_eq!(created.url.user.as_deref(), Some("1"));
    assert_eq!(created.url.port.as_deref(), Some("555"));
    assert_eq!(created.url.params.as_deref(), Some("lr;maddr=foo.bar"));
}

#[test]
fn bad_packet_port_keeps_invalid_request_uri_and_partially_invalid_headers() {
    let wire = concat!(
        "MESSAGE <sip:John_Smith@tct.hut.fi> SIP/2.0\r\n",
        "To: John Smith <sip:John_Smith@tct.hut.fi:5066;user=ip;maddr=131.228.16.2>\r\n",
        "  ; tag = deadbeef\r\n",
        "From:h<http://www.cs.columbia.edu>\r\n",
        "Call-ID: 0ha0isndaksdj@10.1.2.3\r\n",
        "CSeq : 8 MESSAGE\r\n",
        "Via: SIP/2.0/UDP 135.180.130.133;received=defa:daf::00:12\r\n",
        "Via: SIP/2.0/TCP 135.180.130.131;branch=deadbeef.barf;ttl=3;hidden,,",
        "SIP/2.0/UDP\r\n 135.180.130.131:5061;received=[defa::00:12]\r\n",
        "Contact: Joe Bob Briggs <urn:ipaddr:122.1.2.3> ; bar=\"foo baa\", sip:kuik@foo.invalid\r\n",
        "Via: SIP/2.0/UDP [aa:bb::1]:5061\0\0"
    );
    let message = SipMessage::parse(wire).unwrap();
    let request = message.request_line().unwrap();
    assert!(request.uri.scheme.is_upstream_invalid());
    assert!(!sofia_sip::sip_sanity_check(&message));
    assert!(message.to().is_some());
    assert!(message.call_id().is_some());
    assert!(message.contacts().len() >= 2);
}

#[test]
fn repeated_allow_headers_flatten_and_preserve_method_case() {
    let wire = concat!(
        "MESSAGE sip:John_Smith@tct.hut.fi SIP/2.0\r\n",
        "To: John Smith <sip:John_Smith@tct.hut.fi:5066;user=ip;maddr=131.228.16.2>\r\n",
        "From: <sip:joe@doe.org>;tag=foobar\r\n",
        "Call-ID: 0ha0isndaksdj@10.1.2.3\r\n",
        "CSeq: 8 MESSAGE\r\n",
        "Via: SIP/2.0/UDP 135.180.130.133;received=defa:daf::00:12\r\n",
        "Via: SIP/2.0/TCP 135.180.130.131;branch=deadbeef.barf;ttl=3;hidden,,",
        "SIP/2.0/UDP\r\n 135.180.130.131:5061;received=[defa::00:12]\r\n",
        "Contact: Joe Bob Briggs <urn:ipaddr:122.1.2.3> ; bar=\"foo baa\", <sip:kuik@foo.invalid>, sip:barf\r\n",
        "Allow: INVITE\r\n",
        "Allow: ACK\r\n",
        "Allow: CANCEL\r\n",
        "Allow: BYE\r\n",
        "Allow: OPTIONS\r\n",
        "Allow: MESSAGE\r\n",
        "Allow: KUIK\r\n",
        "Max-Forwards: 12\r\n",
        "Content-Type: text/plain\r\n",
        "\r\n",
        "hello\r\n"
    );
    let message = SipMessage::parse(wire).unwrap();
    assert_eq!(
        message.allow_items(),
        vec![
            b"INVITE".as_slice(),
            b"ACK".as_slice(),
            b"CANCEL".as_slice(),
            b"BYE".as_slice(),
            b"OPTIONS".as_slice(),
            b"MESSAGE".as_slice(),
            b"KUIK".as_slice(),
        ]
    );
    assert!(message.allow_items().contains(&b"KUIK".as_slice()));
    assert!(!message.allow_items().contains(&b"kuik".as_slice()));
}

#[test]
fn upstream_refer_message_round_trips_byte_exactly() {
    let wire = concat!(
        "REFER sip:10.3.3.104 SIP/2.0\r\n",
        "Via: SIP/2.0/UDP 10.3.3.8;branch=z9hG4bKb8389b4c1BA8899\r\n",
        "From: \"Anthony Minessale\" <sip:polycom500@10.3.3.104>;tag=5AA04E0-66CFC37F\r\n",
        "To: <sip:3001@10.3.3.104>;user=phone;tag=j6Fg9y7t8KNrF\r\n",
        "CSeq: 4 REFER\r\n",
        "Call-ID: a14822a4-5932e3ea-d7f37191@10.3.3.8\r\n",
        "Contact: <sip:polycom500@10.3.3.8>\r\n",
        "User-Agent: PolycomSoundPointIP-SPIP_500-UA/1.4.1\r\n",
        "Refer-To: <sip:2000@10.3.3.104?Replaces=7d84c014-321368da-efa90f41%40",
        "10.3.3.8%3Bto-tag%3DpaNKgBB9vQe3D%3Bfrom-tag%3D93AC8D50-7CF6DAAF>\r\n",
        "Referred-By: \"Anthony Minessale\" <sip:polycom500@10.3.3.104>\r\n",
        "Refer-Sub: true\r\n",
        "Max-Forwards: 70\r\n",
        "Content-Length: 0\r\n",
        "\r\n"
    );
    let message = SipMessage::parse(wire).unwrap();
    assert!(message.errors.is_empty(), "errors: {:?}", message.errors);
    let SipHeaderValue::ReferTo(refer_to) = &message.header("Refer-To").unwrap().value else {
        panic!("typed Refer-To")
    };
    assert_eq!(
        refer_to.url.headers.as_deref(),
        Some("Replaces=7d84c014-321368da-efa90f41%4010.3.3.8%3Bto-tag%3DpaNKgBB9vQe3D%3Bfrom-tag%3D93AC8D50-7CF6DAAF")
    );
    assert_eq!(text(message.encode()), wire);
}

#[test]
fn aor_strip_matches_upstream_vectors() {
    let mut url = sofia_url::Url::parse(
        "sip:u:p@h.com:5555;ttl=1;user=IP;maddr=::1;lr=TRUE;transport=TCP;test=1?accept-contact=*;audio;video;explicit",
    )
    .unwrap();
    assert!(sip_aor_strip(&mut url));
    assert_eq!(url.port, None);
    assert_eq!(url.params.as_deref(), Some("user=IP;test=1"));
    assert_eq!(url.headers, None);

    let mut url = sofia_url::Url::parse("sip:u:p@h.com:5555;ttl=1").unwrap();
    assert!(sip_aor_strip(&mut url));
    assert_eq!(url.params, None);

    let mut url = sofia_url::Url::parse("sip:u:p@h.com:5555;test=1;ttl=1").unwrap();
    assert!(sip_aor_strip(&mut url));
    assert_eq!(url.params.as_deref(), Some("test=1"));

    let mut url = sofia_url::Url::parse("sip:u:p@h.com:5555;;test=1;").unwrap();
    assert!(sip_aor_strip(&mut url));
    assert_eq!(url.params.as_deref(), Some("test=1"));
}

#[test]
fn identity_header_extracts_rfc8224_fields_and_encodes_canonically() {
    let identity =
        Identity::parse(b"abc123+/=;info=<https://example.com/cert.pem>;alg=ES256;ppt=shaken;x=1")
            .unwrap();
    assert_eq!(
        identity.signed_identity_digest.as_deref(),
        Some(b"abc123+/=".as_slice())
    );
    assert_eq!(
        identity.info.as_deref(),
        Some(b"https://example.com/cert.pem".as_slice())
    );
    assert_eq!(identity.alg.as_deref(), Some(b"ES256".as_slice()));
    assert_eq!(identity.ppt.as_deref(), Some(b"shaken".as_slice()));
    assert_eq!(identity.params, vec![b"x=1".to_vec()]);
    assert_eq!(
        identity.encode(),
        b"abc123+/=;info=<https://example.com/cert.pem>;alg=ES256;ppt=shaken;x=1"
    );

    let mixed_case = Identity::parse(
        b"abc;Info=<https://example.com/cert.pem?a=1;b=2>;ALG=ES256;PPT=shaken;x=1",
    )
    .unwrap();
    assert_eq!(
        mixed_case.info.as_deref(),
        Some(b"https://example.com/cert.pem?a=1;b=2".as_slice())
    );
    assert_eq!(mixed_case.alg.as_deref(), Some(b"ES256".as_slice()));
    assert_eq!(mixed_case.ppt.as_deref(), Some(b"shaken".as_slice()));
    assert_eq!(mixed_case.params, vec![b"x=1".to_vec()]);
    assert_eq!(
        mixed_case.encode(),
        b"abc;info=<https://example.com/cert.pem?a=1;b=2>;alg=ES256;ppt=shaken;x=1"
    );

    let reordered =
        Identity::parse(b"abc;ppt=shaken;ALG=ES256;Info=<https://example.com/cert.pem>;x=1")
            .unwrap();
    assert_eq!(reordered.alg.as_deref(), Some(b"ES256".as_slice()));
    assert_eq!(
        reordered.info.as_deref(),
        Some(b"https://example.com/cert.pem".as_slice())
    );
    assert_eq!(reordered.params, vec![b"x=1".to_vec()]);
    assert_eq!(
        reordered.encode(),
        b"abc;info=<https://example.com/cert.pem>;alg=ES256;ppt=shaken;x=1"
    );

    let mut edited = reordered.clone();
    edited.alg = Some(b"EdDSA".to_vec());
    assert_eq!(
        edited.encode(),
        b"abc;info=<https://example.com/cert.pem>;alg=EdDSA;ppt=shaken;x=1"
    );
    edited.info = None;
    edited.alg = None;
    assert_eq!(edited.encode(), b"abc;ppt=shaken;x=1");

    let without_ppt =
        Identity::parse(b"abc;info=<https://example.com/cert.pem>;alg=ES256;x=1").unwrap();
    assert_eq!(without_ppt.params, vec![b"x=1".to_vec()]);
    assert_eq!(
        without_ppt.encode(),
        b"abc;info=<https://example.com/cert.pem>;alg=ES256;x=1"
    );

    let malformed_before_ppt =
        Identity::parse(br#"abc;info="https://example.com/cert.pem";ppt=shaken"#).unwrap();
    assert_eq!(malformed_before_ppt.info, None);
    assert_eq!(
        malformed_before_ppt.encode(),
        br#"abc;ppt=shaken;info="https://example.com/cert.pem""#
    );

    let malformed_info =
        Identity::parse(br#"abc;ppt=shaken;info="https://example.com/cert.pem";x=1"#).unwrap();
    assert_eq!(malformed_info.info, None);
    assert_eq!(
        malformed_info.params,
        vec![
            br#"info="https://example.com/cert.pem""#.to_vec(),
            b"x=1".to_vec(),
        ]
    );
    assert_eq!(
        malformed_info.encode(),
        br#"abc;ppt=shaken;info="https://example.com/cert.pem";x=1"#
    );

    let header = SipHeader::parse(
        b"Identity",
        b"abc123+/=;info=<https://example.com/cert.pem>;alg=ES256",
    )
    .unwrap();
    assert!(matches!(header.value, SipHeaderValue::Identity(_)));
    assert!(SipHeader::parse(b"identity", b"abc;alg=ES256").is_ok());
}

#[test]
fn security_compare_matches_upstream_multi_mechanism_vectors() {
    let server = SecurityMechanism::parse_list(br#"Digest"#).unwrap();
    let verify =
        SecurityMechanism::parse_list(br#"Digest;d-ver="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#)
            .unwrap();
    let (matches, d_ver) = sip_security_verify_compare(&server, &verify);
    assert!(matches);
    assert_eq!(
        d_ver.as_deref(),
        Some(br#""aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#.as_slice())
    );

    let server = SecurityMechanism::parse_list(
        br#"TLS;q=1,Digest;q=0.1;d-alg=MD5;d-qop="auth,auth-int",Digest;d-alg=AKA-MD5;q=0.9"#,
    )
    .unwrap();
    let verify = SecurityMechanism::parse_list(
        br#"TLS;q=1,Digest ; q = 0.1;d-ver="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";d-alg = MD5 ; d-qop = "auth,auth-int",Digest ; d-alg=AKA-MD5;q=0.9"#,
    )
    .unwrap();
    let (matches, d_ver) = sip_security_verify_compare(&server, &verify);
    assert!(matches);
    assert_eq!(
        d_ver.as_deref(),
        Some(br#""aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#.as_slice())
    );
    assert!(!sip_security_verify_compare(&server[1..], &verify).0);
    assert!(!sip_security_verify_compare(&server, &verify[1..]).0);
    assert!(sip_security_verify_compare(&server[1..], &verify[1..]).0);
    let (matches, d_ver) = sip_security_verify_compare(&server[2..], &verify[2..]);
    assert!(matches);
    assert_eq!(d_ver, None);
}

#[test]
fn method_version_and_start_line_edge_vectors() {
    assert_eq!(
        SipVersion::parse(b"protocol /  version  ")
            .unwrap()
            .as_str(),
        "protocol/version"
    );

    for (input, expected) in [
        (&b"SIP/ 2.0  /  udp"[..], "SIP/2.0/UDP"),
        (b"SIP / 2.0  /  tcp", "SIP/2.0/TCP"),
        (b"SIP / 2.0  /  tls", "SIP/2.0/TLS"),
        (b"SIP / 2.0  /  scTp", "SIP/2.0/SCTP"),
        (b"SIP/2.0/TLS-UDP", "SIP/2.0/TLS-UDP"),
        (b"SIP/2.0/TLS-SCTP", "SIP/2.0/TLS-SCTP"),
    ] {
        let vias = Via::parse_list([input, b" host"].concat().as_slice()).unwrap();
        assert_eq!(vias[0].protocol, expected.as_bytes());
    }

    let request = RequestLine::parse(b"invite sip:joe@example.com SIP/2.0").unwrap();
    assert_eq!(request.method, SipMethod::Extension("invite".into()));
    assert_ne!(request.method, SipMethod::Invite);
    assert!(StatusLine::parse(b"SIP/2.0 200").unwrap().reason.is_empty());
    assert!(StatusLine::parse(b"SIP2.0 200 OK").is_err());
}

#[test]
fn name_addr_upstream_edge_vectors() {
    assert!(NameAddr::parse(b"tester <>;tag=fasjfuios").is_err());
    let addr = NameAddr::parse(b"sip:joe@bar (foo)").unwrap();
    assert_eq!(addr.comment.as_deref(), Some(b"foo".as_slice()));
    let addr = NameAddr::parse(b"<sip:joe@bar;tag=bar> (joe)").unwrap();
    assert_eq!(addr.comment.as_deref(), Some(b"joe".as_slice()));
    assert!(NameAddr::parse(b"sip:joe@[baa").is_err());

    let quoted = NameAddr::parse(br#""Jaska Jokunen" <sip:jaska@example.com>"#).unwrap();
    assert_eq!(
        quoted.display.as_deref(),
        Some(br#""Jaska Jokunen""#.as_slice())
    );
}
