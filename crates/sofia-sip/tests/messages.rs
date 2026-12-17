use sofia_sip::{
    sip_header_as_string, sip_sanity_check, SipError, SipHeaderValue, SipMessage, SipMethod,
    SipStartLine,
};

fn text(bytes: impl AsRef<[u8]>) -> String {
    String::from_utf8(bytes.as_ref().to_vec()).unwrap()
}

const SUBSCRIBE_MESSAGE: &str = concat!(
    "SUBSCRIBE sip:foo@bar SIP/2.0\r\n",
    "To: Joe User <sip:foo@bar>\r\n",
    "From: \"Bar Owner\" <sip:bar@foo>;tag=foobar\r\n",
    "P-Asserted-Identity: <sip:bar@foo>\r\n",
    "P-Preferred-Identity: <sip:bar-owner@foo>\r\n",
    "Call-ID: 0ha0isndaksdj@10.1.2.3\r\n",
    "CSeq: 8 SUBSCRIBE\r\n",
    "Via: SIP/2.0/UDP 135.180.130.133\r\n",
    "Extension-Header: extended, more\r\n",
    "Reason: Q.850;cause=16;text=\"Terminated\"\r\n",
    "Contact: <sip:bar@pc.foo:5060>\r\n",
    "Date: Thu, 25 Mar 2004 14:49:29 GMT\r\n",
    "Max-Forwards: 80\r\n",
    "Min-Expires: 30\r\n",
    "Retry-After: 48 (this is a comment) ;duration=321\r\n",
    "Route: <sip:proxy.bar;maddr=172.21.40.40>\r\n",
    "Request-Disposition: proxy\r\n",
    "Accept-Contact: *;audio\r\n",
    "Reject-Contact: *;video\r\n",
    "Expires: 1200\r\n",
    "Event: presence;id=1\r\n",
    "In-Reply-To: {0h!a0i\"sndaksdj}@[kjsafi3], {0h!a0i\"snj}@[kjsfi3]\r\n",
    "Organization: Nuoret Banaani-Kotkat y.r.\r\n",
    "Priority: urgent\r\n",
    "Subject: ynk\r\n",
    "Timestamp: 3289129810.798259\r\n",
    "SIP-If-Match: foobar\r\n",
    "Proxy-Requires: prefs\r\n",
    "Supported: vnd.nokia\r\n",
    "User-Agent: Unknown Subscriber (1.0) Tonto (2.0)\r\n",
    "Accept: application/pidf+xml;version=1.0\r\n",
    "Accept-Encoding: gzip\r\n",
    "Accept-Language: en;q=0.2\r\n",
    "RAck: 421413 214214 INVITE\r\n",
    "Referred-By: <sips:bob@biloxi.example.com>\r\n",
    "Replaces: 12345601@atlanta.example.com;from-tag=314159;to-tag=1234567\r\n",
    "Authorization: Digest realm=\"foo\"\r\n",
    "Proxy-Authorization: Digest realm=\"foo\"\r\n",
    "Security-Client: tls\r\n",
    "Security-Verify: tls;q=0.2\r\n",
    "Privacy: none\r\n",
    "Content-Length: 7\r\n",
    "Content-Encoding: gzip, deflate, identity\r\n",
    "Content-Disposition: filter\r\n",
    "Content-Language: fi\r\n",
    "MIME-Version: 1.0\r\n",
    "Min-SE: 123\r\n",
    "Session-Expires: 1200\r\n",
    "Content-Type: text/plain\r\n",
    "Refer-Sub: true\r\n",
    "Suppress-Body-If-Match: humppa\r\n",
    "Suppress-Notify-If-Match: zumppa\r\n",
    "\r\n",
    "Heippa!"
);

#[test]
fn parses_full_featured_subscribe_without_errors() {
    let msg = SipMessage::parse(SUBSCRIBE_MESSAGE).unwrap();
    assert!(msg.errors.is_empty(), "errors: {:?}", msg.errors);
    assert!(sip_sanity_check(&msg));
    assert_eq!(msg.body.as_ref(), b"Heippa!");
    assert!(matches!(msg.start_line, SipStartLine::Request(_)));
    assert_eq!(msg.content_length().unwrap().0, 7);
    assert_eq!(msg.vias().len(), 1);
    assert_eq!(msg.contacts().len(), 1);
    assert_eq!(
        text(msg.header("Reason").unwrap().value.encode()),
        "Q.850;cause=16;text=\"Terminated\""
    );
    assert_eq!(
        text(msg.header("Timestamp").unwrap().value.encode()),
        "3289129810.798259"
    );
    assert_eq!(
        text(msg.header("RAck").unwrap().value.encode()),
        "421413 214214 INVITE"
    );
    assert!(matches!(
        msg.header("Suppress-Body-If-Match").unwrap().value,
        SipHeaderValue::Unknown(_)
    ));
    assert!(matches!(
        msg.header("Proxy-Requires").unwrap().value,
        SipHeaderValue::Unknown(_)
    ));
    assert_eq!(text(msg.encode()), SUBSCRIBE_MESSAGE);
}

#[test]
fn canonical_extension_response_round_trips_byte_exactly() {
    let wire = concat!(
        "SIP/2.0 200 Ok\r\n",
        "To: Joe User <sip:foo@bar>;tag=deadbeef\r\n",
        "From: sip:bar@foo;tag=foobar\r\n",
        "Call-ID: {0h!a0i\"sndaksdj}@[kjsafi3]\r\n",
        "CSeq: 8912734 SUBSCRIBE\r\n",
        "Via: SIP/2.0/UDP 135.180.130.133\r\n",
        "Extension-Header: extended, more\r\n",
        "Reason: SIP;cause=400;text=\"Bad Message\"\r\n",
        "Contact: <sip:bar@pc.foo:5060>;audio\r\n",
        "Date: Thu, 25 Mar 2004 14:49:29 GMT\r\n",
        "Max-Forwards: 80\r\n",
        "Min-Expires: 30\r\n",
        "Expires: Thu, 25 Mar 2004 15:49:29 GMT\r\n",
        "Retry-After: 48;duration=321\r\n",
        "Record-Route: <sip:record-route@proxy.bar;maddr=172.21.40.40>\r\n",
        "Event: presence;id=1\r\n",
        "Allow-Events: presence, presence.winfo\r\n",
        "Subscription-State: active;expires=1800\r\n",
        "Call-Info: <http://www.bar.com/xcap/joe/>;purpose=xcap\r\n",
        "Error-Info: <http://www.bar.com/xcap/joe/errors>;param=xcap\r\n",
        "Server: None\r\n",
        "Timestamp: 3289129810.798259 0.084054\r\n",
        "SIP-ETag: foobar\r\n",
        "SIP-If-Match: foobar\r\n",
        "Requires: vnd.nokia\r\n",
        "Unsupported: vnd.nokia.pic\r\n",
        "Accept-Disposition: filter\r\n",
        "Warning: 399 presence.bar:5060 \"Unimplemented filter\"\r\n",
        "RSeq: 421414\r\n",
        "Refer-To: <sip:hsdf@cdwf.xcfw.com?Subject=test&Organization=Bar>\r\n",
        "Alert-Info: <http://alert.example.org/test.mp3>\r\n",
        "Reply-To: Bob <sip:bob@example.com>\r\n",
        "WWW-Authenticate: Digest realm=\"foo\"\r\n",
        "Proxy-Authenticate: Digest realm=\"foo\"\r\n",
        "Security-Server: tls;q=0.2\r\n",
        "Session-Expires: 1200;refresher=uac\r\n",
        "Content-Length: 7\r\n",
        "Content-Type: text/plain;charset=iso8859-1\r\n",
        "\r\n",
        "Heippa!"
    );
    let msg = SipMessage::parse(wire).unwrap();
    assert!(msg.errors.is_empty(), "errors: {:?}", msg.errors);
    assert_eq!(text(msg.encode()), wire);
    assert!(matches!(
        msg.header("Accept-Disposition").unwrap().value,
        SipHeaderValue::Unknown(_)
    ));
    assert!(matches!(
        msg.header("Requires").unwrap().value,
        SipHeaderValue::Unknown(_)
    ));
}

#[test]
fn simple_request_round_trips_byte_exactly() {
    let wire = concat!(
        "INVITE sip:bob@example.com SIP/2.0\r\n",
        "Via: SIP/2.0/UDP client.example.com:5060;branch=z9hG4bK776asdhds\r\n",
        "Max-Forwards: 70\r\n",
        "To: Bob <sip:bob@example.com>\r\n",
        "From: Alice <sip:alice@example.com>;tag=1928301774\r\n",
        "Call-ID: a84b4c76e66710@client.example.com\r\n",
        "CSeq: 314159 INVITE\r\n",
        "Contact: <sip:alice@client.example.com>\r\n",
        "Content-Type: application/sdp\r\n",
        "Content-Length: 4\r\n",
        "\r\n",
        "v=0\r",
    );
    let msg = SipMessage::parse(wire).unwrap();
    assert!(msg.errors.is_empty(), "errors: {:?}", msg.errors);
    assert_eq!(text(msg.encode()), wire);
    assert!(sip_sanity_check(&msg));
}

#[test]
fn folded_headers_and_compact_forms_parse_and_encode() {
    let wire = concat!(
        "INVITE sip:vivekg@chair.dnrc.bell-labs.com SIP/2.0\r\n",
        "t: sip:vivekg@chair.dnrc.bell-labs.com ;    tag    = 1a1b1f1H33n\r\n",
        "f: \"J Rosenberg \\\"\" <sip:jdrosen@lucent.com>\r\n",
        " ; tag = 98asjd8\r\n",
        "i: 0ha0isndaksdj@10.1.1.1\r\n",
        "CSeq: 8 INVITE\r\n",
        "v: SIP  / 2.0  / TCP     12.3.4.5   ;\r\n",
        "  branch  =   9ikj8  ,\r\n",
        "  SIP  /    2.0   / UDP  1.2.3.4   ; hidden\r\n",
        "m: \"Quoted string \\\"\\\"\" <sip:jdrosen@bell-labs.com> ; newparam = newvalue ;\r\n",
        "  secondparam = secondvalue  ; q = 0.33\r\n",
        "  (((nested comments) and (more)))   ,\r\n",
        " tel:4443322\r\n",
        "Content-Length: 0\r\n",
        "\r\n",
    );
    let msg = SipMessage::parse(wire).unwrap();
    assert!(msg.errors.is_empty(), "errors: {:?}", msg.errors);
    assert_eq!(msg.vias().len(), 2);
    assert_eq!(msg.vias()[0].branch.as_deref(), Some(b"9ikj8".as_slice()));
    assert_eq!(msg.contacts().len(), 2);
    assert_eq!(msg.contacts()[0].q.as_deref(), Some(b"0.33".as_slice()));
    assert_eq!(
        msg.contacts()[0].comment.as_deref(),
        Some(b"((nested comments) and (more))".as_slice())
    );
    let encoded = text(msg.encode());
    assert!(
        encoded.contains("To: sip:vivekg@chair.dnrc.bell-labs.com;tag=1a1b1f1H33n\r\n"),
        "{encoded}"
    );
    assert!(
        encoded.contains("Via: SIP/2.0/TCP 12.3.4.5;branch=9ikj8, SIP/2.0/UDP 1.2.3.4;hidden\r\n"),
        "{encoded}"
    );
}

#[test]
fn compact_encoding_compacts_known_names() {
    let wire = concat!(
        "SIP/2.0 200 Ok\r\n",
        "Via: SIP/2.0/UDP 135.180.130.133\r\n",
        "Via: SIP/2.0/UDP 135.180.130.130:5060\r\n",
        "To: Joe User <sip:foo@bar>;tag=deadbeef\r\n",
        "From: sip:bar@foo;tag=foobar\r\n",
        "Call-ID: {0h!a0i\"sndaksdj}@[kjsafi3]\r\n",
        "CSeq: 8912734 SUBSCRIBE\r\n",
        "Record-Route: <sip:135.180.130.133;lr>\r\n",
        "Record-Route: <sip:135.180.130.130;lr>\r\n",
        "Authentication-Info: nextnonce=\"abc\", qop=auth\r\n",
        "Warning: 399 host:5060 \"Ok\", 399 [::1]:39999 \"foo\\\" bar\"\r\n",
        "Referred-By: John Doe <sip:joe@example.edu>\r\n",
        "Retry-After: 12 (soon) ;duration=5\r\n",
        "Content-Length: 0\r\n",
        "\r\n",
    );
    let msg = SipMessage::parse(wire).unwrap();
    let compact = text(msg.encode_compact());
    assert!(
        compact.contains("t:Joe User<sip:foo@bar>;tag=deadbeef\r\n"),
        "{compact}"
    );
    assert!(
        compact.contains("f:sip:bar@foo;tag=foobar\r\n"),
        "{compact}"
    );
    assert!(
        compact.contains("i:{0h!a0i\"sndaksdj}@[kjsafi3]\r\n"),
        "{compact}"
    );
    assert!(
        compact.contains("v:SIP/2.0/UDP 135.180.130.133,SIP/2.0/UDP 135.180.130.130:5060\r\n"),
        "{compact}"
    );
    assert!(
        compact.contains("Record-Route:<sip:135.180.130.133;lr>,<sip:135.180.130.130;lr>\r\n"),
        "{compact}"
    );
    assert!(compact.contains("CSeq:8912734 SUBSCRIBE\r\n"), "{compact}");
    assert!(compact.contains("l:0\r\n"), "{compact}");
    assert!(
        compact.contains("Authentication-Info:nextnonce=\"abc\",qop=auth\r\n"),
        "{compact}"
    );
    assert!(
        compact.contains(concat!(
            "Warning:399 host:5060 \"Ok\",399 [::1]:39999 \"foo\\\" bar\"",
            "\r\n"
        )),
        "{compact}"
    );
    assert!(
        compact.contains("b:John Doe<sip:joe@example.edu>\r\n"),
        "{compact}"
    );
    assert!(
        compact.contains("Retry-After:12(soon);duration=5\r\n"),
        "{compact}"
    );

    let wire = concat!(
        "SIP/2.0 401 Unauthorized\r\n",
        "WWW-Authenticate: Digest realm=\"one\"\r\n",
        "WWW-Authenticate: Digest realm=\"two\"\r\n",
        "Content-Length: 0\r\n",
        "\r\n",
    );
    let msg = SipMessage::parse(wire).unwrap();
    let compact = text(msg.encode_compact());
    assert!(
        compact.contains(
            "WWW-Authenticate:Digest realm=\"one\"\r\nWWW-Authenticate:Digest realm=\"two\"\r\n"
        ),
        "{compact}"
    );
    assert!(!compact.contains("one\",Digest"), "{compact}");

    let mut msg = msg;
    for header in &mut msg.headers {
        header.name = std::borrow::Cow::Owned(header.name.to_ascii_lowercase());
    }
    let compact = text(msg.encode_compact());
    assert!(!compact.contains("one\",Digest"), "{compact}");
}

#[test]
fn malformed_typed_headers_are_lenient_or_strict() {
    let wire = concat!(
        "INVITE sip:bob@example.com SIP/2.0\r\n",
        "Via: SIP/2.0/UDP\r\n",
        "To: sip:bob@example.com\r\n",
        "From: sip:alice@example.com\r\n",
        "Call-ID: one\r\n",
        "CSeq: 1 INVITE\r\n",
        "Max-Forwards: no\r\n",
        "Content-Length: 0\r\n",
        "\r\n",
    );
    let msg = SipMessage::parse(wire).unwrap();
    assert_eq!(msg.errors.len(), 2, "errors: {:?}", msg.errors);
    assert!(matches!(
        msg.header("Via").unwrap().value,
        SipHeaderValue::Unknown(_)
    ));
    assert!(SipMessage::parse_strict(wire).is_err());
    assert!(!sip_sanity_check(&msg));
}

#[test]
fn builders_and_header_mutation_work() {
    let mut msg = SipMessage::request_str(SipMethod::Invite, "sip:bob@example.com").unwrap();
    msg.add_token_list_header("Supported", vec![b"100rel".to_vec(), b"timer".to_vec()]);
    msg.set_body(b"hello".as_slice());
    msg.prepare();
    assert_eq!(msg.content_length().unwrap().0, 5);
    assert!(text(msg.encode()).ends_with("Content-Length: 5\r\n\r\nhello"));
    assert_eq!(msg.allow_items(), Vec::<&[u8]>::new());
    assert!(sip_header_as_string(msg.header("Supported").unwrap()).starts_with("100rel"));

    let response = SipMessage::response(200, None);
    assert_eq!(text(response.start_line.encode()), "SIP/2.0 200 OK");
}

#[test]
fn eof_header_tolerance_does_not_create_a_body() {
    for ending in ["", "\r\n"] {
        let wire = format!("INVITE sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/UDP host{ending}");
        let msg = SipMessage::parse(wire).unwrap();
        assert!(msg.body.is_empty(), "ending {ending:?}: {:?}", msg.body);
    }
}

#[test]
fn valid_extension_method_tokens_pass_message_framing() {
    for method in ["FOO+BAR", "FOO`BAR", "FOO%BAR", "FOO$BAR"] {
        let wire = format!("{method} sip:bob@example.com SIP/2.0\r\nContent-Length: 0\r\n\r\n");
        let msg = SipMessage::parse(&wire).unwrap();
        assert_eq!(
            msg.request_line().unwrap().method,
            SipMethod::Extension(method.into())
        );
        assert_eq!(
            text(msg.start_line.encode()),
            format!("{method} sip:bob@example.com SIP/2.0")
        );
    }

    let eof = "FOO+BAR sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/UDP host\r\n";
    assert_eq!(
        SipMessage::parse(eof)
            .unwrap()
            .request_line()
            .unwrap()
            .method,
        SipMethod::Extension("FOO+BAR".into())
    );

    let invalid = "FOO{BAR sip:bob@example.com SIP/2.0\r\nContent-Length: 0\r\n\r\n";
    assert!(SipMessage::parse(invalid).is_err());
}

#[test]
fn duplicate_singleton_detection_covers_case_and_compact_forms() {
    let wire = concat!(
        "INVITE sip:bob@example.com SIP/2.0\r\n",
        "Via: SIP/2.0/UDP host\r\n",
        "To: sip:bob@example.com\r\n",
        "FROM: sip:alice@example.com\r\n",
        "f: sip:carol@example.com\r\n",
        "Call-ID: one\r\n",
        "CSeq: 1 INVITE\r\n",
        "Content-Length: 0\r\n",
        "\r\n",
    );
    let msg = SipMessage::parse(wire).unwrap();
    assert!(msg
        .errors
        .iter()
        .any(|error| matches!(error.error, SipError::DuplicateHeader { .. })));
}
