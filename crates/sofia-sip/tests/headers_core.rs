use sofia_sip::addr::{Contact, NameAddr, Via};
use sofia_sip::core::{
    AuthInfo, CSeq, CallId, Date, Expires, InfoUri, MaxForwards, MinExpires, Priority, RetryAfter,
    TextValue, Timestamp, TokenList,
};
use sofia_sip::ext::{
    CallerPrefsValue, EntityTag, Event, MinSE, Privacy, RAck, RSeq, ReasonValue, ReferSub, ReferTo,
    ReferredBy, RemotePartyIdValue, Replaces, SecurityMechanism, SessionExpires, SubscriptionState,
};
use sofia_sip::headers::SipHeader;
use sofia_sip::{SipMethod, SipVersion};

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap()
}

#[test]
fn method_and_version_match_upstream() {
    assert_eq!(SipMethod::parse("INVITE").unwrap(), SipMethod::Invite);
    assert_eq!(
        SipMethod::parse("invite").unwrap(),
        SipMethod::Extension("invite".into())
    );
    assert!(SipMethod::parse("").is_err());
    assert_eq!(
        SipVersion::parse(b"protocol /  version  ").unwrap(),
        SipVersion::Extension("protocol/version".into())
    );
    assert_eq!(SipVersion::parse(b"sip /  2.0").unwrap(), SipVersion::Sip20);
    assert!(SipVersion::parse(b"SIP/").is_err());
}

#[test]
fn name_addr_round_trip_and_comments() {
    let input = b"Raaka Arska <tel:+358501970>;param=1;humppa (test) ";
    let addr = NameAddr::parse(input).unwrap();
    assert_eq!(addr.display.as_deref(), Some(b"Raaka Arska".as_slice()));
    assert_eq!(addr.comment.as_deref(), Some(b"test".as_slice()));
    assert_eq!(
        text(addr.encode()),
        "Raaka Arska <tel:+358501970>;param=1;humppa (test)"
    );

    let addr = NameAddr::parse(b"tel:+358501970;param=1;humppa (test) ").unwrap();
    assert!(addr.display.is_none());
    assert_eq!(text(addr.encode()), "tel:+358501970;param=1;humppa (test)");
}

#[test]
fn address_angle_bracket_rules() {
    let addr = sofia_sip::Addr::parse(b"sip:bar@foo;tag=foobar").unwrap();
    assert_eq!(text(addr.encode()), "sip:bar@foo;tag=foobar");
    assert_eq!(addr.tag.as_deref(), Some(b"foobar".as_slice()));

    let addr = sofia_sip::Addr::parse(b"<sip:bar@foo>;tag=foobar").unwrap();
    assert_eq!(addr.display.as_deref(), Some(b"".as_slice()));
    assert_eq!(text(addr.encode()), "<sip:bar@foo>;tag=foobar");

    let addr = sofia_sip::Addr::parse(b"Joe User <sip:foo@bar>").unwrap();
    assert_eq!(text(addr.encode()), "Joe User <sip:foo@bar>");
}

#[test]
fn contact_list_and_ipv6() {
    let contacts = Contact::parse_list(
        br#"Joe Bob Briggs <urn:ipaddr:122.1.2.3> ; bar="foo baa", <sip:kuik@foo.invalid>, sip:barf"#,
    )
    .unwrap();
    assert_eq!(contacts.len(), 3);
    assert_eq!(
        contacts[0].display.as_deref(),
        Some(b"Joe Bob Briggs".as_slice())
    );
    assert_eq!(contacts[1].display.as_deref(), Some(b"".as_slice()));
    assert!(contacts[2].display.is_none());

    let contacts = Contact::parse_list(
        b"<sip:[2001:db8::1]:5061;transport=tcp>;q=0.5;expires=30;+sip.instance=\"<urn:uuid:abc>\"",
    )
    .unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].q.as_deref(), Some(b"0.5".as_slice()));
    assert_eq!(contacts[0].expires.as_deref(), Some(b"30".as_slice()));

    assert!(Contact::parse_list(b",,").is_err());
    assert!(Contact::parse_list(b"*").unwrap()[0].is_wildcard());
}

#[test]
fn via_parsing_canonicalizes_transport_and_shortcuts() {
    let vias = Via::parse_list(
        b"SIP/2.0/TCP 135.180.130.131;branch=deadbeef.barf;ttl=3;hidden,,sip / 2.0 / udp [aa:bb::1]:5061;received=[defa::12];rport=5090;comp=sigcomp;sigcomp-id=urn:abc",
    )
    .unwrap();
    assert_eq!(vias.len(), 2);
    assert_eq!(vias[0].protocol, b"SIP/2.0/TCP");
    assert_eq!(vias[0].branch.as_deref(), Some(b"deadbeef.barf".as_slice()));
    assert_eq!(vias[0].ttl.as_deref(), Some(b"3".as_slice()));
    assert_eq!(vias[1].protocol, b"SIP/2.0/UDP");
    assert_eq!(vias[1].host, b"[aa:bb::1]");
    assert_eq!(vias[1].port.as_deref(), Some(b"5061".as_slice()));
    assert_eq!(vias[1].rport.as_deref(), Some(b"5090".as_slice()));
    assert_eq!(vias[1].sigcomp_id.as_deref(), Some(b"urn:abc".as_slice()));
    assert_eq!(text(vias[1].encode()), "SIP/2.0/UDP [aa:bb::1]:5061;received=[defa::12];rport=5090;comp=sigcomp;sigcomp-id=urn:abc");
}

#[test]
fn core_scalar_headers() {
    let id = CallId::parse(br#"{0h!a0i"sndaksdj}@[kjsafi3]"#).unwrap();
    assert_eq!(text(id.encode()), r#"{0h!a0i"sndaksdj}@[kjsafi3]"#);

    let cseq = CSeq::parse(b"8 INVITE").unwrap();
    assert_eq!(cseq.sequence, 8);
    assert_eq!(cseq.method, SipMethod::Invite);
    assert!(CSeq::parse(b"21874624876976 INVITE").is_err());
    assert!(CSeq::parse(b"218746INVITE").is_err());

    assert_eq!(MaxForwards::parse(b"70").unwrap().0, 70);
    assert_eq!(MinExpires::parse(b"150").unwrap().0, 150);
    assert_eq!(Priority::parse(b"urgent").unwrap().0, b"urgent");
    assert!(Priority::parse(b"urgent extra").is_err());
}

#[test]
fn date_expires_retry_after_timestamp() {
    let date = Date::parse(b"Thu, 25 Mar 2004 14:49:29 GMT").unwrap();
    assert_eq!(text(date.encode()), "Thu, 25 Mar 2004 14:49:29 GMT");

    let expires = Expires::parse(b"1200").unwrap();
    assert_eq!(expires.delta, 1200);
    assert_eq!(expires.date, 0);
    let expires = Expires::parse(b"Thu, 25 Mar 2004 15:49:29 GMT").unwrap();
    assert_ne!(expires.date, 0);
    assert_eq!(text(expires.encode()), "Thu, 25 Mar 2004 15:49:29 GMT");

    let retry = RetryAfter::parse(b"1800(foo); duration = 3600").unwrap();
    assert_eq!(retry.delta, 1800);
    assert_eq!(retry.comment.as_deref(), Some(b"foo".as_slice()));
    assert_eq!(retry.duration.as_deref(), Some(b"3600".as_slice()));
    assert_eq!(text(retry.encode()), "1800 (foo) ;duration=3600");

    assert!(Timestamp::parse(b"+1").is_err());
    assert!(Timestamp::parse(b"1.0e6 13.0").is_err());
    assert!(Timestamp::parse(b"1.0 .001").is_ok());
    assert!(Timestamp::parse(b".0001 13.0").is_err());
    let ts = Timestamp::parse(b"10.010 0.000100").unwrap();
    assert_eq!(ts.stamp, b"10.010");
    assert_eq!(ts.delay.as_deref(), Some(b"0.000100".as_slice()));
}

#[test]
fn token_lists_info_authinfo_and_text() {
    let list = TokenList::parse(b"foo, bar, baz").unwrap();
    assert_eq!(
        list.items,
        vec![b"foo".to_vec(), b"bar".to_vec(), b"baz".to_vec()]
    );
    assert_eq!(text(list.encode()), "foo, bar, baz");
    assert!(TokenList::parse(b"").unwrap().items.is_empty());

    let info = InfoUri::parse_list(b"<http://www.bar.com/xcap/joe/>;purpose=xcap").unwrap();
    assert_eq!(info[0].purpose.as_deref(), Some(b"xcap".as_slice()));
    assert_eq!(
        text(InfoUri::encode_list(&info)),
        "<http://www.bar.com/xcap/joe/>;purpose=xcap"
    );

    let authinfo = AuthInfo::parse(br#"nextnonce="abc",qop=auth,rspauth="00""#).unwrap();
    assert_eq!(authinfo.items.len(), 3);

    let text_value = TextValue::parse(b"  Nuoret Banaani-Kotkat y.r.  ").unwrap();
    assert_eq!(text_value.as_str().unwrap(), "Nuoret Banaani-Kotkat y.r.");
}

#[test]
fn prack_event_subscription_and_reason() {
    let rack = RAck::parse(b"4\r\n\t5\r\n\tEXTRA").unwrap();
    assert_eq!((rack.response, rack.cseq), (4, 5));
    assert_eq!(rack.method, SipMethod::Extension("EXTRA".into()));
    assert_eq!(text(rack.encode()), "4 5 EXTRA");
    assert_eq!(RSeq::parse(b"  6  ").unwrap().0, 6);

    let event = Event::parse(b"presence;id=1").unwrap();
    assert_eq!(event.event_type, b"presence");
    assert_eq!(event.id.as_deref(), Some(b"1".as_slice()));

    let state = SubscriptionState::parse(b"terminated ; reason=timeout;retry-after=10").unwrap();
    assert_eq!(state.substate, b"terminated");
    assert_eq!(state.reason.as_deref(), Some(b"timeout".as_slice()));
    assert_eq!(state.retry_after.as_deref(), Some(b"10".as_slice()));

    let reasons = ReasonValue::parse_list(
        br#"SIP ;cause=200 ;text="Call completed elsewhere" ,, Q.850 ;cause=16 ;text="Terminated""#,
    )
    .unwrap();
    assert_eq!(reasons.len(), 2);
    assert_eq!(reasons[0].cause.as_deref(), Some(b"200".as_slice()));
    assert_eq!(reasons[1].protocol, b"Q.850");
    assert!(ReasonValue::parse_list(b",").is_err());
    assert!(ReasonValue::parse_list(br#"SIP;cause=200;;text="Ok""#).is_err());
    assert!(ReasonValue::parse_list(br#"SIP ;cause=200;text="Ok";"#).is_err());
}

#[test]
fn refer_session_security_privacy_and_identity_headers() {
    let refer = ReferTo::parse(
        b"sip:2000@10.3.3.104?Replaces=7d84c014-321368da-efa90f41%4010.3.3.8%3Bto-tag%3Dx%3Bfrom-tag%3Dy\r\n",
    )
    .unwrap();
    assert_eq!(refer.display.as_deref(), Some(b"".as_slice()));
    assert!(refer
        .url
        .headers
        .as_deref()
        .unwrap()
        .starts_with("Replaces="));
    assert!(text(refer.encode()).starts_with("<sip:2000@10.3.3.104?Replaces="));

    let referred = ReferredBy::parse(br#"John Doe <sip:joe@example.edu>;cid="foo@bar""#).unwrap();
    assert_eq!(referred.display.as_deref(), Some(b"John Doe".as_slice()));
    assert_eq!(referred.cid.as_deref(), Some(br#""foo@bar""#.as_slice()));

    let replaces =
        Replaces::parse(b"abc@example.com;to-tag=foo;from-tag=bar;early-only = yes-please   ")
            .unwrap();
    assert_eq!(replaces.to_tag.as_deref(), Some(b"foo".as_slice()));
    assert!(replaces.early_only);

    assert!(ReferSub::parse(b"true").unwrap().enabled());
    assert!(ReferSub::parse(b"maybe").is_err());

    let session = SessionExpires::parse(b"1800 ; refresher = uas").unwrap();
    assert_eq!(session.delta, 1800);
    assert_eq!(session.refresher.as_deref(), Some(b"uas".as_slice()));
    assert_eq!(text(session.encode()), "1800;refresher=uas");
    let minse = MinSE::parse(b"1999 ; foo = bar").unwrap();
    assert_eq!(minse.delta, 1999);

    let security = SecurityMechanism::parse_list(
        br#"digest;q=0.1;d-alg=SHA1;d-qop=auth;d-ver="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",ipsec-3gpp"#,
    )
    .unwrap();
    assert_eq!(security.len(), 2);
    assert_eq!(security[0].d_alg.as_deref(), Some(b"SHA1".as_slice()));
    assert_eq!(
        security[0].d_ver.as_deref(),
        Some(br#""aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#.as_slice())
    );

    assert_eq!(Privacy::parse(b"header;media").unwrap().values.len(), 2);
    assert_eq!(Privacy::parse(b";header,media").unwrap().values.len(), 2);
    assert!(Privacy::parse(b"none explicit").is_err());

    let rpid = RemotePartyIdValue::parse_list(
        br#""Jaska Jokunen" <sip:jaska.jokunen@example.com>;screen=yes;party=called;id-type=user;privacy="name,uri-network""#,
    )
    .unwrap();
    assert_eq!(rpid.len(), 1);
    assert_eq!(rpid[0].party.as_deref(), Some(b"called".as_slice()));
    assert_eq!(
        text(RemotePartyIdValue::encode_list(&rpid)),
        br#""Jaska Jokunen" <sip:jaska.jokunen@example.com>;screen=yes;party=called;id-type=user;privacy="name,uri-network""#
            .iter()
            .map(|b| *b as char)
            .collect::<String>()
    );

    let prefs =
        CallerPrefsValue::parse_list(br#"*;type="<video/H263>";video, *;audio;require;q=0.8"#)
            .unwrap();
    assert_eq!(prefs.len(), 2);
    assert!(prefs[1].require);
    assert_eq!(prefs[1].q.as_deref(), Some(b"0.8".as_slice()));

    assert_eq!(EntityTag::parse(b"foobar").unwrap().0, b"foobar");
}

#[test]
fn compact_names_and_header_dispatch() {
    for compact in [b"v".as_slice(), b"V".as_slice()] {
        let header = SipHeader::parse(compact, b"SIP/2.0/UDP example.com;branch=z9hG4bK1").unwrap();
        assert_eq!(header.name, "Via");
        assert!(matches!(header.value, sofia_sip::SipHeaderValue::Via(_)));
        assert_eq!(
            text(header.encode()),
            "Via: SIP/2.0/UDP example.com;branch=z9hG4bK1"
        );
    }

    let unknown = SipHeader::parse(b"X-Test", b" a, b ").unwrap();
    assert_eq!(unknown.name, "X-Test");
    assert_eq!(text(unknown.encode()), "X-Test: a, b");
}
