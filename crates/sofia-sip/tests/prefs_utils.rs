use sofia_sip::addr::{Contact, Via};
use sofia_sip::core::TokenList;
use sofia_sip::core::{Date, Expires};
use sofia_sip::ext::{CallerPrefsValue, SecurityMechanism};
use sofia_sip::feature::{
    sip_has_supported, sip_has_unsupported, sip_has_unsupported2, sip_is_allowed,
};
use sofia_sip::prefs::{
    sip_contact_accept, sip_contact_immunize, sip_contact_is_immune, sip_contact_reject,
    sip_contact_score, sip_prefs_matching, PrefParseError,
};
use sofia_sip::util::{
    sip_addr_match, sip_aor_strip, sip_branch_is_rfc3261, sip_contact_create_from_via,
    sip_contact_create_from_via_with_transport, sip_contact_expires, sip_contact_string_from_via,
    sip_is_caller_preference, sip_response_terminates_dialog, sip_security_client_select,
    sip_security_verify_compare, sip_transport_has_tls, DialogTermination,
};
use sofia_sip::{Addr, SipMethod};

fn matching(contact: &str, preference: &str) -> Result<bool, PrefParseError> {
    sip_prefs_matching(contact, preference)
}

#[test]
fn feature_negotiation_helpers_match_upstream_vectors() {
    let proxy_require = TokenList::parse(b"foo, bar, baz, dig, dug").unwrap();
    let require = TokenList::parse(b"dig, dug").unwrap();
    let supported = TokenList::parse(b"foo, baz, dug").unwrap();

    let unsupported = sip_has_unsupported(Some(&supported), Some(&proxy_require)).unwrap();
    assert_eq!(unsupported.items, vec![b"bar".to_vec(), b"dig".to_vec()]);
    let unsupported = sip_has_unsupported2(Some(&supported), Some(&require), Some(&require));
    assert_eq!(unsupported, None);

    assert!(sip_has_supported(std::iter::once(&supported), Some(b"foo")));
    assert!(sip_has_supported(std::iter::once(&supported), Some(b"baz")));
    assert!(sip_has_supported(std::iter::once(&supported), Some(b"dug")));
    assert!(!sip_has_supported(
        std::iter::once(&supported),
        Some(b"dig")
    ));
    assert!(!sip_has_supported(
        std::iter::once(&supported),
        Some(b"dag.2")
    ));
    assert!(sip_has_supported(std::iter::once(&supported), None));
    assert!(sip_has_supported(std::iter::empty(), None));
    assert!(!sip_has_supported(std::iter::empty(), Some(b"foo")));

    let allow = TokenList::parse(b"INVITE, ACK, CANCEL, BYE, OPTIONS, MESSAGE, KUIK").unwrap();
    assert!(sip_is_allowed(Some(&allow), &SipMethod::Invite));
    assert!(!sip_is_allowed(Some(&allow), &SipMethod::Publish));
    assert!(sip_is_allowed(
        Some(&allow),
        &SipMethod::Extension("KUIK".into())
    ));
    assert!(!sip_is_allowed(
        Some(&allow),
        &SipMethod::Extension("kuik".into())
    ));
}

#[test]
fn caller_preference_names_use_upstream_xor() {
    for yes in [
        "audio",
        "automata",
        "class",
        "duplex",
        "data",
        "control",
        "mobility",
        "description",
        "events",
        "priority",
        "methods",
        "schemes",
        "application",
        "video",
        "actor",
        "language",
        "isfocus",
        "type",
        "+",
        "+foo",
        "+res-x=1",
    ] {
        assert!(sip_is_caller_preference(yes), "{yes}");
    }
    for no in [
        "attendant",
        "+actor",
        "msgserver",
        "uri-user",
        "uri-domain",
        "method=\"foo\"",
        "+methods=\"foo\"",
        "",
    ] {
        assert!(!sip_is_caller_preference(no), "{no}");
    }
}

#[test]
fn preference_matching_ported_vectors() {
    assert_eq!(
        matching("\"INVITE,MESSAGE,SUBSCRIBE\"", "\"INVITE\""),
        Ok(true)
    );
    assert_eq!(
        matching("\"INVITE,MESSAGE,SUBSCRIBE\"", "\"BYE\""),
        Ok(false)
    );
    assert_eq!(
        matching("\"INVITE,MESSAGE,SUBSCRIBE\"", "\"invite\""),
        Ok(true)
    );
    assert_eq!(
        matching("\"!INVITE,MESSAGE,SUBSCRIBE\"", "\"foo\""),
        Ok(true)
    );
    assert_eq!(matching("TRUE", ""), Ok(true));
    assert_eq!(matching("", ""), Ok(true));
    assert_eq!(matching("FALSE", ""), Ok(false));
    assert_eq!(matching("FALSE", "FALSE"), Ok(true));
    assert_eq!(matching("\"FALSE\"", "FALSE"), Ok(true));
    assert_eq!(matching("\"TRUE\"", "TRUE"), Ok(true));
    assert_eq!(matching("\"!INVITE\"", "\"INVITE\""), Ok(false));
    assert_eq!(matching("\"!INVITE\"", "\"invite\""), Ok(false));
    assert_eq!(matching("\"!<INVITE>\"", "\"<invite>\""), Ok(true));
    assert_eq!(matching("\"INVITE\"", "\"!INVITE\""), Ok(false));
    assert_eq!(matching("\"!INVITE\"", "\"INVITE,MESSAGE\""), Ok(true));
    assert_eq!(
        matching("\"!INVITE,!MESSAGE\"", "\"INVITE,MESSAGE\""),
        Ok(true)
    );
    assert_eq!(matching("\"!MESSAGE\"", "\"INVITE,MESSAGE\""), Ok(true));
    assert_eq!(matching("\"<foo>,<bar>\"", "\"<FOO>,<BAR>\""), Ok(false));
    assert_eq!(matching("\"<FOO>,<BAR>\"", "\"foo,bar\""), Ok(false));
    assert_eq!(matching("\"#=1\"", "\"#<=2\""), Ok(true));
    assert_eq!(matching("\"#1:2\"", "\"#<=2\""), Ok(true));
    assert_eq!(matching("\"#1:2\"", "\"!#>=1,!#<=2\""), Ok(false));
    assert_eq!(matching("\"#=0,#=1\"", "\"<FOO>,<BAR>\""), Ok(false));
    assert_eq!(
        matching("\"<foo>,#=1\"", "\"<FOO>,<BAR>\""),
        Err(sofia_sip::prefs::PrefParseError)
    );
    assert_eq!(
        matching("\"<FOO>,<BAR>\"", "\"<foo>,#=1\""),
        Err(sofia_sip::prefs::PrefParseError)
    );
    assert_eq!(
        matching("\"<foo>,bar\"", "\"<FOO>,<BAR>\""),
        Err(sofia_sip::prefs::PrefParseError)
    );
    assert_eq!(
        matching("\"<FOO>,<BAR>\"", "\"<foo>,#12:12\""),
        Err(sofia_sip::prefs::PrefParseError)
    );
}

fn contacts(input: &[u8]) -> Vec<Contact> {
    Contact::parse_list(input).unwrap()
}

fn prefs(input: &[u8]) -> Vec<CallerPrefsValue> {
    CallerPrefsValue::parse_list(input).unwrap()
}

#[test]
fn contact_accept_reject_and_immunize_match_upstream() {
    let cs = contacts(
        br#"<sip:1@domain>;video;audio;type="<video/H263>",<sip:2@domain>;video=FALSE;audio;text,<sip:3@domain>;text;audio=FALSE"#,
    );
    let accept = prefs(br#"*;type="<video/H263>";video"#);
    assert_eq!(
        accept[0].params,
        vec![br#"type="<video/H263>""#.to_vec(), b"video".to_vec()]
    );
    let result = sip_contact_accept(&cs[0], &accept[0]);
    assert!(result.accepted);
    assert_eq!((result.matched, result.total), (2, 2));
    assert!(!sip_contact_accept(&cs[1], &accept[0]).accepted);
    let result = sip_contact_accept(&cs[2], &accept[0]);
    assert!(result.accepted);
    assert_eq!((result.matched, result.total), (0, 2));

    let accept = prefs(b"sip:127.0.0.1:5060;video;audio");
    assert_eq!(accept[0].params, vec![b"video".to_vec(), b"audio".to_vec()]);
    assert!(sip_contact_accept(&cs[0], &accept[0]).accepted);
    assert!(!sip_contact_accept(&cs[1], &accept[0]).accepted);
    assert!(!sip_contact_accept(&cs[2], &accept[0]).accepted);

    let typo = prefs(b"*,audio");
    assert_eq!(typo[0].params, vec![b"audio".to_vec()]);
    assert_eq!(typo[0].encode(), b"*;audio");

    for input in [b"*, *;audio".as_slice(), b"*,*;audio".as_slice()] {
        let entries = prefs(input);
        assert_eq!(entries.len(), 2, "{input:?}: {entries:?}");
        assert!(entries[0].params.is_empty());
        assert_eq!(entries[1].params, vec![b"audio".to_vec()]);
    }
    let trailing_comma = prefs(b"*,");
    assert_eq!(trailing_comma.len(), 1);
    assert!(trailing_comma[0].params.is_empty());

    let accept = prefs(b"video = foo ;audio;explicit");
    assert_eq!(accept[0].params[0], b"video=foo");
    let accept = prefs(br#"video = "bar" ;audio;explicit"#);
    assert_eq!(accept[0].params[0], br#"video="bar""#);

    let reject = prefs(br#"*;type="<video/H263>";video=TRUE"#);
    assert!(sip_contact_reject(&cs[0], &reject[0]));
    assert!(!sip_contact_reject(&cs[1], &reject[0]));
    assert!(!sip_contact_reject(&cs[2], &reject[0]));

    for contact in &cs {
        assert!(!sip_contact_is_immune(contact));
        assert!(sip_contact_is_immune(&sip_contact_immunize(contact)));
    }

    let test = contacts(b"<sip:test.domain>;+test;+audio").remove(0);
    let immune = sip_contact_immunize(&test);
    assert_eq!(test.params, vec![b"+test".to_vec(), b"+audio".to_vec()]);
    assert_eq!(immune.params, vec![b"+audio".to_vec()]);
}

#[test]
fn caller_preference_scoring_matches_upstream_examples() {
    let cs = contacts(
        br#"sip:u1@h.example.com;audio;video;methods="INVITE,BYE";q=0.2,sip:u2@h.example.com;audio="FALSE";methods="INVITE";actor="msg-taker";q=0.2,sip:u3@h.example.com;audio;actor="msg-taker";methods="INVITE";video;q=0.3,sip:u4@h.example.com;audio;methods="INVITE,OPTIONS";q=0.2,sip:u5@h.example.com;q=0.5"#,
    );
    let reject = prefs(br#"*;actor="msg-taker";video"#);
    let accept =
        prefs(br#"*;audio;require,*;video;explicit,*;methods="BYE";class="business";q=1.0"#);
    assert_eq!(
        sip_contact_score(&cs[0], &accept, &reject),
        1000 * 5 / 6 + 1
    );
    assert_eq!(sip_contact_score(&cs[1], &accept, &reject), 0);
    assert!(sip_contact_score(&cs[2], &accept, &reject) < 0);
    assert_eq!(sip_contact_score(&cs[3], &accept, &reject), 500);
    assert_eq!(sip_contact_score(&cs[4], &accept, &reject), 1000);
}

#[test]
fn contact_expiration_addr_match_tls_and_aor_strip() {
    let contact = Contact::parse_list(b"<sip:u@h>;expires=120")
        .unwrap()
        .remove(0);
    let expires = Expires::parse(b"60").unwrap();
    assert_eq!(
        sip_contact_expires(Some(&contact), Some(&expires), None, 10, 0),
        120
    );
    let contact = Contact::parse_list(b"<sip:u@h>").unwrap().remove(0);
    assert_eq!(
        sip_contact_expires(Some(&contact), Some(&expires), None, 10, 0),
        60
    );
    let wildcard = Contact::parse_list(b"*").unwrap().remove(0);
    assert_eq!(
        sip_contact_expires(Some(&wildcard), Some(&expires), None, 10, 0),
        0
    );

    let date = Date::parse(b"Thu, 25 Mar 2004 14:49:29 GMT").unwrap();
    let expires = Expires::parse(b"Thu, 25 Mar 2004 15:49:29 GMT").unwrap();
    assert_eq!(
        sip_contact_expires(None, Some(&expires), Some(&date), 10, 0),
        3600
    );

    let mut a = Addr::parse(b"Alice <sip:alice@example.com>;tag=A").unwrap();
    let b = Addr::parse(b"<sip:alice@example.com>;tag=a").unwrap();
    assert!(sip_addr_match(&a, &b));
    a.url.user = Some("bob".into());
    assert!(!sip_addr_match(&a, &b));

    assert!(sip_branch_is_rfc3261(b"z9hG4bKabc"));
    assert!(!sip_branch_is_rfc3261(b"Z9hG4bKabc"));
    assert!(sip_transport_has_tls("SIP/2.0/TLS-SCTP"));
    assert!(sip_transport_has_tls("TLS-UDP"));
    assert!(!sip_transport_has_tls("SIP/2.0/UDP"));

    let mut url =
        sofia_url::Url::parse("sip:test@example.com:5060;transport=udp;lr;foo=bar?Subject=x")
            .unwrap();
    assert!(sip_aor_strip(&mut url));
    assert_eq!(url.port, None);
    assert_eq!(url.headers, None);
    assert_eq!(url.params.as_deref(), Some("foo=bar"));
    assert!(!sip_aor_strip(&mut url));
}

#[test]
fn via_contact_creation_and_security_compare() {
    let via = Via::parse_list(b"SIP/2.0/UDP domain.invalid:5060")
        .unwrap()
        .remove(0);
    assert_eq!(
        sip_contact_string_from_via(&via, None, Some("SIP/2.0/UDP")).unwrap(),
        "<sip:domain.invalid;transport=udp>"
    );
    let via = Via::parse_list(b"SIP/2.0/TLS-SCTP domain.invalid")
        .unwrap()
        .remove(0);
    assert_eq!(
        sip_contact_string_from_via(&via, None, Some("SIP/2.0/TLS-SCTP")).unwrap(),
        "<sips:domain.invalid;transport=tls-sctp>"
    );
    assert!(
        sip_contact_create_from_via_with_transport(&via, None, Some("SIP/2.0/TLS-SCTP")).is_some()
    );
    let udp = Via::parse_list(b"SIP/2.0/UDP domain.invalid:5060")
        .unwrap()
        .remove(0);
    assert_eq!(
        sip_contact_create_from_via(&udp, None)
            .unwrap()
            .url
            .to_string(),
        "sip:domain.invalid"
    );
    assert_eq!(
        sip_contact_create_from_via(&via, None)
            .unwrap()
            .url
            .to_string(),
        "sips:domain.invalid;transport=tls-sctp"
    );

    let ipv6 = Via::parse_list(b"SIP/2.0/UDP host;received=defa:daf::00:12")
        .unwrap()
        .remove(0);
    assert_eq!(
        sip_contact_string_from_via(&ipv6, None, None).unwrap(),
        "<sip:[defa:daf::00:12]>"
    );
    assert_eq!(
        sip_contact_create_from_via_with_transport(&ipv6, None, None)
            .unwrap()
            .url
            .host
            .as_deref(),
        Some("[defa:daf::00:12]")
    );
    let bracketed = Via::parse_list(b"SIP/2.0/UDP host;received=[defa::00:12]")
        .unwrap()
        .remove(0);
    assert_eq!(
        sip_contact_string_from_via(&bracketed, None, None).unwrap(),
        "<sip:[defa::00:12]>"
    );

    let server = SecurityMechanism::parse_list(br#"digest;q=0.1;d-alg=MD5,tls;q=0.2"#).unwrap();
    let verify =
        SecurityMechanism::parse_list(br#"digest;q=0.1;d-ver="abc";d-alg=MD5,tls;q=0.2"#).unwrap();
    let (matches, digest) = sip_security_verify_compare(&server, &verify);
    assert!(matches);
    assert_eq!(digest.as_deref(), Some(br#""abc""#.as_slice()));
    assert!(sip_security_client_select(&server, &verify).is_some());
}

#[test]
fn rfc5057_response_termination_table_examples() {
    for status in [404, 410, 416, 482, 485, 502, 604] {
        assert_eq!(
            sip_response_terminates_dialog(status, &SipMethod::Invite).termination,
            DialogTermination::TerminateDialog,
            "{status}"
        );
    }
    assert_eq!(
        sip_response_terminates_dialog(408, &SipMethod::Invite).termination,
        DialogTermination::TerminateUsage
    );
    assert_eq!(
        sip_response_terminates_dialog(405, &SipMethod::Bye).termination,
        DialogTermination::NoEffect
    );
    assert_eq!(
        sip_response_terminates_dialog(405, &SipMethod::Notify).termination,
        DialogTermination::TerminateUsage
    );
    assert_eq!(
        sip_response_terminates_dialog(489, &SipMethod::Subscribe).termination,
        DialogTermination::NoEffect
    );
    assert_eq!(
        sip_response_terminates_dialog(489, &SipMethod::Notify).termination,
        DialogTermination::TerminateUsage
    );
    assert_eq!(
        sip_response_terminates_dialog(484, &SipMethod::Refer).termination,
        DialogTermination::NoEffect
    );
    assert_eq!(
        sip_response_terminates_dialog(486, &SipMethod::Invite).termination,
        DialogTermination::NoEffect
    );
}
