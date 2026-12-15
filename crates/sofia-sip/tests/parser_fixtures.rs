use sofia_sip::{sip_sanity_check, SipMessage};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/", $name))
    };
}

const GOOD: &[(&str, &[u8])] = &[
    ("test1.txt", fixture!("test1.txt")),
    ("test2.txt", fixture!("test2.txt")),
    ("test3.txt", fixture!("test3.txt")),
    ("test4.txt", fixture!("test4.txt")),
    ("test5.txt", fixture!("test5.txt")),
    ("test6.txt", fixture!("test6.txt")),
    ("test7.txt", fixture!("test7.txt")),
    ("test8.txt", fixture!("test8.txt")),
    ("test9.txt", fixture!("test9.txt")),
    ("test14.txt", fixture!("test14.txt")),
    ("test20.txt", fixture!("test20.txt")),
    ("test23.txt", fixture!("test23.txt")),
    ("test24.txt", fixture!("test24.txt")),
    ("test25.txt", fixture!("test25.txt")),
    ("test27.txt", fixture!("test27.txt")),
    ("test28.txt", fixture!("test28.txt")),
    ("test30.txt", fixture!("test30.txt")),
    ("test31.txt", fixture!("test31.txt")),
    ("test32.txt", fixture!("test32.txt")),
    ("test34.txt", fixture!("test34.txt")),
    ("test36.txt", fixture!("test36.txt")),
    ("test37.txt", fixture!("test37.txt")),
    ("test38.txt", fixture!("test38.txt")),
    ("test39.txt", fixture!("test39.txt")),
    ("test41.txt", fixture!("test41.txt")),
    ("test42.txt", fixture!("test42.txt")),
    ("own1.txt", fixture!("own1.txt")),
    ("own2.txt", fixture!("own2.txt")),
    ("own3.txt", fixture!("own3.txt")),
    ("own4.txt", fixture!("own4.txt")),
    ("own5.txt", fixture!("own5.txt")),
    ("own6.txt", fixture!("own6.txt")),
];

const BAD: &[(&str, &[u8])] = &[
    ("test10.txt", fixture!("test10.txt")),
    ("test11.txt", fixture!("test11.txt")),
    ("test12.txt", fixture!("test12.txt")),
    ("test13.txt", fixture!("test13.txt")),
    ("test15.txt", fixture!("test15.txt")),
    ("test16.txt", fixture!("test16.txt")),
    ("test17.txt", fixture!("test17.txt")),
    ("test18.txt", fixture!("test18.txt")),
    ("test19.txt", fixture!("test19.txt")),
    ("test21.txt", fixture!("test21.txt")),
    ("test22.txt", fixture!("test22.txt")),
    ("test26.txt", fixture!("test26.txt")),
    ("test29.txt", fixture!("test29.txt")),
    ("test33.txt", fixture!("test33.txt")),
    ("test35.txt", fixture!("test35.txt")),
    ("test40.txt", fixture!("test40.txt")),
];

fn upstream_harness_accepts(message: &SipMessage) -> bool {
    // test_sip_msg rejects syntactically parsed but unknown request-URI
    // schemes separately from sip_sanity_check().
    if message
        .request_line()
        .is_some_and(|request| matches!(request.uri.scheme, sofia_url::UrlScheme::Custom(_)))
    {
        return false;
    }
    sip_sanity_check(message)
}

#[test]
fn upstream_good_and_ugly_messages_parse_and_pass_sanity() {
    let mut failures = Vec::new();
    for (name, bytes) in GOOD {
        match SipMessage::parse_strict(bytes) {
            Ok(message) if upstream_harness_accepts(&message) => {}
            Ok(_) => failures.push(format!("{name}: sanity failed")),
            Err(error) => failures.push(format!("{name}: {error}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn upstream_bad_messages_are_rejected_by_strict_parse_or_sanity() {
    let mut accepted = Vec::new();
    for (name, bytes) in BAD {
        if let Ok(message) = SipMessage::parse_strict(bytes) {
            if upstream_harness_accepts(&message) {
                accepted.push(*name);
            }
        }
    }
    assert!(accepted.is_empty(), "accepted bad fixtures: {accepted:?}");
}
