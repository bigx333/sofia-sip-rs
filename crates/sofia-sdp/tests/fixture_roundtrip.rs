use sofia_sdp::{parse_sdp, print_sdp, SdpParseFlags, SdpPrintFlags};

fn fixture(number: usize) -> &'static [u8] {
    match number {
        1 => include_bytes!("fixtures/message-1.sdp"),
        2 => include_bytes!("fixtures/message-2.sdp"),
        3 => include_bytes!("fixtures/message-3.sdp"),
        4 => include_bytes!("fixtures/message-4.sdp"),
        5 => include_bytes!("fixtures/message-5.sdp"),
        6 => include_bytes!("fixtures/message-6.sdp"),
        7 => include_bytes!("fixtures/message-7.sdp"),
        8 => include_bytes!("fixtures/message-8.sdp"),
        9 => include_bytes!("fixtures/message-9.sdp"),
        10 => include_bytes!("fixtures/message-10.sdp"),
        11 => include_bytes!("fixtures/message-11.sdp"),
        _ => unreachable!(),
    }
}

#[test]
fn valid_upstream_fixtures_round_trip_byte_for_byte() {
    // These are the inputs accepted by upstream test_sdp with default
    // (non-strict) flags. In particular, subject and time are not mandatory
    // unless STRICT is set.
    for number in [2, 3, 4, 5, 7, 8, 9, 10, 11] {
        let input = fixture(number);
        let session = parse_sdp(input, SdpParseFlags::empty())
            .unwrap_or_else(|error| panic!("message-{number} did not parse: {error}"));
        let output = print_sdp(&session, SdpPrintFlags::empty())
            .unwrap_or_else(|error| panic!("message-{number} did not print: {error}"));
        assert_eq!(
            output.as_bytes(),
            input,
            "message-{number} did not round-trip byte-for-byte"
        );
    }
}

#[test]
fn malformed_upstream_fixtures_are_rejected() {
    // message-1 has v=1; message-6 has no o= line, which is mandatory even in
    // upstream's permissive sanity check.
    for number in [1, 6] {
        assert!(
            parse_sdp(fixture(number), SdpParseFlags::empty()).is_err(),
            "message-{number} unexpectedly parsed"
        );
    }
}

#[test]
fn fixture_parser_display_uses_canonical_crlf_output() {
    let input = fixture(10);
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.to_string().as_bytes(), input);
}
