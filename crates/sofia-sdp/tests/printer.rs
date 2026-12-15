use sofia_sdp::{
    parse_sdp, print_sdp, SdpAttribute, SdpMedia, SdpMediaType, SdpMode, SdpParseFlags,
    SdpPrintFlags, SdpPrinter, SdpProto, SdpRtpmap, SdpSession,
};

const BASE: &str = "v=0\r\n\
o=user 1 2 IN IP4 192.0.2.1\r\n\
s=-\r\n\
c=IN IP4 192.0.2.1\r\n\
t=0 0\r\n\
m=audio 4000 RTP/AVP 0 96\r\n\
a=rtpmap:96 opus/48000/2\r\n\
a=fmtp:96 minptime=10\r\n";

#[test]
fn predefined_rtpmaps_are_suppressed_unless_all_rtpmaps_is_set() {
    let session = parse_sdp(BASE, SdpParseFlags::empty()).unwrap();
    let normal = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    assert!(!normal.contains("a=rtpmap:0 PCMU/8000"));
    assert!(normal.contains("a=rtpmap:96 opus/48000/2\r\n"));
    assert!(normal.contains("a=fmtp:96 minptime=10\r\n"));

    let all = print_sdp(&session, SdpPrintFlags::ALL_RTPMAPS).unwrap();
    assert!(all.contains("a=rtpmap:0 PCMU/8000\r\n"));
}

#[test]
fn print_prefix_controls_whether_destination_is_cleared() {
    let session = parse_sdp(BASE, SdpParseFlags::empty()).unwrap();
    let printer = SdpPrinter::new(SdpPrintFlags::PRINT_PREFIX);
    let mut output = "prefix:".to_owned();
    printer.print_into(&session, &mut output).unwrap();
    assert!(output.starts_with("prefix:v=0\r\n"));

    let printer = SdpPrinter::new(SdpPrintFlags::empty());
    let mut output = "prefix:".to_owned();
    printer.print_into(&session, &mut output).unwrap();
    assert!(output.starts_with("v=0\r\n"));
}

#[test]
fn stateful_printer_tracks_message_size_and_errors() {
    let session = parse_sdp(BASE, SdpParseFlags::empty()).unwrap();
    let mut printer = SdpPrinter::new(SdpPrintFlags::empty());
    let message_len = printer.print(&session).unwrap().len();
    assert_eq!(printer.message_size(), message_len);
    assert_eq!(printer.message().unwrap().len(), message_len);
    assert!(printer.printing_error().is_none());

    let malformed = SdpSession {
        origin: Some(sofia_sdp::SdpOrigin {
            username: "user".to_owned(),
            id: 1,
            version: 1,
            address: sofia_sdp::SdpConnection::default(),
        }),
        ..SdpSession::default()
    };
    assert!(printer.print(&malformed).is_err());
    assert!(printer.message().is_none());
    assert!(printer.printing_error().is_some());
    assert_eq!(malformed.to_string(), "");
}

#[test]
fn strict_printing_adds_zero_time_when_time_list_is_empty() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\n";
    let session = parse_sdp(input, SdpParseFlags::INSANE).unwrap();
    let lenient = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    assert!(!lenient.contains("t="));
    let strict = print_sdp(&session, SdpPrintFlags::STRICT).unwrap();
    assert!(strict.contains("t=0 0\r\n"));
}

#[test]
fn typed_times_are_printed_in_compact_canonical_form() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nr=604800 3600 0 90000\r\nz=2882844526 -1h 2898848070 0\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    let output = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    assert!(output.contains("r=7d 1h 0 25h\r\n"));
    assert!(output.contains("z=2882844526 -1h 2898848070 0\r\n"));
}

#[test]
fn media_mode_generation_follows_session_mode_and_mode_always() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\na=sendonly\r\nm=audio 4000 RTP/AVP 0\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    let normal = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    assert_eq!(normal.matches("a=sendonly").count(), 1);

    let always = print_sdp(&session, SdpPrintFlags::MODE_ALWAYS).unwrap();
    assert_eq!(always.matches("a=sendonly").count(), 2);
}

#[test]
fn mode_manual_prints_stored_mode_attributes_without_synthesis() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\na=inactive\r\n";
    let session = parse_sdp(input, SdpParseFlags::MODE_MANUAL).unwrap();
    assert_eq!(session.media[0].mode, SdpMode::SENDRECV);
    let output = print_sdp(&session, SdpPrintFlags::MODE_MANUAL).unwrap();
    assert_eq!(output, input);
}

#[test]
fn formats_default_when_media_has_no_format_list() {
    let audio = SdpMedia {
        media_type: SdpMediaType::Audio,
        type_name: "audio".to_owned(),
        port: 4000,
        proto: SdpProto::Udp,
        proto_name: "udp".to_owned(),
        ..SdpMedia::default()
    };
    let image = SdpMedia {
        media_type: SdpMediaType::Image,
        type_name: "image".to_owned(),
        port: 4002,
        proto: SdpProto::Udptl,
        proto_name: "udptl".to_owned(),
        ..SdpMedia::default()
    };
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n";
    let mut session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    session.media = vec![audio, image];
    let output = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    assert!(output.contains("m=audio 4000 udp 19\r\n"));
    assert!(output.contains("m=image 4002 udptl t38\r\n"));
}

#[test]
fn multiple_times_repeat_and_zone_blocks_are_all_printed() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=1 2\r\nr=1h 30m 0\r\nt=3 4\r\nz=10 -30m\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    assert_eq!(print_sdp(&session, SdpPrintFlags::empty()).unwrap(), input);
}

#[test]
fn print_accepts_manually_constructed_rtpmap_attributes() {
    let mut session = parse_sdp(
        "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n",
        SdpParseFlags::empty(),
    )
    .unwrap();
    session.media.push(SdpMedia {
        media_type: SdpMediaType::Audio,
        type_name: "audio".to_owned(),
        port: 4000,
        proto: SdpProto::Rtp,
        proto_name: "RTP/AVP".to_owned(),
        rtpmaps: vec![SdpRtpmap::new(111, "opus", 48000)],
        attributes: vec![SdpAttribute::valued("ptime", "20")],
        ..SdpMedia::default()
    });
    let output = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    assert!(output.contains("m=audio 4000 RTP/AVP 111\r\n"));
    assert!(output.contains("a=rtpmap:111 opus/48000\r\n"));
    assert!(output.contains("a=ptime:20\r\n"));
}
