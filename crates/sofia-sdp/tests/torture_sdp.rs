//! Rust port of the behavioral vectors in upstream `torture_sdp.c`.

use sofia_sdp::{
    parse_sdp, print_sdp, sdp_attribute_append, sdp_attribute_by_mode, sdp_attribute_find,
    sdp_attribute_mapped_find, sdp_attribute_mode, sdp_attribute_remove, sdp_attribute_replace,
    sdp_list_cmp, sdp_media_cmp, sdp_media_connections, sdp_media_count, sdp_media_count_with,
    sdp_media_has_rtp, sdp_media_match, sdp_media_match_with, sdp_media_uses_rtp,
    sdp_rtpmap_find_matching, sdp_rtpmap_match, sdp_session_cmp, sdp_time_cmp, static_rtpmap,
    SdpAttribute, SdpConnection, SdpMedia, SdpMediaType, SdpMode, SdpParseFlags, SdpPrintFlags,
    SdpProto, SdpRtpmap, SdpSession,
};

const E0_MSG: &str = "foo";

const E1_MSG: &str = "v=1\n\
s=/sdp_torture\n\
o=sdp_torture 0 0 IN IP4 0.0.0.0\n\
m=audio 0 RTP/AVP 96 97 98 10 99 8 0\n\
a=rtpmap:96 X-AMR-WB/16000\n\
a=rtpmap:97 X-AMR/8000\n\
a=rtpmap:98 GSM-EFR/8000\n\
a=rtpmap:10 L16/16000\n\
a=rtpmap:99 G723/8000\n\
a=rtpmap:8 PCMA/8000\n\
a=rtpmap:0 PCMU/8000\n\
m=video 0 *";

#[test]
fn test_error() {
    assert!(parse_sdp(E0_MSG, SdpParseFlags::empty()).is_err());
    assert!(parse_sdp(E1_MSG, SdpParseFlags::empty()).is_err());
}

const S0_MSG: &str = "v=0\n\
s=/sdp_torture\n\
o=sdp_torture 0 0 IN IP4 0.0.0.0\n\
m=audio 0 RTP/AVP 96 97 98 10 99 8 0\n\
a=rtpmap:96 X-AMR-WB/16000\n\
a=rtpmap:97 X-AMR/8000\n\
a=rtpmap:98 GSM-EFR/8000\n\
a=rtpmap:10 L16/16000\n\
a=rtpmap:99 G723/8000\n\
a=rtpmap:8 PCMA/8000\n\
a=rtpmap:0 PCMU/8000\n\
m=video 0 *\n\
m=* 0 RTP/AVP *\n";

#[test]
fn test_session() {
    let session = parse_sdp(S0_MSG, SdpParseFlags::CONFIG).unwrap();
    assert!(!session.media.is_empty());
    assert_eq!(session.subject.as_deref(), Some("/sdp_torture"));
    assert_eq!(
        session
            .origin
            .as_ref()
            .map(|origin| origin.username.as_str()),
        Some("sdp_torture")
    );

    let cloned = session.clone();
    assert_eq!(sdp_session_cmp(&session, &cloned), 0);

    let media = &session.media[0];
    assert_eq!(media.media_type, SdpMediaType::Audio);
    assert_eq!(media.type_name, "audio");
    assert_eq!(media.port, 0);
    assert_eq!(media.number_of_ports, 0);
    assert_eq!(media.proto, SdpProto::Rtp);
    assert_eq!(media.proto_name, "RTP/AVP");
    assert_eq!(media.rtpmaps.len(), 7);
    assert_eq!(media.rtpmaps[0].pt, 96);

    // Upstream configuration mode returns before its post-processing pass,
    // so zero-port media are not marked rejected there. Their mode is still
    // inactive here because media attribute parsing itself treats port zero
    // as inactive before discarding the rtpmap attributes.
    assert!(!media.rejected);
    assert_eq!(media.mode, SdpMode::INACTIVE);

    assert_eq!(session.media[1].media_type, SdpMediaType::Video);
    assert_eq!(session.media[1].proto, SdpProto::Any);
    assert_eq!(session.media[2].media_type, SdpMediaType::Any);
    assert!(session.media[2].rtpmaps[0].any);

    print_sdp(&cloned, SdpPrintFlags::empty()).unwrap();
}

const S0_CMP_MSG: &str = "v=0\n\
s=/sdp_torture\n\
o=sdp_torture 0 0 IN IP4 0.0.0.0\n\
b=AS:64\n\
b=CRASH:32\n\
m=audio 0 RTP/AVP 96 97 98 10 99 8 0\n\
a=rtpmap:96 X-AMR-WB/16000\n\
a=rtpmap:97 X-AMR/8000\n\
a=rtpmap:98 GSM-EFR/8000\n\
a=rtpmap:10 L16/16000\n\
a=rtpmap:99 G723/8000\n\
a=rtpmap:8 PCMA/8000\n\
a=rtpmap:0 PCMU/8000\n\
m=video 0 *\n\
m=* 0 RTP/AVP *\n";

const S1_CMP_MSG: &str = "v=0\n\
s=/sdp_torture\n\
o=sdp_torture 0 0 IN IP4 0.0.0.0\n\
b=AS:64\n\
m=audio 0 RTP/AVP 96 97 98 10 99 8 0\n\
a=rtpmap:96 X-AMR-WB/16000\n\
a=rtpmap:97 X-AMR/8000\n\
a=rtpmap:98 GSM-EFR/8000\n\
a=rtpmap:10 L16/16000\n\
a=rtpmap:99 G723/8000\n\
a=rtpmap:8 PCMA/8000\n\
a=rtpmap:0 PCMU/8000\n\
m=video 0 *\n\
m=* 0 RTP/AVP *\n";

#[test]
fn test_sdp_session_cmp() {
    let with_extra_bandwidth = parse_sdp(S0_CMP_MSG, SdpParseFlags::CONFIG).unwrap();
    let without_extra_bandwidth = parse_sdp(S1_CMP_MSG, SdpParseFlags::CONFIG).unwrap();
    assert_eq!(
        sdp_session_cmp(&with_extra_bandwidth, &without_extra_bandwidth),
        1
    );
    assert_eq!(
        sdp_session_cmp(&without_extra_bandwidth, &with_extra_bandwidth),
        -1
    );
    assert_eq!(with_extra_bandwidth.bandwidths[1].modifier_name, "CRASH");
}

const S1_MSG: &str = "v=0\r\n\
o=- 2435697 2435697 IN IP4 172.21.137.44\r\n\
s=-\r\n\
c=IN IP4 172.21.137.44\r\n\
t=0 0\r\n\
a=sendonly\r\n\
m=video 49154 RTP/AVP 96 24 25 26 28 31 32 33 34\r\n\
a=rtpmap:96 H263-1998/90000\r\n\
m=audio 49152 RTP/AVP 97 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19\r\n\
a=rtpmap 97 AMR/8000\r\n\
a=fmtp:97 mode-set=\"0,1,2,3,4\"\r\n\
a=ptime:400\r\n";

const S2_MSG: &str = "v=0\r\n\
o=- 308519342 2 IN IP4 172.168.1.55\r\n\
s=-\r\n\
c=IN IP4 172.168.1.55\r\n\
t=0 0\r\n\
a=recvonly\r\n\
m=video 59154 RTP/AVP 96\r\n\
b=AS:64\r\n\
a=rtpmap:96 H263-1998/90000\r\n\
a=framerate:8\r\n\
a=fmtp:96 QCIF=4\r\n\
m=audio 59152 RTP/AVP 97\r\n\
b=AS:8\r\n\
a=rtpmap:97 AMR/8000\r\n\
a=fmtp:97 mode-set=\"0\"\r\n\
a=maxptime:500\r\n";

fn check_rtpmap(rtpmap: &SdpRtpmap, pt: u8, encoding: &str, rate: u64, params: Option<&str>) {
    assert_eq!(rtpmap.pt, pt);
    assert_eq!(rtpmap.encoding, encoding);
    assert_eq!(rtpmap.rate, rate);
    assert_eq!(rtpmap.params.as_deref(), params);
}

#[test]
fn test_session2() {
    let session = parse_sdp(S1_MSG, SdpParseFlags::empty()).unwrap();
    let video = &session.media[0];
    assert_eq!(video.mode, SdpMode::SENDONLY);
    assert_eq!(video.rtpmaps.len(), 9);
    check_rtpmap(&video.rtpmaps[0], 96, "H263-1998", 90000, None);
    check_rtpmap(&video.rtpmaps[1], 24, "", 0, None);

    for (index, pt) in [25, 26, 28, 31, 32, 33, 34].into_iter().enumerate() {
        let rtpmap = &video.rtpmaps[index + 2];
        let expected = static_rtpmap(pt).unwrap();
        assert_eq!(rtpmap, &expected);
        assert!(sdp_rtpmap_find_matching(std::slice::from_ref(&expected), rtpmap).is_some());
    }

    let audio = &session.media[1];
    assert_eq!(audio.mode, SdpMode::SENDONLY);
    assert_eq!(audio.rtpmaps.len(), 21);
    check_rtpmap(&audio.rtpmaps[0], 97, "AMR", 8000, None);
    assert_eq!(
        audio.rtpmaps[0].fmtp.as_deref(),
        Some("mode-set=\"0,1,2,3,4\"")
    );

    let expected_audio = [
        (0, "PCMU", 8000, None),
        (1, "1016", 8000, None),
        (2, "G721", 8000, None),
        (3, "GSM", 8000, None),
        (4, "G723", 8000, None),
        (5, "DVI4", 8000, None),
        (6, "DVI4", 16000, None),
        (7, "LPC", 8000, None),
        (8, "PCMA", 8000, None),
        (9, "G722", 8000, None),
        (10, "L16", 44100, Some("2")),
        (11, "L16", 44100, None),
        (12, "QCELP", 8000, None),
        (13, "CN", 8000, None),
        (14, "MPA", 90000, None),
        (15, "G728", 8000, None),
        (16, "DVI4", 11025, None),
        (17, "DVI4", 22050, None),
        (18, "G729", 8000, None),
        (19, "CN", 8000, None),
    ];
    for (index, (pt, encoding, rate, params)) in expected_audio.iter().enumerate() {
        let actual = &audio.rtpmaps[index + 1];
        check_rtpmap(actual, *pt, encoding, *rate, *params);
        let expected = static_rtpmap(*pt).unwrap();
        assert!(sdp_rtpmap_match(&expected, actual));
        assert!(sdp_rtpmap_find_matching(&[expected], actual).is_some());
    }

    let session = parse_sdp(S2_MSG, SdpParseFlags::empty()).unwrap();
    let video = &session.media[0];
    assert_eq!(video.mode, SdpMode::RECVONLY);
    check_rtpmap(&video.rtpmaps[0], 96, "H263-1998", 90000, None);
    assert_eq!(video.rtpmaps[0].fmtp.as_deref(), Some("QCIF=4"));
    assert_eq!(video.bandwidths[0].value, 64);
    assert_eq!(
        sdp_attribute_find(&video.attributes, "framerate")
            .unwrap()
            .value
            .as_deref(),
        Some("8")
    );

    let audio = &session.media[1];
    assert_eq!(audio.mode, SdpMode::RECVONLY);
    check_rtpmap(&audio.rtpmaps[0], 97, "AMR", 8000, None);
    assert_eq!(audio.rtpmaps[0].fmtp.as_deref(), Some("mode-set=\"0\""));
    assert_eq!(
        sdp_attribute_find(&audio.attributes, "maxptime")
            .unwrap()
            .value
            .as_deref(),
        Some("500")
    );
}

const S3_MSG: &str = "v=0\r\n\
o=- 2435697 2435697 IN IP4 172.21.137.44\r\n\
s=-\r\n\
t=0 0\r\n\
m=video 49154 RTP/AVP 34\r\n\
c=IN IP4 172.21.137.44\r\n\
m=audio 49152 RTP/AVP 8 0\r\n\
c=IN IP4 172.21.137.44\r\n\
m=message 0 MSRP/TCP *\r\n";

#[test]
fn test_sanity() {
    let session = parse_sdp(S3_MSG, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.media.len(), 3);
    assert!(!session.media[0].rejected);
    assert!(!session.media[1].rejected);
    assert!(session.media[2].rejected);
    assert_eq!(session.media[2].mode, SdpMode::INACTIVE);
}

const PINT_MSG: &str = "v=0\r\n\
o=- 2353687640 2353687640 IN IP4 128.3.4.5\r\n\
s=marketing\r\n\
e=john.jones.3@chinet.net\r\n\
c=TN RFC2543 +1-201-406-4090\r\n\
t=2353687640 0\r\n\
m=audio 1 voice -\r\n";

const PINT_TORTURE_MSG: &str = "v=0\r\n\
o=- 2353687640 2353687640 IN IP4 128.3.4.5\r\n\
s=marketing\r\n\
\r\n\
c= TN RFC2543 123\r\n\
a=phone-context:+97252\r\n\
t=2353687640 0\r\n\
m= text 1  fax plain\r\n\
a=fmtp:plain  spr:fi6MeoclEjaF3EDfYHlkqx1zn8A1lMoiJFUHpQ5Xo\r\n";

#[test]
fn test_pint() {
    let session = parse_sdp(PINT_MSG, SdpParseFlags::ANYNET).unwrap();
    let output = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    assert_eq!(output, PINT_MSG);
    let connection = session.connection.as_ref().unwrap();
    assert_eq!(connection.address, "TN RFC2543 +1-201-406-4090");

    let tortured = parse_sdp(PINT_TORTURE_MSG, SdpParseFlags::ANYNET).unwrap();
    assert_eq!(tortured.media[0].media_type, SdpMediaType::Text);
    assert_eq!(tortured.media[0].proto_name, "fax");
    assert_eq!(tortured.media[0].formats, ["plain"]);
}

#[test]
fn test_list_like_vectors_are_owned_and_ordered() {
    let input =
        "v=0\r\no=- 1 1 IN IP4 1.2.3.4\r\ns=-\r\nt=0 0\r\ne=first\r\ne=second\r\np=+1\r\np=+2\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.emails, ["first", "second"]);
    assert_eq!(session.phones, ["+1", "+2"]);
    assert_eq!(sdp_list_cmp(&session.emails, &session.emails), 0);
    assert!(sdp_list_cmp(&session.emails, &session.phones) > 0);
    assert!(sdp_list_cmp(&session.emails, &session.emails[..1]) > 0);

    let clone = session.clone();
    assert_eq!(sdp_session_cmp(&session, &clone), 0);
}

#[test]
fn test_rtpmap() {
    let amr = SdpRtpmap {
        encoding: "AMR".to_owned(),
        rate: 8000,
        params: Some("1".to_owned()),
        fmtp: Some("mode-set=4,5,6 interleaving crc use-redundancy=1".to_owned()),
        predef: false,
        pt: 96,
        any: false,
    };
    assert_eq!(amr.encoding, "AMR");
    assert_eq!(amr.params.as_deref(), Some("1"));
    assert_eq!(amr.pt, 96);
    assert_eq!(
        amr.fmtp.as_deref(),
        Some("mode-set=4,5,6 interleaving crc use-redundancy=1")
    );

    let pcma = static_rtpmap(8).unwrap();
    assert!(sdp_rtpmap_match(&pcma, &pcma.clone()));
    assert!(sdp_rtpmap_match(&SdpRtpmap::new(100, "pcma", 8000), &pcma));
    assert!(!sdp_rtpmap_match(
        &SdpRtpmap::new(100, "pcma", 16000),
        &pcma
    ));
}

#[test]
fn test_rtpmap_find_matching_fallback_order() {
    let first = SdpRtpmap::new(10, "L16", 44100);
    let second = SdpRtpmap::new(11, "L16", 44100);
    let query = SdpRtpmap::new(97, "L16", 44100);
    let matches = [first.clone(), second];
    assert_eq!(
        sdp_rtpmap_find_matching(&matches, &query).unwrap().pt,
        11,
        "upstream keeps the last parameterless fallback"
    );

    let mut explicit_mono = SdpRtpmap::new(96, "L16", 44100);
    explicit_mono.params = Some("1".to_owned());
    let matches = [first, explicit_mono];
    assert_eq!(
        sdp_rtpmap_find_matching(&matches, &query).unwrap().pt,
        10,
        "an explicit mono entry does not displace an existing fallback"
    );
}

#[test]
fn test_attribute() {
    let mut list = vec![
        SdpAttribute::valued("bar", "1"),
        SdpAttribute::valued("foo", "2"),
    ];
    assert!(sdp_attribute_remove(&mut list, "kuik").is_none());
    assert_eq!(
        sdp_attribute_remove(&mut list, "bar").unwrap(),
        SdpAttribute::valued("bar", "1")
    );

    let attribute = SdpAttribute::valued("bar", "1");
    let (replaced, old) = sdp_attribute_replace(&mut list, attribute.clone());
    assert!(!replaced);
    assert!(old.is_none());

    let replacement = SdpAttribute::valued("BAR", "3");
    let (replaced, old) = sdp_attribute_replace(&mut list, replacement.clone());
    assert!(replaced);
    assert_eq!(old, Some(attribute.clone()));

    sdp_attribute_append(&mut list, attribute.clone());
    assert_eq!(sdp_attribute_remove(&mut list, "bAr"), Some(replacement));
    assert_eq!(sdp_attribute_remove(&mut list, "BAR"), Some(attribute));
    assert!(sdp_attribute_remove(&mut list, "bar").is_none());
}

#[test]
fn test_attribute_lookup_mode_and_mapped() {
    let attributes = vec![
        SdpAttribute::flag("sendonly"),
        SdpAttribute::valued("atmmap", "96 jpeg/2000"),
        SdpAttribute::valued("X-Custom", "yes"),
    ];
    assert!(sdp_attribute_find(&attributes, "SENDONLY").is_some());
    assert_eq!(
        sdp_attribute_mode(&attributes, SdpMode::SENDRECV),
        SdpMode::SENDONLY
    );
    assert_eq!(
        sdp_attribute_by_mode(SdpMode::RECVONLY),
        Some(SdpAttribute::flag("recvonly"))
    );
    let (_, mapped) = sdp_attribute_mapped_find(&attributes, "ATMMAP", 96).unwrap();
    assert_eq!(mapped, "jpeg/2000");
    assert!(sdp_attribute_mapped_find(&attributes, "ATMMAP", 97).is_none());
    assert!(sdp_attribute_mapped_find(&attributes, "ATMMAP", 128).is_none());
}

const MEDIA_MSG: &str = "v=0\n\
s=/sdp_torture\n\
o=sdp_torture 0 0 IN IP4 1.2.3.4\n\
c=IN IP4 1.2.3.4\n\
m=audio 0 RTP/AVP 96 97 98 10 99 8 0\n\
a=rtpmap:96 X-AMR-WB/16000\n\
a=rtpmap:97 X-AMR/8000\n\
a=rtpmap:98 GSM-EFR/8000\n\
a=rtpmap:10 L16/16000\n\
a=rtpmap:99 G723/8000\n\
a=rtpmap:8 PCMA/8000\n\
a=rtpmap:0 PCMU/8000\n\
m=video 0 RTP/AVP 31\n\
c=IN IP4 2.3.4.5\n";

#[test]
fn test_media() {
    let session = parse_sdp(MEDIA_MSG, SdpParseFlags::empty()).unwrap();
    let manual = SdpMedia {
        media_type: SdpMediaType::Audio,
        type_name: "audio".to_owned(),
        port: 1234,
        number_of_ports: 5,
        proto: SdpProto::Udp,
        proto_name: "udp".to_owned(),
        ..SdpMedia::default()
    };
    let duplicated = manual.clone();
    assert_eq!(sdp_media_cmp(&manual, &duplicated), 0);
    assert_eq!(manual.media_type, SdpMediaType::Audio);
    assert_eq!(manual.port, 1234);
    assert_eq!(manual.number_of_ports, 5);

    assert_eq!(sdp_media_connections(&session, &session.media[0]).len(), 1);
    assert_eq!(
        sdp_media_connections(&session, &session.media[0])[0].address,
        "1.2.3.4"
    );
    assert_eq!(
        sdp_media_connections(&session, &session.media[1])[0].address,
        "2.3.4.5"
    );
}

#[test]
fn test_media_matching_and_counting() {
    let session = parse_sdp(MEDIA_MSG, SdpParseFlags::empty()).unwrap();
    let audio = &session.media[0];
    assert!(sdp_media_match(
        audio,
        SdpMediaType::Audio,
        None,
        SdpProto::Rtp,
        None
    ));
    assert!(!sdp_media_match(
        audio,
        SdpMediaType::Video,
        None,
        SdpProto::Rtp,
        None
    ));
    assert!(sdp_media_match(
        audio,
        SdpMediaType::Any,
        None,
        SdpProto::Udp,
        None
    ));
    assert!(sdp_media_match_with(audio, audio));
    assert_eq!(
        sdp_media_count(&session, SdpMediaType::Audio, None, SdpProto::Rtp, None),
        1
    );
    assert_eq!(sdp_media_count_with(&session, audio), 1);
    assert!(sdp_media_has_rtp(audio));
    assert!(sdp_media_uses_rtp(audio));
}

const T_MSG: &str = "v=0\n\
s=/sdp_torture\n\
o=sdp_torture 1 1 IN IP4 1.2.3.4\n\
c=IN IP4 1.2.3.4\n\
t=3309789956 3309793556\n\
t=3309789956 3309793557\n\
t=3309789955 3309793557\n\
r=604800 3600 0 90000\n\
z=2882844526 -1h 2898848070 0\n\
t=3309789955 3309793557\n\
r=604800 3600 0 90000\n\
z=2882844526 -1h 2898848070 0\n";

#[test]
fn test_time() {
    let session = parse_sdp(T_MSG, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.times.len(), 4);

    let first = &session.times[0];
    let second = &session.times[1];
    let third = &session.times[2];
    let fourth = &session.times[3];

    assert_eq!(sdp_time_cmp(first, first), 0);
    assert_eq!(sdp_time_cmp(first, &first.clone()), 0);
    assert!(sdp_time_cmp(second, first) > 0);
    assert!(sdp_time_cmp(first, second) < 0);
    assert!(third.zone.is_some());
    assert!(!third.repeats.is_empty());
    assert!(sdp_time_cmp(second, third) > 0);
    assert!(sdp_time_cmp(third, second) < 0);
    assert!(fourth.zone.is_some());
    assert!(!fourth.repeats.is_empty());
    assert_eq!(sdp_time_cmp(third, fourth), 0);

    let repeat = &third.repeats[0];
    assert_eq!(repeat.interval, 604800);
    assert_eq!(repeat.duration, 3600);
    assert_eq!(repeat.offsets, [0, 90000]);
    let zone = third.zone.as_ref().unwrap();
    assert_eq!(zone.adjustments.len(), 2);
    assert_eq!(zone.adjustments[0].at, 2882844526);
    assert_eq!(zone.adjustments[0].offset, -3600);
    assert_eq!(zone.adjustments[1].offset, 0);
}

#[test]
fn test_build() {
    let connection = SdpConnection {
        net_type: sofia_sdp::SdpNetType::Internet,
        addr_type: sofia_sdp::SdpAddrType::Ip4,
        address: "172.21.40.40".to_owned(),
        ttl: 0,
        multicast: false,
        groups: 1,
    };
    let audio = SdpMedia {
        media_type: SdpMediaType::Audio,
        type_name: "audio".to_owned(),
        port: 5004,
        proto: SdpProto::Rtp,
        proto_name: "RTP/AVP".to_owned(),
        rtpmaps: vec![SdpRtpmap {
            encoding: "PCMA".to_owned(),
            rate: 8000,
            params: None,
            fmtp: None,
            predef: true,
            pt: 8,
            any: false,
        }],
        ..SdpMedia::default()
    };
    let message = SdpMedia {
        media_type: SdpMediaType::Message,
        type_name: "message".to_owned(),
        port: 5060,
        proto: SdpProto::Tcp,
        proto_name: "TCP".to_owned(),
        formats: vec!["sip".to_owned(), "cpim".to_owned()],
        attributes: vec![SdpAttribute::valued("user", "chat-81273845")],
        ..SdpMedia::default()
    };
    let session = SdpSession {
        origin: Some(sofia_sdp::SdpOrigin {
            username: "test".to_owned(),
            id: 42,
            version: 1,
            address: connection.clone(),
        }),
        connection: Some(connection),
        times: vec![sofia_sdp::SdpTime::default()],
        media: vec![audio, message],
        ..SdpSession::default()
    };

    let printed = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    let expected = "v=0\r\n\
o=test 42 1 IN IP4 172.21.40.40\r\n\
c=IN IP4 172.21.40.40\r\n\
t=0 0\r\n\
m=audio 5004 RTP/AVP 8\r\n\
m=message 5060 tcp sip cpim\r\n\
a=user:chat-81273845\r\n";
    assert_eq!(printed, expected);
    assert_eq!(session.clone().to_string(), expected);
}
