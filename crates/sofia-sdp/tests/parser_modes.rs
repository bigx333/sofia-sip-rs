use sofia_sdp::{
    parse_sdp, print_sdp, sdp_attribute_find, sdp_media_has_rtp, sdp_media_uses_rtp,
    sdp_sanity_check, static_rtpmap, SdpAddrType, SdpKeyMethod, SdpMediaType, SdpMode, SdpNetType,
    SdpParseFlags, SdpPrintFlags, SdpProto,
};

const STRICT_VALID: &str = "v=0\r\n\
o=user 1 2 IN IP4 192.0.2.1\r\n\
s=session\r\n\
c=IN IP4 192.0.2.1\r\n\
t=0 0\r\n\
m=audio 4000 RTP/AVP 0 8\r\n";

#[test]
fn strict_mode_accepts_valid_rfc4566_session() {
    let session = parse_sdp(STRICT_VALID, SdpParseFlags::STRICT).unwrap();
    assert_eq!(session.version, 0);
    assert_eq!(session.subject.as_deref(), Some("session"));
    assert_eq!(session.times.len(), 1);
    assert_eq!(session.media.len(), 1);
}

#[test]
fn strict_mode_requires_subject_and_time() {
    let missing_subject = STRICT_VALID.replace("s=session\r\n", "");
    assert!(parse_sdp(missing_subject, SdpParseFlags::STRICT).is_err());

    let missing_time = STRICT_VALID.replace("t=0 0\r\n", "");
    assert!(parse_sdp(&missing_time, SdpParseFlags::STRICT).is_err());
    assert!(parse_sdp(&missing_time, SdpParseFlags::empty()).is_ok());
}

#[test]
fn text_fields_preserve_significant_leading_whitespace() {
    let input = STRICT_VALID.replace("s=session\r\n", "s= \r\ni=  details\r\n");
    for flags in [SdpParseFlags::empty(), SdpParseFlags::STRICT] {
        let session = parse_sdp(&input, flags).unwrap();
        assert_eq!(session.subject.as_deref(), Some(" "));
        assert_eq!(session.information.as_deref(), Some("  details"));
        let printed = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
        assert!(printed.contains("s= \r\n"));
        assert!(printed.contains("i=  details\r\n"));
    }
}

#[test]
fn strict_mode_validates_connection_address_literals() {
    for address in ["192.0.2.1", "media.example.com", "2001:db8::1"] {
        let addr_type = if address.contains(':') { "IP6" } else { "IP4" };
        let input = format!(
            "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN {addr_type} {address}\r\nt=0 0\r\n"
        );
        assert!(
            parse_sdp(&input, SdpParseFlags::STRICT).is_ok(),
            "{address}"
        );
    }

    for (addr_type, address) in [
        ("IP4", "999.0.0.1"),
        ("IP4", "192.0.2"),
        ("IP6", "2001:::1"),
        ("IP4", "-invalid.example.com"),
    ] {
        let input = format!(
            "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN {addr_type} {address}\r\nt=0 0\r\n"
        );
        assert!(
            parse_sdp(&input, SdpParseFlags::STRICT).is_err(),
            "{address}"
        );
        assert!(
            parse_sdp(&input, SdpParseFlags::empty()).is_ok(),
            "{address}"
        );
    }
}

#[test]
fn strict_mode_rejects_malformed_attribute_separators() {
    let input = STRICT_VALID.replace("m=audio", "a=foo bar\r\nm=audio");
    assert!(parse_sdp(&input, SdpParseFlags::STRICT).is_err());
    assert!(parse_sdp(&input, SdpParseFlags::empty()).is_ok());
}

#[test]
fn sanity_check_connection_flags() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";
    assert!(parse_sdp(input, SdpParseFlags::empty()).is_err());
    assert!(parse_sdp(input, SdpParseFlags::C_MISSING).is_ok());
    assert!(parse_sdp(input, SdpParseFlags::INSANE).is_ok());
    assert!(parse_sdp(input, SdpParseFlags::CONFIG).is_ok());

    let session = parse_sdp(input, SdpParseFlags::C_MISSING).unwrap();
    assert!(sdp_sanity_check(&session, SdpParseFlags::empty()).is_err());
    assert!(sdp_sanity_check(&session, SdpParseFlags::C_MISSING).is_ok());
    assert!(sdp_sanity_check(&session, SdpParseFlags::CONFIG).is_ok());
}

#[test]
fn lenient_mode_strips_initial_record_whitespace_but_strict_does_not() {
    let input = "v=0\r\n  o=user 1 2 IN IP4 192.0.2.1\r\n\ts=session\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";
    assert!(parse_sdp(input, SdpParseFlags::empty()).is_ok());
    assert!(parse_sdp(input, SdpParseFlags::STRICT).is_err());
}

#[test]
fn unknown_fields_and_malformed_lines_are_rejected() {
    for input in [
        "foo",
        "v=1\r\no=user 1 2 IN IP4 192.0.2.1\r\n",
        "v=0\r\nx=unknown\r\n",
        "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\nq\r\n",
    ] {
        assert!(parse_sdp(input, SdpParseFlags::empty()).is_err(), "{input}");
    }
}

#[test]
fn strict_mode_rejects_empty_lines_while_lenient_mode_skips_them() {
    let input = STRICT_VALID.replace("s=session\r\n", "s=session\r\n\r\n");
    assert!(parse_sdp(&input, SdpParseFlags::empty()).is_ok());
    assert!(parse_sdp(&input, SdpParseFlags::STRICT).is_err());

    let leading_blank = format!("\r\n{STRICT_VALID}");
    assert!(parse_sdp(&leading_blank, SdpParseFlags::empty()).is_err());
}

#[test]
fn unknown_lines_after_first_media_are_ignored_like_upstream() {
    let input = format!("{STRICT_VALID}x=ignored\r\ne=ignored@example.com\r\n");
    assert!(parse_sdp(&input, SdpParseFlags::empty()).is_ok());
    assert!(parse_sdp(&input, SdpParseFlags::STRICT).is_ok());
}

#[test]
fn numeric_fields_skip_ascii_whitespace_like_upstream() {
    let bandwidth =
        "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nb=AS: 64\r\nt=0 0\r\n";
    assert!(parse_sdp(bandwidth, SdpParseFlags::empty()).is_ok());
    assert!(parse_sdp(bandwidth, SdpParseFlags::STRICT).is_ok());

    let rtpmap = "m=audio 4000 RTP/AVP 0\r\na=rtpmap:0 PCMU/ 8000\r\n";
    let session = parse_sdp(rtpmap, SdpParseFlags::CONFIG).unwrap();
    assert_eq!(session.media[0].rtpmaps[0].rate, 8000);

    let initial_time_space =
        "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt= 0 0\r\n";
    assert!(parse_sdp(initial_time_space, SdpParseFlags::empty()).is_ok());
    assert!(parse_sdp(initial_time_space, SdpParseFlags::STRICT).is_ok());
}

#[test]
fn multicast_and_multiple_media_connections() {
    let input = "v=0\r\n\
o=user 1 2 IN IP4 192.0.2.1\r\n\
s=-\r\n\
c=IN IP4 224.0.0.1/127/4\r\n\
t=0 0\r\n\
m=video 5000 RTP/AVP 31\r\n\
c=IN IP4 224.0.0.2/127\r\n\
c=IN IP6 ff15::1/64\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    let session_connection = session.connection.as_ref().unwrap();
    assert_eq!(session_connection.ttl, 127);
    assert!(session_connection.multicast);
    assert_eq!(session_connection.groups, 4);

    let media = &session.media[0];
    assert_eq!(media.connections.len(), 2);
    assert_eq!(media.connections[0].address, "224.0.0.2");
    assert_eq!(media.connections[0].ttl, 127);
    assert_eq!(media.connections[1].addr_type, SdpAddrType::Ip6);
    assert_eq!(media.connections[1].ttl, 0);
    assert_eq!(media.connections[1].groups, 64);

    let output = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    assert!(output.contains("c=IN IP4 224.0.0.1/127/4\r\n"));
    assert!(output.contains("c=IN IP4 224.0.0.2/127\r\n"));
    assert!(output.contains("c=IN IP6 ff15::1/64\r\n"));
}

#[test]
fn ipv6_multicast_suffix_is_a_group_count_without_ttl() {
    let input = STRICT_VALID.replace("c=IN IP4 192.0.2.1", "c=IN IP6 ff15::101/300");
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    let connection = session.connection.as_ref().unwrap();
    assert_eq!(connection.ttl, 0);
    assert!(connection.multicast);
    assert_eq!(connection.groups, 300);
    assert!(print_sdp(&session, SdpPrintFlags::empty())
        .unwrap()
        .contains("c=IN IP6 ff15::101/300\r\n"));

    for suffix in ["0", "2/3"] {
        let input = STRICT_VALID.replace(
            "c=IN IP4 192.0.2.1",
            &format!("c=IN IP6 ff15::101/{suffix}"),
        );
        assert!(
            parse_sdp(input, SdpParseFlags::empty()).is_err(),
            "{suffix}"
        );
    }
}

#[test]
fn anynet_preserves_non_internet_connection_text() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=TN RFC2543 +1-555\r\nt=0 0\r\nm=audio 1 voice -\r\n";
    assert!(parse_sdp(input, SdpParseFlags::empty()).is_err());
    let session = parse_sdp(input, SdpParseFlags::ANYNET).unwrap();
    let connection = session.connection.as_ref().unwrap();
    assert_eq!(connection.net_type, SdpNetType::Unknown);
    assert_eq!(connection.addr_type, SdpAddrType::Unknown);
    assert_eq!(connection.address, "TN RFC2543 +1-555");
    assert_eq!(print_sdp(&session, SdpPrintFlags::empty()).unwrap(), input);
}

#[test]
fn charset_is_separate_from_session_attributes() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\na=charset:ISO-8859-1\r\na=lang:en\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.charset.as_deref(), Some("ISO-8859-1"));
    assert_eq!(session.attributes.len(), 1);
    assert_eq!(session.attributes[0].name, "lang");
    assert!(print_sdp(&session, SdpPrintFlags::empty())
        .unwrap()
        .contains("a=charset:ISO-8859-1\r\na=lang:en\r\n"));
}

#[test]
fn key_methods_and_materials() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nk=clear:secret\r\nm=audio 4000 RTP/AVP 0\r\nk=base64:AAE=\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.key.as_ref().unwrap().method, SdpKeyMethod::Clear);
    assert_eq!(
        session.key.as_ref().unwrap().material.as_deref(),
        Some("secret")
    );
    assert_eq!(
        session.media[0].key.as_ref().unwrap().method,
        SdpKeyMethod::Base64
    );

    let prompt =
        "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nk=prompt\r\n";
    let session = parse_sdp(prompt, SdpParseFlags::STRICT).unwrap();
    assert_eq!(session.key.as_ref().unwrap().method, SdpKeyMethod::Prompt);
    assert_eq!(session.key.as_ref().unwrap().material, None);
    assert_eq!(print_sdp(&session, SdpPrintFlags::empty()).unwrap(), prompt);

    let space_delimited = input.replace("k=clear:secret", "k=clear secret");
    let session = parse_sdp(&space_delimited, SdpParseFlags::empty()).unwrap();
    assert_eq!(
        session.key.as_ref().unwrap().material.as_deref(),
        Some("secret")
    );
    assert!(print_sdp(&session, SdpPrintFlags::empty())
        .unwrap()
        .contains("k=clear:secret\r\n"));
}

#[test]
fn leading_colons_are_part_of_attribute_and_key_values() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nk=clear::secret\r\na=foo::bar\r\nm=audio 4000 RTP/AVP 0\r\n";
    for flags in [SdpParseFlags::empty(), SdpParseFlags::STRICT] {
        let session = parse_sdp(input, flags).unwrap();
        assert_eq!(
            session.key.as_ref().unwrap().material.as_deref(),
            Some(":secret")
        );
        assert_eq!(
            sdp_attribute_find(&session.attributes, "foo")
                .unwrap()
                .value
                .as_deref(),
            Some(":bar")
        );
        assert_eq!(print_sdp(&session, SdpPrintFlags::empty()).unwrap(), input);
    }
}

#[test]
fn uri_and_unknown_key_methods_are_represented() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nk=uri:https://example.com/key\r\n";
    let session = parse_sdp(input, SdpParseFlags::STRICT).unwrap();
    assert_eq!(session.key.as_ref().unwrap().method, SdpKeyMethod::Uri);
    assert_eq!(print_sdp(&session, SdpPrintFlags::empty()).unwrap(), input);

    let unknown = input.replace("k=uri:https://example.com/key", "k=x-method:data");
    assert!(parse_sdp(&unknown, SdpParseFlags::STRICT).is_err());
    let session = parse_sdp(&unknown, SdpParseFlags::empty()).unwrap();
    let key = session.key.as_ref().unwrap();
    assert_eq!(key.method, SdpKeyMethod::Unknown);
    assert_eq!(key.method_name, "x-method");
    assert_eq!(key.material.as_deref(), Some("data"));
    assert_eq!(
        print_sdp(&session, SdpPrintFlags::empty()).unwrap(),
        unknown
    );
}

#[test]
fn repeat_and_zone_units_are_normalized_to_seconds() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=1 2\r\nr=7D 1H 0 1d\r\nz=2882844526 -1h 2898848070 30m\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    let repeat = &session.times[0].repeats[0];
    assert_eq!(repeat.interval, 7 * 24 * 60 * 60);
    assert_eq!(repeat.duration, 3600);
    assert_eq!(repeat.offsets, [0, 24 * 60 * 60]);
    let zone = session.times[0].zone.as_ref().unwrap();
    assert_eq!(zone.adjustments[0].offset, -3600);
    assert_eq!(zone.adjustments[1].offset, 1800);
}

#[test]
fn multiple_repeat_lines_are_preserved_for_each_time_block() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=1 2\r\nr=1h 30m 0\r\nr=2h 45m 15m\r\nz=10 -30m\r\n";
    let session = parse_sdp(input, SdpParseFlags::STRICT).unwrap();
    assert_eq!(session.times[0].repeats.len(), 2);
    assert_eq!(session.times[0].repeats[1].offsets, [900]);
    assert_eq!(print_sdp(&session, SdpPrintFlags::empty()).unwrap(), input);

    let zero_interval = input.replace("r=1h", "r=0h");
    assert!(parse_sdp(zero_interval, SdpParseFlags::STRICT).is_err());

    let missing_offsets = input.replace("r=1h 30m 0", "r=1h 30m");
    assert!(parse_sdp(&missing_offsets, SdpParseFlags::STRICT).is_err());
    assert!(parse_sdp(&missing_offsets, SdpParseFlags::empty()).is_ok());
}

#[test]
fn network_and_address_types_are_case_insensitive_like_upstream() {
    let input = "v=0\r\no=user 1 2 in ip4 192.0.2.1\r\ns=-\r\nc=in ip4 192.0.2.1\r\nt=0 0\r\n";
    assert!(parse_sdp(input, SdpParseFlags::STRICT).is_ok());
    assert!(parse_sdp(input, SdpParseFlags::empty()).is_ok());
}

#[test]
fn permissive_bare_rtp_is_canonicalized_to_rtp_avp() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP 0\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.media[0].proto, SdpProto::Rtp);
    assert_eq!(session.media[0].proto_name, "RTP/AVP");

    let strict = parse_sdp(input, SdpParseFlags::STRICT).unwrap();
    assert_eq!(strict.media[0].proto, SdpProto::Unknown);
}

#[test]
fn config_wildcard_payload_terminates_the_format_list() {
    let input = "m=* 0 RTP/AVP * 8\r\n";
    let session = parse_sdp(input, SdpParseFlags::CONFIG).unwrap();
    assert_eq!(session.media[0].rtpmaps.len(), 1);
    assert!(session.media[0].rtpmaps[0].any);

    let tab_after_wildcard = "m=* 0 RTP/AVP *\t8\r\n";
    assert!(parse_sdp(tab_after_wildcard, SdpParseFlags::CONFIG).is_err());
}

#[test]
fn unicode_input_is_handled_without_slice_panics() {
    let input =
        "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=ö Unicode name\r\nc=IÉ IP4 192.0.2.1\r\nt=0 0\r\n";
    assert!(parse_sdp(input, SdpParseFlags::empty()).is_err());
    assert!(parse_sdp(input, SdpParseFlags::ANYNET).is_ok());
    assert!(parse_sdp([0xff, 0xfe], SdpParseFlags::empty()).is_err());

    let mut terminated = input.as_bytes().to_vec();
    terminated.extend([0, 0xff, 0xfe]);
    assert!(parse_sdp(terminated, SdpParseFlags::ANYNET).is_ok());
}

#[test]
fn strict_rtpmap_requires_declared_payload_and_valid_syntax() {
    let unknown_payload = STRICT_VALID.replace(
        "m=audio 4000 RTP/AVP 0 8\r\n",
        "m=audio 4000 RTP/AVP 0 8\r\na=rtpmap:96 OPUS/48000/2\r\n",
    );
    assert!(parse_sdp(&unknown_payload, SdpParseFlags::STRICT).is_err());
    assert!(parse_sdp(unknown_payload, SdpParseFlags::empty()).is_ok());

    let malformed_rate = STRICT_VALID.replace(
        "m=audio 4000 RTP/AVP 0 8\r\n",
        "m=audio 4000 RTP/AVP 0 8\r\na=rtpmap:0 PCMU/not-a-rate\r\n",
    );
    assert!(parse_sdp(&malformed_rate, SdpParseFlags::STRICT).is_err());
    assert!(parse_sdp(malformed_rate, SdpParseFlags::empty()).is_err());
}

#[test]
fn rtpmap_and_fmtp_update_existing_payload_entries() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 96 0\r\na=rtpmap:96 opus/48000/2\r\na=fmtp:96 minptime=10;useinbandfec=1\r\n";
    let session = parse_sdp(input, SdpParseFlags::STRICT).unwrap();
    let rtpmaps = &session.media[0].rtpmaps;
    assert_eq!(rtpmaps[0].encoding, "opus");
    assert_eq!(rtpmaps[0].rate, 48000);
    assert_eq!(rtpmaps[0].params.as_deref(), Some("2"));
    assert_eq!(
        rtpmaps[0].fmtp.as_deref(),
        Some("minptime=10;useinbandfec=1")
    );
    assert!(!rtpmaps[0].predef);
    assert_eq!(rtpmaps[1].encoding, "PCMU");
}

#[test]
fn static_rtp_payload_defaults_cover_rfc3551_entries() {
    let expected = [
        (0, "PCMU", 8000),
        (1, "1016", 8000),
        (2, "G721", 8000),
        (3, "GSM", 8000),
        (4, "G723", 8000),
        (5, "DVI4", 8000),
        (6, "DVI4", 16000),
        (7, "LPC", 8000),
        (8, "PCMA", 8000),
        (9, "G722", 8000),
        (12, "QCELP", 8000),
        (13, "CN", 8000),
        (14, "MPA", 90000),
        (15, "G728", 8000),
        (16, "DVI4", 11025),
        (17, "DVI4", 22050),
        (18, "G729", 8000),
        (19, "CN", 8000),
        (25, "CelB", 90000),
        (26, "JPEG", 90000),
        (28, "nv", 90000),
        (31, "H261", 90000),
        (32, "MPV", 90000),
        (33, "MP2T", 90000),
        (34, "H263", 90000),
    ];
    for (pt, encoding, rate) in expected {
        let rtpmap = static_rtpmap(pt).unwrap();
        assert_eq!(rtpmap.encoding, encoding);
        assert_eq!(rtpmap.rate, rate);
        assert!(rtpmap.predef);
    }
    assert_eq!(static_rtpmap(10).unwrap().params.as_deref(), Some("2"));
    assert!(static_rtpmap(20).is_none());
    assert!(static_rtpmap(35).is_none());
}

#[test]
fn mode_attributes_are_interpreted_and_not_duplicated() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\na=sendonly\r\nm=audio 4000 RTP/AVP 0\r\na=recvonly\r\na=ptime:20\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.media[0].mode, SdpMode::RECVONLY);
    assert!(sdp_attribute_find(&session.media[0].attributes, "recvonly").is_none());
    assert_eq!(session.media[0].attributes.len(), 1);

    let output = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    assert!(output.contains("a=sendonly\r\n"));
    assert!(output.contains("a=recvonly\r\n"));
    assert_eq!(output.matches("a=recvonly").count(), 1);
}

#[test]
fn mode_manual_preserves_mode_attributes_as_attributes() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\na=sendonly\r\nm=audio 4000 RTP/AVP 0\r\na=recvonly\r\n";
    let session = parse_sdp(input, SdpParseFlags::MODE_MANUAL).unwrap();
    assert_eq!(session.media[0].mode, SdpMode::SENDRECV);
    assert!(sdp_attribute_find(&session.media[0].attributes, "recvonly").is_some());
    let output = print_sdp(&session, SdpPrintFlags::MODE_MANUAL).unwrap();
    assert_eq!(output, input);
}

#[test]
fn mode_0000_clears_receive_direction() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";
    let session = parse_sdp(input, SdpParseFlags::MODE_0000).unwrap();
    assert_eq!(session.media[0].mode, SdpMode::SENDONLY);
}

#[test]
fn permissive_token_delimiters_are_canonicalized_like_upstream() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nb=AS::64\r\nt=0 0\r\na=foo :bar\r\nm=audio 4000 RTP/AVP 96\r\na=rtpmap:96 OPUS //48000\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.bandwidths[0].value, 64);
    assert_eq!(
        sdp_attribute_find(&session.attributes, "foo")
            .unwrap()
            .value
            .as_deref(),
        Some("bar")
    );
    assert_eq!(session.media[0].rtpmaps[0].encoding, "OPUS");
    assert_eq!(session.media[0].rtpmaps[0].rate, 48000);
    assert!(parse_sdp(input, SdpParseFlags::STRICT).is_err());
}

#[test]
fn permissive_non_rtp_format_delimiters_are_canonicalized_like_upstream() {
    let input = "m=application 1 udp w/b\r\n";
    let session = parse_sdp(input, SdpParseFlags::CONFIG).unwrap();
    assert_eq!(session.media[0].formats, ["w", "b"]);
    assert!(print_sdp(&session, SdpPrintFlags::empty())
        .unwrap()
        .contains("m=application 1 udp w b\r\n"));
}

#[test]
fn extended_rtp_protocols_are_recognized() {
    for (wire, proto) in [
        ("UDP/TLS/RTP/SAVP", SdpProto::Srtp),
        ("RTP/SAVPF", SdpProto::ExtendedSrtp),
        ("UDP/TLS/RTP/SAVPF", SdpProto::ExtendedSrtp),
        ("RTP/AVPF", SdpProto::ExtendedRtp),
        ("UDP/RTP/AVPF", SdpProto::ExtendedRtp),
    ] {
        let input = format!(
            "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 {wire} 0\r\n"
        );
        let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
        assert_eq!(session.media[0].proto, proto, "{wire}");
        assert_eq!(session.media[0].proto_name, wire, "{wire}");
        assert!(
            print_sdp(&session, SdpPrintFlags::empty())
                .unwrap()
                .contains(&format!("m=audio 4000 {wire} 0\r\n")),
            "{wire}"
        );
        assert!(sdp_media_has_rtp(&session.media[0]), "{wire}");
        assert_eq!(
            sdp_media_uses_rtp(&session.media[0]),
            proto != SdpProto::ExtendedRtp,
            "{wire}"
        );
    }
}

#[test]
fn zero_port_media_preserves_bundle_and_codec_attributes() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\na=group:BUNDLE audio\r\nm=audio 0 UDP/TLS/RTP/SAVPF 96\r\na=bundle-only\r\na=mid:audio\r\na=rtpmap:96 opus/48000/2\r\na=fmtp:96 minptime=10\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    let media = &session.media[0];
    assert!(media.rejected);
    assert_eq!(media.mode, SdpMode::INACTIVE);
    assert!(sdp_attribute_find(&media.attributes, "bundle-only").is_some());
    assert_eq!(
        sdp_attribute_find(&media.attributes, "mid")
            .unwrap()
            .value
            .as_deref(),
        Some("audio")
    );
    assert_eq!(media.rtpmaps[0].encoding, "opus");
    assert_eq!(media.rtpmaps[0].fmtp.as_deref(), Some("minptime=10"));

    let printed = print_sdp(&session, SdpPrintFlags::empty()).unwrap();
    assert!(printed.contains("a=bundle-only\r\n"));
    assert!(printed.contains("a=mid:audio\r\n"));
    assert!(printed.contains("a=rtpmap:96 opus/48000/2\r\n"));
}

#[test]
fn zero_port_config_media_with_direction_attribute_is_inactive() {
    let input = "m=audio 0 RTP/AVP 0\r\na=recvonly\r\n";
    let session = parse_sdp(input, SdpParseFlags::CONFIG).unwrap();
    assert!(!session.media[0].rejected);
    assert_eq!(session.media[0].mode, SdpMode::INACTIVE);
}

#[test]
fn non_rtp_formats_remain_formats() {
    let input = "v=0\r\no=user 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=application 32416 udp wb\r\n";
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.media[0].media_type, SdpMediaType::Application);
    assert_eq!(session.media[0].formats, ["wb"]);
    assert!(session.media[0].rtpmaps.is_empty());
}

#[test]
fn nul_terminates_input_like_the_c_parser() {
    let mut input = STRICT_VALID.as_bytes().to_vec();
    input.push(0);
    input.extend_from_slice(b"this suffix is ignored");
    let session = parse_sdp(input, SdpParseFlags::empty()).unwrap();
    assert_eq!(session.subject.as_deref(), Some("session"));
}
