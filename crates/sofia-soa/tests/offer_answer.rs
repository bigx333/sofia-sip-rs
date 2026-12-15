//! Offer/answer behavior tests ported from upstream Sofia-SIP
//! `libsofia-sip-ua/soa/test_soa.c` at commit
//! `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`.
//!
//! The assertions are behavioral rather than line-for-line translations of
//! the C test harness. In particular, ownership, state preconditions, and
//! rollback are exercised through the safe Rust API.

use sofia_sdp::{SdpMediaType, SdpSession};
use sofia_soa::{
    SoaConfig, SoaMediaActivity, SoaMediaStatus, SoaRtpSelect, SoaRtpSort, SoaSession, SoaState,
};

fn config(address: &str) -> SoaConfig {
    SoaConfig {
        local_address: Some(address.to_owned()),
        ..SoaConfig::default()
    }
}

fn endpoint(address: &str, user_sdp: &str) -> SoaSession {
    let mut session = SoaSession::new(config(address)).unwrap();
    session.set_user_sdp(user_sdp).unwrap();
    session
}

fn complete_roundtrip(offerer: &mut SoaSession, answerer: &mut SoaSession) -> (String, String) {
    offerer.generate_offer().unwrap();
    let offer = offerer.local_sdp_str().unwrap().to_owned();
    answerer.set_remote_sdp(offer.clone()).unwrap();
    answerer.generate_answer().unwrap();
    let answer = answerer.local_sdp_str().unwrap().to_owned();
    offerer.set_remote_sdp(answer.clone()).unwrap();
    offerer.process_answer().unwrap();
    assert!(offerer.is_complete());
    assert!(answerer.is_complete());
    (offer, answer)
}

fn media(session: &SdpSession, index: usize) -> &sofia_sdp::SdpMedia {
    &session.media[index]
}

fn rtp_encodings(session: &SdpSession, media_index: usize) -> Vec<String> {
    session.media[media_index]
        .rtpmaps
        .iter()
        .map(|rtpmap| rtpmap.encoding.clone())
        .collect()
}

#[test]
fn default_configuration_matches_upstream_static_engine() {
    let config = SoaConfig::default();
    assert_eq!(config.af, sofia_soa::SoaAddressFamily::Any);
    assert!(config.local_address.is_none());
    assert!(config.hold.is_none());
    assert_eq!(config.rtp_select, SoaRtpSelect::Single);
    assert_eq!(config.rtp_sort, SoaRtpSort::Default);
    assert!(config.select_codecs);
    assert!(!config.rtp_mismatch);
    assert!(!config.ordered_user);
    assert!(!config.reuse_rejected);
    assert!(!config.srtp.enable);
    assert!(!config.srtp.confidentiality);
    assert!(!config.srtp.integrity);
    assert!(config.tag_audio_aux.is_none());
}

#[test]
fn initial_offer_answer_completes_and_inherits_connection() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 8 0\n");

    assert_eq!(a.state(), SoaState::Idle);
    let (offer, answer) = complete_roundtrip(&mut a, &mut b);

    assert!(offer.contains("m=audio 5008 RTP/AVP 0 8"));
    assert!(offer.contains("c=IN IP4 127.0.0.2"));
    assert!(answer.contains("c=IN IP4 127.0.0.3"));
    assert_eq!(a.state(), SoaState::Completed);
    assert_eq!(b.state(), SoaState::Completed);
    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendRecv);
    assert_eq!(
        a.local_media_status(SdpMediaType::Audio),
        SoaMediaStatus::Active
    );
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::SendRecv);
    assert_eq!(b.is_audio_active(), SoaMediaActivity::SendRecv);
    assert_eq!(b.is_remote_audio_active(), SoaMediaActivity::SendRecv);
    assert!(a.session_version().is_some());
    assert!(b.session_version().is_some());
}

#[test]
fn reinvite_codec_change_renegotiates_and_bumps_origin_version() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut a, &mut b);
    let initial_version = a.session_version().unwrap();

    a.set_user_sdp(
        "m=audio 5008 RTP/AVP 0 8 96\r\n\
         a=rtpmap:96 G729/8000\r\n",
    )
    .unwrap();
    b.set_user_sdp(
        "m=audio 5004 RTP/AVP 18 0 8\r\n\
         a=rtpmap:18 G729/8000\r\n",
    )
    .unwrap();
    let (offer, _) = complete_roundtrip(&mut a, &mut b);

    assert!(offer.contains("G729"));
    assert!(a.session_version().unwrap() != initial_version);
    let local = a.local_sdp().unwrap();
    assert!(rtp_encodings(local, 0).iter().any(|codec| codec == "G729"));
}

#[test]
fn hold_inactive_and_resume_use_rfc3264_direction_attributes() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 8 0\n");
    complete_roundtrip(&mut a, &mut b);

    a.set_hold(Some("*"));
    let (offer, answer) = complete_roundtrip(&mut a, &mut b);
    assert!(offer.contains("a=sendonly"));
    assert!(answer.contains("a=recvonly"));
    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendOnly);
    assert_eq!(
        a.local_media_status(SdpMediaType::Audio),
        SoaMediaStatus::Hold
    );
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::SendOnly);
    assert_eq!(b.is_audio_active(), SoaMediaActivity::RecvOnly);

    a.set_hold(Some("#"));
    let (offer, answer) = complete_roundtrip(&mut a, &mut b);
    assert!(offer.contains("a=inactive"));
    assert!(answer.contains("a=inactive"));
    assert_eq!(a.is_audio_active(), SoaMediaActivity::Inactive);
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::Inactive);

    a.set_hold(None);
    let (offer, answer) = complete_roundtrip(&mut a, &mut b);
    assert!(!offer.contains("a=sendonly"));
    assert!(!offer.contains("a=inactive"));
    assert!(!answer.contains("a=recvonly"));
    assert!(!answer.contains("a=inactive"));
    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendRecv);
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::SendRecv);
}

#[test]
fn origin_version_uses_user_seed_and_only_bumps_for_changed_offers() {
    let mut a = endpoint(
        "127.0.0.2",
        "o=alice 1234 42 IN IP4 127.0.0.2\r\nm=audio 5008 RTP/AVP 0 8\r\n",
    );
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    a.update_config(|config| config.rtp_select = SoaRtpSelect::All);
    b.update_config(|config| config.rtp_select = SoaRtpSelect::All);
    complete_roundtrip(&mut a, &mut b);
    let negotiated_sdp = a.local_sdp_str().unwrap().to_owned();
    let first = a.session_version().unwrap();
    assert_eq!(first, 42);

    a.generate_offer().unwrap();
    assert_eq!(a.session_version().unwrap(), first);
    assert_eq!(a.local_sdp_str().unwrap(), negotiated_sdp);
    a.process_reject().unwrap();

    a.set_user_sdp(
        "o=alice 1234 42 IN IP4 127.0.0.2\r\n\
         m=audio 5008 RTP/AVP 0 8\r\n\
         m=video 5010 RTP/AVP 34\r\n",
    )
    .unwrap();
    a.generate_offer().unwrap();
    assert_eq!(a.session_version().unwrap(), first + 1);
}

#[test]
fn codec_narrowing_makes_the_next_offer_a_new_version() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0\r\n");
    complete_roundtrip(&mut a, &mut b);
    let first_version = a.session_version().unwrap();
    assert_eq!(rtp_encodings(a.local_sdp().unwrap(), 0), ["PCMU"]);

    a.generate_offer().unwrap();
    assert_eq!(a.session_version().unwrap(), first_version + 1);
    assert_eq!(rtp_encodings(a.local_sdp().unwrap(), 0), ["PCMU"]);
}

#[test]
fn rejected_offer_versions_are_not_reused() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut a, &mut b);
    let established_version = a.session_version().unwrap();

    a.set_user_sdp("m=audio 5008 RTP/AVP 0 8\r\nm=video 5010 RTP/AVP 34\r\n")
        .unwrap();
    a.generate_offer().unwrap();
    let rejected_version = a.session_version().unwrap();
    assert!(rejected_version > established_version);
    a.process_reject().unwrap();

    a.set_user_sdp("m=audio 5008 RTP/AVP 0 8\r\n").unwrap();
    a.generate_offer().unwrap();
    assert_eq!(a.session_version().unwrap(), rejected_version + 1);
}

#[test]
fn changed_session_ice_credentials_are_inherited_by_next_offer() {
    let mut a = endpoint(
        "127.0.0.2",
        "a=ice-ufrag:oldufrag\r\n\
         a=ice-pwd:old-password\r\n\
         m=audio 5008 RTP/AVP 0 8\r\n",
    );
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut a, &mut b);
    assert!(a.local_sdp_str().unwrap().contains("a=ice-ufrag:oldufrag"));

    a.set_user_sdp(
        "a=ice-ufrag:newufrag\r\n\
         a=ice-pwd:new-password\r\n\
         m=audio 5008 RTP/AVP 0 8\r\n",
    )
    .unwrap();
    let (offer, _) = complete_roundtrip(&mut a, &mut b);
    assert!(offer.contains("a=ice-ufrag:newufrag"));
    assert!(offer.contains("a=ice-pwd:new-password"));
    assert!(!offer.contains("oldufrag"));
    assert!(!offer.contains("old-password"));
}

#[test]
fn changed_user_connection_is_inherited_by_next_offer() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut a, &mut b);
    assert_eq!(
        a.local_sdp().unwrap().connection.as_ref().unwrap().address,
        "127.0.0.2"
    );

    a.set_user_sdp("c=IN IP4 127.0.0.9\r\nm=audio 5008 RTP/AVP 0 8\r\n")
        .unwrap();
    complete_roundtrip(&mut a, &mut b);
    assert_eq!(
        a.local_sdp().unwrap().connection.as_ref().unwrap().address,
        "127.0.0.9"
    );
}

#[test]
fn answerer_retains_local_inactive_hold_when_remote_reoffers_sendrecv() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 8 0\n");
    complete_roundtrip(&mut a, &mut b);

    a.set_hold(Some("#"));
    complete_roundtrip(&mut a, &mut b);
    assert_eq!(a.is_audio_active(), SoaMediaActivity::Inactive);
    assert_eq!(b.is_audio_active(), SoaMediaActivity::Inactive);

    b.generate_offer().unwrap();
    let offer = b.local_sdp_str().unwrap().to_owned();
    assert!(!offer.contains("a=inactive"));
    a.set_remote_sdp(offer).unwrap();
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::SendRecv);
    a.generate_answer().unwrap();
    let answer = a.local_sdp_str().unwrap().to_owned();
    assert!(answer.contains("a=inactive"));
    assert_eq!(a.is_audio_active(), SoaMediaActivity::Inactive);
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::Inactive);
    b.set_remote_sdp(answer).unwrap();
    b.process_answer().unwrap();
    assert_eq!(b.is_audio_active(), SoaMediaActivity::Inactive);
    assert_eq!(b.is_remote_audio_active(), SoaMediaActivity::Inactive);
}

#[test]
fn user_direction_preferences_constrain_answers_and_processed_modes() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 8 0\n");
    complete_roundtrip(&mut a, &mut b);

    a.set_hold(Some("*"));
    a.generate_offer().unwrap();
    let offer = a.local_sdp_str().unwrap().to_owned();
    b.set_user_sdp("m=audio 5004 RTP/AVP 8 0\na=inactive\n")
        .unwrap();
    b.set_remote_sdp(offer).unwrap();
    b.generate_answer().unwrap();
    let answer = b.local_sdp_str().unwrap().to_owned();
    assert!(answer.contains("a=inactive"));
    a.set_remote_sdp(answer).unwrap();
    a.process_answer().unwrap();
    assert_eq!(a.is_audio_active(), SoaMediaActivity::Inactive);
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::Inactive);

    a.set_hold(None);
    a.generate_offer().unwrap();
    let offer = a.local_sdp_str().unwrap().to_owned();
    assert!(!offer.contains("a=sendonly"));
    b.set_user_sdp("m=audio 5004 RTP/AVP 8 0\na=sendonly\n")
        .unwrap();
    b.set_remote_sdp(offer).unwrap();
    b.generate_answer().unwrap();
    let answer = b.local_sdp_str().unwrap().to_owned();
    assert!(answer.contains("a=sendonly"));
    a.set_remote_sdp(answer).unwrap();
    a.process_answer().unwrap();
    assert_eq!(a.is_audio_active(), SoaMediaActivity::RecvOnly);
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::RecvOnly);
    assert_eq!(b.is_audio_active(), SoaMediaActivity::SendOnly);
}

#[test]
fn recvonly_templates_and_answers_never_enable_sending() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\na=recvonly\r\n");

    complete_roundtrip(&mut a, &mut b);
    assert_eq!(
        b.local_sdp().unwrap().media[0].mode,
        sofia_sdp::SdpMode::RECVONLY
    );
    assert_eq!(
        a.local_sdp().unwrap().media[0].mode,
        sofia_sdp::SdpMode::SENDONLY
    );
    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendOnly);
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::SendOnly);
    assert_eq!(b.is_audio_active(), SoaMediaActivity::RecvOnly);
    assert_eq!(b.is_remote_audio_active(), SoaMediaActivity::RecvOnly);
}

#[test]
fn media_specific_hold_affects_only_the_named_media_type() {
    let mut a = endpoint(
        "127.0.0.2",
        "m=audio 5008 RTP/AVP 0 8\r\nm=video 5010 RTP/AVP 34\r\n",
    );
    let mut b = endpoint(
        "127.0.0.3",
        "m=audio 5004 RTP/AVP 0 8\r\nm=video 5006 RTP/AVP 34\r\n",
    );
    complete_roundtrip(&mut a, &mut b);

    a.set_hold(Some("audio"));
    complete_roundtrip(&mut a, &mut b);
    let local = a.local_sdp().unwrap();
    assert_eq!(local.media[0].mode, sofia_sdp::SdpMode::SENDONLY);
    assert_eq!(local.media[1].mode, sofia_sdp::SdpMode::SENDRECV);

    a.set_hold(Some("audio=inactive"));
    complete_roundtrip(&mut a, &mut b);
    let local = a.local_sdp().unwrap();
    assert_eq!(local.media[0].mode, sofia_sdp::SdpMode::INACTIVE);
    assert_eq!(local.media[1].mode, sofia_sdp::SdpMode::SENDRECV);
}

#[test]
fn zero_connection_offer_is_interpreted_as_hold() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 8 0\n");
    complete_roundtrip(&mut a, &mut b);

    a.set_hold(Some("*"));
    a.generate_offer().unwrap();
    let offer = a
        .local_sdp_str()
        .unwrap()
        .replace("c=IN IP4 127.0.0.2", "c=IN IP4 0.0.0.0")
        .replace("a=sendonly\r\n", "");
    b.set_remote_sdp(offer).unwrap();
    b.generate_answer().unwrap();
    let answer = b.local_sdp_str().unwrap().to_owned();
    a.set_remote_sdp(answer).unwrap();
    a.process_answer().unwrap();

    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendOnly);
    assert_eq!(b.is_audio_active(), SoaMediaActivity::RecvOnly);
}

#[test]
fn media_addition_is_rejected_until_a_common_codec_exists() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut a, &mut b);

    a.set_user_sdp(
        "m=audio 5008 RTP/AVP 0 8\r\n\
         m=video 5010 RTP/AVP 31\r\n",
    )
    .unwrap();
    let (offer, answer) = complete_roundtrip(&mut a, &mut b);
    assert!(offer.contains("m=video 5010"));
    assert!(answer.contains("m=video 0"));
    assert_eq!(a.is_video_active(), SoaMediaActivity::Rejected);
    assert_eq!(b.is_video_active(), SoaMediaActivity::Rejected);
    assert!(a.local_sdp().unwrap().media[1].rejected);

    a.set_user_sdp(
        "m=audio 5008 RTP/AVP 0 8\r\n\
         m=video 5010 RTP/AVP 31 34\r\n",
    )
    .unwrap();
    b.set_user_sdp(
        "m=audio 5004 RTP/AVP 0 8\r\n\
         m=video 5006 RTP/AVP 34\r\n",
    )
    .unwrap();
    let (_, answer) = complete_roundtrip(&mut a, &mut b);
    assert!(answer.contains("m=video 5006"));
    assert_eq!(a.is_video_active(), SoaMediaActivity::SendRecv);
    assert_eq!(b.is_video_active(), SoaMediaActivity::SendRecv);
    assert_eq!(rtp_encodings(a.local_sdp().unwrap(), 1), ["H263"]);
    assert_eq!(rtp_encodings(b.local_sdp().unwrap(), 1), ["H263"]);
}

#[test]
fn rejected_offer_rolls_back_local_description_and_mappings() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut a, &mut b);
    let before = a.local_sdp().unwrap().clone();
    let before_text = a.local_sdp_str().unwrap().to_owned();
    let before_version = a.session_version().unwrap();

    a.set_user_sdp(
        "m=audio 5008 RTP/AVP 0 8\r\n\
         m=video 5010 RTP/AVP 34\r\n",
    )
    .unwrap();
    a.generate_offer().unwrap();
    assert_eq!(a.local_sdp().unwrap().media.len(), 2);
    assert_ne!(a.session_version().unwrap(), before_version);

    a.process_reject().unwrap();
    assert_eq!(a.local_sdp().unwrap(), &before);
    assert_eq!(a.local_sdp_str().unwrap(), before_text);
    assert_eq!(a.session_version().unwrap(), before_version);
    assert_eq!(a.local_sdp().unwrap().media.len(), 1);
    assert_eq!(a.state(), SoaState::Completed);

    // The rollback mapping must still allow the previously negotiated audio
    // stream to be reused correctly by a subsequent offer once the
    // application withdraws the rejected video addition from its template.
    a.set_user_sdp("m=audio 5008 RTP/AVP 0 8\r\n").unwrap();
    let (_, first_answer) = complete_roundtrip(&mut a, &mut b);
    eprintln!("first answer:\n{first_answer}");
    assert_eq!(a.local_sdp().unwrap().media.len(), 1);
    assert!(!a.local_sdp().unwrap().media[0].rejected);
}

#[test]
fn capability_sdp_is_canonicalized_with_zero_ports() {
    let mut session = SoaSession::new(config("127.0.0.2")).unwrap();
    assert!(session
        .set_capability_sdp("m=audio 5004 RTP/AVP 0 8\r\n")
        .unwrap());

    let caps = session.capability_sdp().unwrap();
    assert_eq!(caps.media[0].port, 0);
    assert!(caps.origin.is_some());
    assert_eq!(caps.subject.as_deref(), Some("-"));
    assert_eq!(caps.times.len(), 1);
    let printed = session.capability_sdp_str().unwrap();
    assert!(printed.contains("m=audio 0 RTP/AVP"));
    assert!(printed.contains("t=0 0"));
}

#[test]
fn constructor_applies_user_sdp_as_default_capability_template() {
    let session = SoaSession::new(SoaConfig {
        local_address: Some("127.0.0.2".to_owned()),
        user_sdp: Some("m=audio 5004 RTP/AVP 0 8\r\n".to_owned()),
        ..SoaConfig::default()
    })
    .unwrap();

    assert!(session.user_sdp().is_some());
    assert!(session.capability_sdp().is_some());
    assert_eq!(session.capability_sdp().unwrap().media[0].port, 0);
}

#[test]
fn auxiliary_dtmf_and_cn_codecs_survive_single_codec_selection() {
    let mut a = endpoint(
        "127.0.0.2",
        "m=audio 5008 RTP/AVP 0 8 96 3 127\r\n\
         a=rtpmap:96 G729/8000\r\n\
         a=rtpmap:127 CN/8000\r\n",
    );
    a.update_config(|config| {
        config.tag_audio_aux = Some("cn telephone-event".to_owned());
        config.rtp_select = SoaRtpSelect::All;
        config.rtp_sort = SoaRtpSort::Remote;
    });

    let mut b = endpoint(
        "127.0.0.3",
        "m=audio 5004 RTP/AVP 96 3 97 111\r\n\
         a=rtpmap:96 G7231/8000\r\n\
         a=rtpmap:97 G729/8000\r\n\
         a=rtpmap:111 telephone-event/8000\r\n\
         a=fmtp:111 0-15\r\n",
    );
    b.update_config(|config| {
        config.tag_audio_aux = Some("cn telephone-event".to_owned());
        config.rtp_select = SoaRtpSelect::Single;
        config.rtp_sort = SoaRtpSort::Local;
    });

    let (_, answer) = complete_roundtrip(&mut a, &mut b);
    assert!(answer.contains("telephone-event"));
    assert!(answer.contains("a=fmtp:111 0-15"));

    let b_codecs = rtp_encodings(b.local_sdp().unwrap(), 0);
    assert!(b_codecs.iter().any(|codec| codec == "telephone-event"));
    assert_eq!(
        b_codecs
            .iter()
            .filter(|codec| codec.as_str() != "telephone-event" && codec.as_str() != "CN")
            .count(),
        1
    );

    let a_codecs = rtp_encodings(a.local_sdp().unwrap(), 0);
    assert!(a_codecs.iter().any(|codec| codec == "CN"));
}

#[test]
fn codec_preference_selection_matches_upstream_sofia() {
    let a_user = "v=0\r\n\
                  o=left 219498671 2 IN IP4 127.0.0.2\r\n\
                  c=IN IP4 127.0.0.2\r\n\
                  m=audio 5008 RTP/AVP 0 8 96 3 127\r\n\
                  a=rtpmap:96 G729/8000\r\n\
                  a=rtpmap:127 CN/8000\r\n";
    let b_user = "v=0\r\n\
                  o=right 219498672 2 IN IP4 127.0.0.3\r\n\
                  c=IN IP4 127.0.0.3\r\n\
                  m=audio 5004 RTP/AVP 96 3 97 111\r\n\
                  a=rtpmap:96 G7231/8000\r\n\
                  a=rtpmap:97 G729/8000\r\n\
                  a=rtpmap:111 telephone-event/8000\r\n\
                  a=fmtp:111 0-15\r\n";

    let mut a = endpoint("127.0.0.2", a_user);
    a.update_config(|config| {
        config.tag_audio_aux = Some("cn telephone-event".to_owned());
        config.rtp_sort = SoaRtpSort::Remote;
        config.rtp_select = SoaRtpSelect::All;
    });
    let mut b = endpoint("127.0.0.3", b_user);
    b.update_config(|config| {
        config.tag_audio_aux = Some("cn telephone-event".to_owned());
        config.rtp_sort = SoaRtpSort::Local;
        config.rtp_select = SoaRtpSelect::Common;
    });

    complete_roundtrip(&mut a, &mut b);
    assert_eq!(
        rtp_encodings(a.local_sdp().unwrap(), 0),
        ["GSM", "G729", "PCMU", "PCMA", "CN"]
    );
    assert_eq!(
        rtp_encodings(b.local_sdp().unwrap(), 0),
        ["GSM", "G729", "telephone-event"]
    );
    assert_eq!(b.local_sdp().unwrap().media[0].rtpmaps[2].pt, 111);

    a.set_user_sdp(
        "v=0\r\n\
         o=left 219498671 2 IN IP4 127.0.0.2\r\n\
         c=IN IP4 127.0.0.2\r\n\
         m=audio 5008 RTP/AVP 0 8 97 96 127\r\n\
         a=rtpmap:96 G729/8000\r\n\
         a=rtpmap:97 GSM/8000\r\n\
         a=rtpmap:127 CN/8000\r\n",
    )
    .unwrap();
    a.update_config(|config| config.rtp_select = SoaRtpSelect::Common);
    b.update_config(|config| config.rtp_select = SoaRtpSelect::Single);

    complete_roundtrip(&mut a, &mut b);
    assert_eq!(rtp_encodings(a.local_sdp().unwrap(), 0), ["GSM", "CN"]);
    assert_eq!(
        rtp_encodings(b.local_sdp().unwrap(), 0),
        ["GSM", "telephone-event"]
    );
    assert_eq!(a.local_sdp().unwrap().media[0].rtpmaps[0].pt, 97);
    assert_eq!(a.local_sdp().unwrap().media[0].rtpmaps[1].pt, 127);
}

#[test]
fn select_codecs_false_preserves_full_local_codec_list() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    b.update_config(|config| config.select_codecs = false);

    complete_roundtrip(&mut a, &mut b);
    assert_eq!(rtp_encodings(b.local_sdp().unwrap(), 0), ["PCMU", "PCMA"]);
}

#[test]
fn media_without_common_codecs_is_rejected_with_supported_codecs_listed() {
    let mut a = endpoint(
        "127.0.0.2",
        "m=audio 5008 RTP/AVP 0 8 97\r\na=rtpmap:97 GSM/8000\r\n",
    );
    let mut b = endpoint(
        "127.0.0.3",
        "m=audio 5004 RTP/AVP 96 97\r\n\
         a=rtpmap:96 G7231/8000\r\n\
         a=rtpmap:97 G729/8000\r\n",
    );

    let (_, answer) = complete_roundtrip(&mut a, &mut b);
    assert!(answer.contains("m=audio 0 RTP/AVP"));
    assert_eq!(a.is_audio_active(), SoaMediaActivity::Rejected);
    assert_eq!(b.is_audio_active(), SoaMediaActivity::Rejected);

    let media = media(b.local_sdp().unwrap(), 0);
    assert!(media.rejected);
    let codecs = rtp_encodings(b.local_sdp().unwrap(), 0);
    assert_eq!(codecs, ["G7231", "G729"]);
    assert_eq!(media.rtpmaps[0].pt, 96);
    assert_eq!(media.rtpmaps[1].pt, 98);

    // Adding a common codec upgrades the existing rejected slot on a later
    // re-INVITE rather than appending a replacement media line.
    a.set_user_sdp(
        "m=audio 5008 RTP/AVP 0 8 97 96\r\n\
         a=rtpmap:97 GSM/8000\r\n\
         a=rtpmap:96 G729/8000\r\n",
    )
    .unwrap();
    complete_roundtrip(&mut a, &mut b);
    assert_eq!(a.local_sdp().unwrap().media.len(), 1);
    assert!(!a.local_sdp().unwrap().media[0].rejected);
    assert!(!b.local_sdp().unwrap().media[0].rejected);
    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendRecv);
    assert!(rtp_encodings(a.local_sdp().unwrap(), 0).contains(&"G729".to_owned()));
}

#[test]
fn rtp_mismatch_policy_can_accept_media_without_common_codecs() {
    let mut a = endpoint(
        "127.0.0.2",
        "m=audio 5008 RTP/AVP 0 8 97\r\na=rtpmap:97 GSM/8000\r\n",
    );
    let mut b = endpoint(
        "127.0.0.3",
        "m=audio 5004 RTP/AVP 96 97\r\n\
         a=rtpmap:96 G7231/8000\r\n\
         a=rtpmap:97 G729/8000\r\n",
    );
    a.update_config(|config| config.rtp_mismatch = true);
    b.update_config(|config| config.rtp_mismatch = true);

    complete_roundtrip(&mut a, &mut b);
    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendRecv);
    assert_eq!(b.is_audio_active(), SoaMediaActivity::SendRecv);
    assert!(!b.local_sdp().unwrap().media[0].rejected);
}

#[test]
fn structured_media_with_default_proto_name_matches_standard_rtp() {
    let mut template = sofia_sdp::parse_sdp(
        "v=0\r\n\
         o=b 1 1 IN IP4 127.0.0.3\r\n\
         s=-\r\n\
         c=IN IP4 127.0.0.3\r\n\
         t=0 0\r\n\
         m=audio 5004 RTP/AVP 0\r\n",
        sofia_sdp::SdpParseFlags::STRICT,
    )
    .unwrap();
    template.media[0].proto_name.clear();

    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0\r\n");
    b.set_user_sdp(&template).unwrap();
    complete_roundtrip(&mut a, &mut b);
    assert!(!b.local_sdp().unwrap().media[0].rejected);
    assert_eq!(
        b.local_sdp().unwrap().media[0].proto,
        sofia_sdp::SdpProto::Rtp
    );
}

#[test]
fn avpf_media_without_common_codecs_is_rejected() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVPF 0\r\n");
    let mut b = endpoint(
        "127.0.0.3",
        "m=audio 5004 RTP/AVPF 97\r\na=rtpmap:97 G729/8000\r\n",
    );

    complete_roundtrip(&mut a, &mut b);
    assert!(b.local_sdp().unwrap().media[0].rejected);
    assert_eq!(b.local_sdp().unwrap().media[0].port, 0);
}

#[test]
fn dtls_srtp_does_not_match_plain_srtp_transport() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 UDP/TLS/RTP/SAVP 0\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/SAVP 0\r\n");

    complete_roundtrip(&mut a, &mut b);
    assert!(b.local_sdp().unwrap().media[0].rejected);
    assert_eq!(b.local_sdp().unwrap().media[0].port, 0);
}

#[test]
fn media_transport_mismatch_is_rejected_without_disturbing_matching_slots() {
    let mut a = endpoint(
        "127.0.0.2",
        "m=audio 5008 RTP/AVP 0 8\r\n\
         m=audio 5012 RTP/SAVP 0 8\r\n\
         m=video 5010 RTP/AVP 34\r\n",
    );
    let mut b = endpoint(
        "127.0.0.3",
        "m=audio 5004 RTP/AVP 0 8\r\n\
         m=video 5006 RTP/AVP 34\r\n",
    );

    let (_, answer) = complete_roundtrip(&mut a, &mut b);
    assert!(answer.contains("m=audio 5004 RTP/AVP"));
    assert!(answer.contains("m=audio 0 RTP/SAVP"));
    assert!(answer.contains("m=video 5006 RTP/AVP"));

    let a_local = a.local_sdp().unwrap();
    assert!(!a_local.media[0].rejected);
    assert!(a_local.media[1].rejected);
    assert!(!a_local.media[2].rejected);
    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendRecv);
    assert_eq!(a.is_video_active(), SoaMediaActivity::SendRecv);
}

#[test]
fn unordered_user_media_reordering_preserves_existing_slot_positions() {
    let mut a = endpoint(
        "127.0.0.2",
        "m=audio 5008 RTP/AVP 0 8\r\nm=video 5010 RTP/AVP 34\r\n",
    );
    let mut b = endpoint(
        "127.0.0.3",
        "m=audio 5004 RTP/AVP 0 8\r\nm=video 5006 RTP/AVP 34\r\n",
    );
    complete_roundtrip(&mut a, &mut b);

    a.set_user_sdp("m=video 5010 RTP/AVP 34\r\nm=audio 5008 RTP/AVP 0 8\r\n")
        .unwrap();
    a.generate_offer().unwrap();
    let local = a.local_sdp().unwrap();
    assert_eq!(local.media[0].media_type, SdpMediaType::Audio);
    assert_eq!(local.media[1].media_type, SdpMediaType::Video);
    assert!(!local.media[0].rejected);
    assert!(!local.media[1].rejected);
}

#[test]
fn ordered_user_media_can_replace_audio_with_t38_image() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    a.update_config(|config| config.ordered_user = true);
    let mut b = endpoint(
        "127.0.0.3",
        "m=audio 5004 RTP/AVP 0 8\r\n\
         m=image 5556 UDPTL t38\r\n\
         a=T38FaxVersion:0\r\n",
    );
    complete_roundtrip(&mut a, &mut b);

    a.set_user_sdp(
        "m=image 16384 UDPTL t38\r\n\
         a=T38FaxVersion:0\r\n\
         a=T38MaxBitRate:9600\r\n",
    )
    .unwrap();
    complete_roundtrip(&mut a, &mut b);

    for session in [a.local_sdp().unwrap(), b.local_sdp().unwrap()] {
        let media = media(session, 0);
        assert_eq!(media.media_type, SdpMediaType::Image);
        assert_eq!(media.proto, sofia_sdp::SdpProto::Udptl);
        assert_eq!(media.formats, ["t38"]);
        assert!(!media.rejected);
    }
    assert_eq!(a.is_audio_active(), SoaMediaActivity::Disabled);

    // The same ordered slot can be downgraded back to audio on a later
    // re-INVITE without changing its media-line position.
    a.set_user_sdp("m=audio 5008 RTP/AVP 0 8\r\n").unwrap();
    complete_roundtrip(&mut a, &mut b);
    for session in [a.local_sdp().unwrap(), b.local_sdp().unwrap()] {
        let media = media(session, 0);
        assert_eq!(media.media_type, SdpMediaType::Audio);
        assert_eq!(media.proto, sofia_sdp::SdpProto::Rtp);
        assert!(!media.rejected);
    }
    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendRecv);
}

#[test]
fn user_media_at_port_zero_negotiates_as_rejected() {
    let mut a = endpoint(
        "127.0.0.2",
        "m=audio 5008 RTP/AVP 0 8 97\r\na=rtpmap:97 GSM/8000\n",
    );
    let mut b = endpoint(
        "127.0.0.3",
        "m=audio 0 RTP/AVP 96 97\n\
         a=rtpmap:96 G7231/8000\n\
         a=rtpmap:97 G729/8000\n",
    );

    let (_, answer) = complete_roundtrip(&mut a, &mut b);
    assert!(answer.contains("m=audio 0 RTP/AVP"));
    assert!(a.local_sdp().unwrap().media[0].rejected);
    assert_eq!(a.is_audio_active(), SoaMediaActivity::Rejected);
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::Rejected);
}

#[test]
fn removed_media_slots_are_rejected_in_both_directions() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut a, &mut b);

    b.set_user_sdp("v=0").unwrap();
    complete_roundtrip(&mut a, &mut b);
    assert!(b.local_sdp().unwrap().media[0].rejected);
    assert!(a.local_sdp().unwrap().media[0].rejected);
    assert_eq!(a.is_audio_active(), SoaMediaActivity::Rejected);

    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut a, &mut b);
    a.set_user_sdp("v=0").unwrap();
    complete_roundtrip(&mut a, &mut b);
    assert!(a.local_sdp().unwrap().media[0].rejected);
    assert!(b.local_sdp().unwrap().media[0].rejected);

    // Re-adding the media upgrades the existing rejected slot in place
    // instead of appending a new media line.
    a.set_user_sdp("m=audio 5008 RTP/AVP 0 8\r\n").unwrap();
    complete_roundtrip(&mut a, &mut b);
    assert_eq!(a.local_sdp().unwrap().media.len(), 1);
    assert!(!a.local_sdp().unwrap().media[0].rejected);
    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendRecv);
}

#[test]
fn ordered_slots_are_revalidated_against_remote_transport() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0\r\n");
    a.update_config(|config| config.ordered_user = true);
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0\r\n");
    b.update_config(|config| config.ordered_user = true);
    complete_roundtrip(&mut a, &mut b);

    a.set_user_sdp("m=audio 5008 UDP/TLS/RTP/SAVP 0\r\n")
        .unwrap();
    complete_roundtrip(&mut a, &mut b);
    assert!(b.local_sdp().unwrap().media[0].rejected);
    assert!(a.local_sdp().unwrap().media[0].rejected);
}

#[test]
fn ordered_slots_are_revalidated_against_remote_codecs() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0\r\n");
    a.update_config(|config| config.ordered_user = true);
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0\r\n");
    b.update_config(|config| config.ordered_user = true);
    complete_roundtrip(&mut a, &mut b);

    a.set_user_sdp("m=audio 5008 RTP/AVP 96\r\na=rtpmap:96 G729/8000\r\n")
        .unwrap();
    complete_roundtrip(&mut a, &mut b);
    assert!(b.local_sdp().unwrap().media[0].rejected);
    assert!(a.local_sdp().unwrap().media[0].rejected);
}

#[test]
fn reuse_rejected_preserves_ordered_media_slot_assignment() {
    let a_caps = "m=image 5556 UDPTL t38\r\n\
                  a=T38FaxVersion:0\r\n\
                  m=audio 5004 RTP/AVP 0 8\r\n";
    let b_caps = "m=audio 5008 RTP/AVP 0 8\r\n";

    let mut a = endpoint("127.0.0.2", a_caps);
    a.update_config(|config| {
        config.ordered_user = true;
        config.reuse_rejected = true;
    });
    let mut b = endpoint("127.0.0.3", b_caps);
    b.update_config(|config| {
        config.ordered_user = true;
        config.reuse_rejected = true;
    });
    complete_roundtrip(&mut a, &mut b);
    assert!(a.local_sdp().unwrap().media[0].rejected);
    assert!(!a.local_sdp().unwrap().media[1].rejected);

    b.set_user_sdp("m=image 5008 UDPTL t38\r\n").unwrap();
    b.generate_offer().unwrap();
    let offer = b.local_sdp_str().unwrap().to_owned();
    a.set_remote_sdp(offer).unwrap();
    a.set_user_sdp(
        "m=image 0 UDPTL t38\r\n\
         m=image 5004 UDPTL t38\r\n\
         a=T38FaxVersion:0\r\n",
    )
    .unwrap();
    a.generate_answer().unwrap();
    let answer = a.local_sdp_str().unwrap().to_owned();
    b.set_remote_sdp(answer).unwrap();
    b.process_answer().unwrap();

    let a_local = a.local_sdp().unwrap();
    assert!(a_local.media[0].rejected);
    assert!(!a_local.media[1].rejected);
    assert_eq!(a_local.media[1].media_type, SdpMediaType::Image);
    let b_local = b.local_sdp().unwrap();
    assert!(b_local.media[0].rejected);
    assert!(!b_local.media[1].rejected);
    assert_eq!(b_local.media[1].media_type, SdpMediaType::Image);
}

#[test]
fn large_ordered_sessions_reuse_and_reject_many_media_slots() {
    let a_caps = "v=0\r\n\
                  o=a 432432423423 2 IN IP4 127.0.0.2\r\n\
                  c=IN IP4 127.0.0.2\r\n\
                  m=image 5556 UDPTL t38\r\n\
                  m=audio 5004 RTP/AVP 0 8\n";
    let b_caps = "v=0\r\n\
                  o=left 219498671 2 IN IP4 127.0.0.3\r\n\
                  c=IN IP4 127.0.0.3\r\n\
                  m=audio 5008 RTP/AVP 0 8\r\n";
    let b_caps2 = "v=0\r\n\
                   o=left 219498671 2 IN IP4 127.0.0.3\r\n\
                   c=IN IP4 127.0.0.3\r\n\
                   m=audio 5008 RTP/AVP 0 8\r\n\
                   m=image 5008 UDPTL t38\r\n\
                   m=audio00 5008 RTP/AVP 0 8\r\n\
                   m=audio01 5006 RTP/AVP 8\n\
                   m=audio02 5008 RTP/AVP 3\n\
                   m=audio03 5010 RTP/AVP 9\n\
                   m=audio04 5010 RTP/AVP 15\n";
    let a_caps2 = "v=0\r\n\
                   o=a 432432423423 2 IN IP4 127.0.0.2\r\n\
                   c=IN IP4 127.0.0.2\r\n\
                   m=image 5556 UDPTL t38\r\n\
                   m=audio 5004 RTP/AVP 0\n\
                   m=audio1 5006 RTP/AVP 8\n\
                   m=audio2 5008 RTP/AVP 3\n\
                   m=audio3 5010 RTP/AVP 9\n\
                   m=audio4 5010 RTP/AVP 15\n";

    let mut a = endpoint("127.0.0.2", a_caps);
    a.update_config(|config| config.ordered_user = true);
    let mut b = endpoint("127.0.0.3", b_caps);
    b.update_config(|config| config.ordered_user = true);
    complete_roundtrip(&mut a, &mut b);
    assert!(a.local_sdp().unwrap().media[0].rejected);
    assert_eq!(
        a.local_sdp().unwrap().media[1].media_type,
        SdpMediaType::Audio
    );

    b.set_user_sdp(b_caps2).unwrap();
    b.update_config(|config| config.reuse_rejected = true);
    complete_roundtrip(&mut b, &mut a);
    assert_eq!(
        a.local_sdp().unwrap().media[0].media_type,
        SdpMediaType::Image
    );
    assert!(!a.local_sdp().unwrap().media[0].rejected);
    assert_eq!(a.is_audio_active(), SoaMediaActivity::SendRecv);
    assert_eq!(
        b.local_sdp().unwrap().media.len(),
        a.local_sdp().unwrap().media.len()
    );

    a.set_user_sdp(a_caps2).unwrap();
    complete_roundtrip(&mut a, &mut b);
    assert_eq!(
        a.local_sdp().unwrap().media.len(),
        b.local_sdp().unwrap().media.len()
    );
    assert!(a.local_sdp().unwrap().media.len() >= 6);
    assert_eq!(
        a.local_sdp().unwrap().media[0].media_type,
        SdpMediaType::Image
    );
}

#[test]
fn repeated_answer_to_a_changed_offer_is_still_applied() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0\r\n");
    let (_, first_answer) = complete_roundtrip(&mut a, &mut b);

    a.set_user_sdp("m=audio 5008 RTP/AVP 0 8\r\n").unwrap();
    a.generate_offer().unwrap();
    let offer = a.local_sdp_str().unwrap().to_owned();
    b.set_remote_sdp(offer).unwrap();
    b.generate_answer().unwrap();
    let repeated_answer = b.local_sdp_str().unwrap().to_owned();
    assert_eq!(repeated_answer, first_answer);

    assert!(!a.set_remote_sdp(repeated_answer).unwrap());
    a.process_answer().unwrap();
    assert_eq!(rtp_encodings(a.local_sdp().unwrap(), 0), ["PCMU"]);
}

#[test]
fn truncated_remote_answer_is_expanded_with_rejected_slots() {
    let mut a = endpoint(
        "127.0.0.2",
        "m=audio 5008 RTP/AVP 0 8\r\nm=video 5010 RTP/AVP 34\r\n",
    );
    let mut b = endpoint(
        "127.0.0.3",
        "m=audio 5004 RTP/AVP 0 8\r\nm=video 5006 RTP/AVP 34\r\n",
    );
    complete_roundtrip(&mut a, &mut b);

    a.generate_offer().unwrap();
    let offer = a.local_sdp_str().unwrap().to_owned();
    b.set_remote_sdp(offer).unwrap();
    b.generate_answer().unwrap();
    let answer = b.local_sdp_str().unwrap().to_owned();
    let truncated = answer.split("m=video").next().unwrap().to_owned();

    a.set_remote_sdp(truncated).unwrap();
    a.process_answer().unwrap();
    assert_eq!(a.local_sdp().unwrap().media.len(), 2);
    assert!(a.local_sdp().unwrap().media[1].rejected);
}

#[test]
fn address_family_hint_comes_from_user_connection_and_preserves_user_c_line() {
    let mut session = SoaSession::new(SoaConfig {
        local_address: Some("2001:db8::1".to_owned()),
        af: sofia_soa::SoaAddressFamily::Ip4Ip6,
        ..SoaConfig::default()
    })
    .unwrap();
    session
        .set_user_sdp("c=IN IP6 2001:db8::999\r\nm=audio 5008 RTP/AVP 0 8\r\n")
        .unwrap();
    session.generate_offer().unwrap();

    let local = session.local_sdp().unwrap();
    assert_eq!(
        local.origin.as_ref().unwrap().address.address,
        "2001:db8::1"
    );
    assert_eq!(local.connection.as_ref().unwrap().address, "2001:db8::999");
}

#[test]
fn configured_address_list_follows_address_family_preference() {
    for (af, expected) in [
        (sofia_soa::SoaAddressFamily::Ip4Ip6, "192.0.2.4"),
        (sofia_soa::SoaAddressFamily::Ip6Ip4, "2001:db8::1"),
    ] {
        let mut session = SoaSession::new(SoaConfig {
            local_address: Some("2001:db8::1 192.0.2.4".to_owned()),
            af,
            ..SoaConfig::default()
        })
        .unwrap();
        session
            .set_user_sdp("m=audio 5008 RTP/AVP 0 8\r\n")
            .unwrap();
        session.generate_offer().unwrap();
        assert_eq!(
            session
                .local_sdp()
                .unwrap()
                .origin
                .as_ref()
                .unwrap()
                .address
                .address,
            expected
        );
    }
}

#[test]
fn changed_configured_local_address_updates_connection_without_rewriting_origin() {
    let mut a = endpoint("192.0.2.4", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut a, &mut b);
    assert_eq!(
        a.local_sdp()
            .unwrap()
            .origin
            .as_ref()
            .unwrap()
            .address
            .address,
        "192.0.2.4"
    );

    let first_origin = a.local_sdp().unwrap().origin.clone().unwrap();
    a.update_config(|config| config.local_address = Some("192.0.2.5".to_owned()));
    complete_roundtrip(&mut a, &mut b);
    let local = a.local_sdp().unwrap();
    let origin = local.origin.as_ref().unwrap();
    assert_eq!(origin.username, first_origin.username);
    assert_eq!(origin.id, first_origin.id);
    assert_eq!(origin.address, first_origin.address);
    assert!(origin.version > first_origin.version);
    assert_eq!(local.connection.as_ref().unwrap().address, "192.0.2.5");
}

#[test]
fn media_level_only_address_change_is_used_for_later_added_stream() {
    let mut a = endpoint(
        "192.0.2.4",
        "m=audio 5008 RTP/AVP 0 8\r\n\
         c=IN IP4 192.0.2.4\r\n\
         m=video 5006 RTP/AVP 96\r\n\
         a=rtpmap:96 H264/90000\r\n",
    );
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut b, &mut a);
    assert_eq!(a.local_sdp().unwrap().media.len(), 1);
    assert!(a.local_sdp().unwrap().connection.is_none());

    a.update_config(|config| config.local_address = Some("192.0.2.5".to_owned()));
    complete_roundtrip(&mut b, &mut a);
    assert_eq!(a.local_sdp().unwrap().media.len(), 1);
    assert!(a.local_sdp().unwrap().connection.is_none());

    b.set_user_sdp(
        "m=audio 5004 RTP/AVP 0 8\r\n\
         m=video 5004 RTP/AVP 96\r\n\
         a=rtpmap:96 H264/90000\r\n",
    )
    .unwrap();
    complete_roundtrip(&mut b, &mut a);

    let local = a.local_sdp().unwrap();
    assert_eq!(local.media.len(), 2);
    assert!(local.media[1].connections.is_empty());
    assert_eq!(local.connection.as_ref().unwrap().address, "192.0.2.5");
}

#[test]
fn stale_session_connection_is_refreshed_when_a_new_stream_needs_it() {
    let video = "m=video 5006 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
    let mut a = endpoint("192.0.2.4", &format!("m=audio 5008 RTP/AVP 0 8\r\n{video}"));
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut b, &mut a);
    assert_eq!(
        a.local_sdp().unwrap().connection.as_ref().unwrap().address,
        "192.0.2.4"
    );

    a.set_user_sdp(&format!(
        "m=audio 5008 RTP/AVP 0 8\r\nc=IN IP4 192.0.2.4\r\n{video}"
    ))
    .unwrap();
    complete_roundtrip(&mut b, &mut a);
    a.update_config(|config| config.local_address = Some("192.0.2.5".to_owned()));
    complete_roundtrip(&mut b, &mut a);
    assert_eq!(
        a.local_sdp().unwrap().connection.as_ref().unwrap().address,
        "192.0.2.4"
    );

    b.set_user_sdp(
        "m=audio 5004 RTP/AVP 0 8\r\n\
         m=video 5004 RTP/AVP 96\r\n\
         a=rtpmap:96 H264/90000\r\n",
    )
    .unwrap();
    complete_roundtrip(&mut b, &mut a);

    let local = a.local_sdp().unwrap();
    assert_eq!(local.media.len(), 2);
    assert!(local.media[1].connections.is_empty());
    assert_eq!(local.connection.as_ref().unwrap().address, "192.0.2.5");
}

#[test]
fn nonlocal_user_connection_is_not_reused_as_origin_address() {
    let mut session = SoaSession::new(SoaConfig::default()).unwrap();
    session
        .set_user_sdp("c=IN IP4 203.0.113.9\r\nm=audio 5008 RTP/AVP 0 8\r\n")
        .unwrap();
    session.generate_offer().unwrap();

    let local = session.local_sdp().unwrap();
    assert_eq!(local.connection.as_ref().unwrap().address, "203.0.113.9");
    assert_ne!(
        local.origin.as_ref().unwrap().address.address,
        "203.0.113.9"
    );
    assert_eq!(
        local.origin.as_ref().unwrap().address.addr_type,
        sofia_sdp::SdpAddrType::Ip4
    );
}

#[test]
fn unspecified_user_connection_still_supplies_address_family_hint() {
    let mut session = SoaSession::new(SoaConfig {
        local_address: Some("2001:db8::1".to_owned()),
        af: sofia_soa::SoaAddressFamily::Ip4Ip6,
        ..SoaConfig::default()
    })
    .unwrap();
    session
        .set_user_sdp("c=IN IP6 ::\r\nm=audio 5008 RTP/AVP 0 8\r\n")
        .unwrap();
    session.generate_offer().unwrap();

    let local = session.local_sdp().unwrap();
    assert_eq!(
        local.origin.as_ref().unwrap().address.address,
        "2001:db8::1"
    );
    assert_eq!(local.connection.as_ref().unwrap().address, "2001:db8::1");
}

#[test]
fn structured_sdp_input_is_accepted_and_compared_by_value() {
    let text = "v=0\r\n\
                o=alice 1 1 IN IP4 127.0.0.2\r\n\
                s=-\r\n\
                c=IN IP4 127.0.0.2\r\n\
                t=0 0\r\n\
                m=audio 5008 RTP/AVP 0 8\r\n";
    let parsed = sofia_sdp::parse_sdp(text, sofia_sdp::SdpParseFlags::STRICT).unwrap();
    let mut session = SoaSession::default();

    assert!(session.set_user_sdp(&parsed).unwrap());
    assert!(!session.set_user_sdp(&parsed).unwrap());
    assert_eq!(session.user_sdp(), Some(&parsed));
}

#[test]
fn repeated_sdp_text_does_not_increment_versions() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    let user_version = a.user_version();
    assert!(!a.set_user_sdp("m=audio 5008 RTP/AVP 0 8\r\n").unwrap());
    assert_eq!(a.user_version(), user_version);

    complete_roundtrip(&mut a, &mut b);
    a.generate_offer().unwrap();
    let offer = a.local_sdp_str().unwrap().to_owned();
    let changed = b.set_remote_sdp(offer.clone()).unwrap();
    let remote_version = b.remote_version();
    assert!(!b.set_remote_sdp(offer).unwrap());
    assert_eq!(b.remote_version(), remote_version);
    assert!(changed);
}

#[test]
fn malformed_remote_sdp_is_reported_as_bad_session_description() {
    let mut session = SoaSession::default();
    let error = session.set_remote_sdp("v=1\r\no=x\r\n").unwrap_err();
    assert!(matches!(
        error,
        sofia_soa::SoaError::BadSessionDescription(_)
    ));
}

#[test]
fn protocol_state_errors_are_reported() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");

    assert!(a.generate_answer().is_err());
    assert!(a.process_answer().is_err());
    assert!(a.process_reject().is_err());

    a.generate_offer().unwrap();
    assert_eq!(a.state(), SoaState::OfferSent);
    assert!(a.generate_offer().is_err());

    let offer = a.local_sdp_str().unwrap().to_owned();
    b.set_remote_sdp(offer).unwrap();
    assert_eq!(b.state(), SoaState::OfferReceived);
    assert!(b.generate_offer().is_err());
    b.generate_answer().unwrap();
    assert!(b.generate_answer().is_err());
}

#[test]
fn clear_remote_sdp_marks_offer_consumed_without_deleting_it() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    a.generate_offer().unwrap();
    let offer = a.local_sdp_str().unwrap().to_owned();
    b.set_remote_sdp(offer).unwrap();
    assert!(b.remote_sdp().is_some());
    assert_eq!(b.state(), SoaState::OfferReceived);

    b.clear_remote_sdp();
    assert!(b.remote_sdp().is_some());
    assert_eq!(b.state(), SoaState::Idle);
    assert!(b.generate_answer().is_err());
}

#[test]
fn initial_offer_rejection_leaves_no_negotiated_local_description() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    a.generate_offer().unwrap();
    assert!(a.local_sdp().is_some());
    a.process_reject().unwrap();
    assert!(a.local_sdp().is_none());
    assert_eq!(a.state(), SoaState::Idle);
}

#[test]
fn terminate_clears_negotiated_state_but_keeps_user_template() {
    let mut a = endpoint("127.0.0.2", "m=audio 5008 RTP/AVP 0 8\r\n");
    let mut b = endpoint("127.0.0.3", "m=audio 5004 RTP/AVP 0 8\r\n");
    complete_roundtrip(&mut a, &mut b);

    a.terminate();
    assert_eq!(a.state(), SoaState::Terminated);
    assert!(!a.is_complete());
    assert!(a.local_sdp().is_none());
    assert!(a.remote_sdp().is_none());
    assert!(a.user_sdp().is_some());
    assert_eq!(a.is_audio_active(), SoaMediaActivity::Disabled);
    assert_eq!(a.is_remote_audio_active(), SoaMediaActivity::Disabled);
}
