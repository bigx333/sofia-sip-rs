use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::Bytes;
use sofia_stun::{
    is_stun_message, long_term_key, verify_fingerprint, verify_message_integrity, StunAttribute,
    StunMessage, StunMessageType,
};

fn packet(hex: &str) -> Vec<u8> {
    hex::decode(hex.split_whitespace().collect::<String>()).unwrap()
}

const RFC5769_PASSWORD: &[u8] = b"VOkJxbRl1RmTxUk/WvJxBt";

fn sample_request() -> Vec<u8> {
    packet(
        "
        0001 0058 2112a442 b7e7a701 bc34d686 fa87dfae
        8022 0010 5354554e207465737420636c69656e74
        0024 0004 6e0001ff
        8029 0008 932ff9b1 51263b36
        0006 0009 6576746a3a68367659202020
        0008 0014 9aeaa70c bfd8cb56 781ef2b5 b2d3f249 c1b571a2
        8028 0004 e57a3bcf
        ",
    )
}

#[test]
fn rfc5769_sample_request_decodes_and_verifies_integrity_and_fingerprint() {
    let encoded = sample_request();
    assert!(is_stun_message(&encoded));
    verify_message_integrity(&encoded, RFC5769_PASSWORD).unwrap();
    verify_fingerprint(&encoded).unwrap();

    let message = StunMessage::decode(&encoded).unwrap();
    assert_eq!(message.message_type, StunMessageType::BindingRequest);
    assert!(message.is_rfc5389());
    assert_eq!(
        message.attribute(0x8022),
        Some(&StunAttribute::Software("STUN test client".to_owned()))
    );
    assert_eq!(
        message.attribute(0x0006),
        Some(&StunAttribute::Username(Bytes::from_static(b"evtj:h6vY")))
    );
    assert!(matches!(
        message.attribute(0x0008),
        Some(StunAttribute::MessageIntegrity(_))
    ));
    assert_eq!(
        message.attribute(0x8028),
        Some(&StunAttribute::Fingerprint(0xe57a_3bcf))
    );
}

fn sample_ipv4_response() -> Vec<u8> {
    packet(
        "
        0101 003c 2112a442 b7e7a701 bc34d686 fa87dfae
        8022 000b 74657374 20766563 746f7220
        0020 0008 0001a147 e112a643
        0008 0014 2b91f599 fd9e90c3 8c7489f9 2af9ba53 f06be7d7
        8028 0004 c07d4c96
        ",
    )
}

#[test]
fn rfc5769_ipv4_response_decodes_xor_mapped_address_and_hashes() {
    let encoded = sample_ipv4_response();
    assert!(is_stun_message(&encoded));
    verify_message_integrity(&encoded, RFC5769_PASSWORD).unwrap();
    verify_fingerprint(&encoded).unwrap();

    let message = StunMessage::decode(&encoded).unwrap();
    assert_eq!(message.message_type, StunMessageType::BindingResponse);
    assert_eq!(
        message.attribute(0x0020),
        Some(&StunAttribute::XorMappedAddress(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            32853,
        )))
    );
}

fn sample_ipv6_response() -> Vec<u8> {
    packet(
        "
        0101 0048 2112a442 b7e7a701 bc34d686 fa87dfae
        8022 000b 74657374 20766563 746f7220
        0020 0014 0002a147 0113a9fa a5d3f179 bc25f4b5 bed2b9d9
        0008 0014 a382954e 4be67bf1 1784c97c 8292c275 bfe3ed41
        8028 0004 c8fb0b4c
        ",
    )
}

#[test]
fn rfc5769_ipv6_response_decodes_xor_mapped_address_and_hashes() {
    let encoded = sample_ipv6_response();
    assert!(is_stun_message(&encoded));
    verify_message_integrity(&encoded, RFC5769_PASSWORD).unwrap();
    verify_fingerprint(&encoded).unwrap();

    let message = StunMessage::decode(&encoded).unwrap();
    let address: Ipv6Addr = "2001:db8:1234:5678:11:2233:4455:6677".parse().unwrap();
    assert_eq!(
        message.attribute(0x0020),
        Some(&StunAttribute::XorMappedAddress(SocketAddr::new(
            IpAddr::V6(address),
            32853,
        )))
    );
}

fn sample_long_term_request() -> Vec<u8> {
    packet(
        "
        0001 0060 2112a442 78ad3433 c6ad72c0 29da412e
        0006 0012 e3839ee3 8388e383 aae38383 e382afe3 82b90000
        0015 001c 662f2f34 39396b39 35346436 4f4c3334 6f4c3946 53547679 36347341
        0014 000b 6578616d 706c652e 6f726700
        0008 0014 f6702465 6dd64a3e 02b8e071 2e85c9a2 8ca89666
        ",
    )
}

#[test]
fn rfc5769_long_term_request_verifies_with_prepared_password() {
    let encoded = sample_long_term_request();
    assert!(is_stun_message(&encoded));
    let key = long_term_key(
        b"\xe3\x83\x9e\xe3\x83\x88\xe3\x83\xaa\xe3\x83\x83\xe3\x82\xaf\xe3\x82\xb9",
        b"example.org",
        b"TheMatrIX",
    );
    assert_eq!(hex::encode(key), "e8ca7ad59d5eb0518e312911d2dab2a9");
    verify_message_integrity(&encoded, &key).unwrap();

    let message = StunMessage::decode(&encoded).unwrap();
    assert!(matches!(
        message.attribute(0x0006),
        Some(StunAttribute::Username(username))
            if username.as_ref()
                == &b"\xe3\x83\x9e\xe3\x83\x88\xe3\x83\xaa\xe3\x83\x83\xe3\x82\xaf\xe3\x82\xb9"[..]
    ));
    assert!(matches!(
        message.attribute(0x0015),
        Some(StunAttribute::Nonce(nonce)) if nonce.as_ref() == b"f//499k954d6OL34oL9FSTvy64sA"
    ));
    assert_eq!(
        message.attribute(0x0014),
        Some(&StunAttribute::Realm("example.org".to_owned()))
    );
}

#[test]
fn wrong_hmac_and_wrong_fingerprint_are_rejected_for_rfc5769_vectors() {
    let encoded = sample_request();
    assert!(verify_message_integrity(&encoded, b"wrong password").is_err());

    let mut corrupted = encoded.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x01;
    assert!(verify_fingerprint(&corrupted).is_err());
}

#[test]
fn rfc3489_legacy_and_rfc5389_cookie_forms_are_distinguished() {
    let modern = StunMessage::decode(&sample_request()).unwrap();
    assert!(modern.is_rfc5389());

    let legacy = StunMessage::new_legacy(StunMessageType::BindingRequest);
    let encoded = legacy.encode().unwrap();
    assert!(is_stun_message(&encoded));
    assert!(!StunMessage::decode(&encoded).unwrap().is_rfc5389());
}
