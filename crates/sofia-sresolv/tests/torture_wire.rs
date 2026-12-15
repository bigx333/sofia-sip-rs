//! Wire-format torture tests ported from upstream `torture_sres_domain.c`
//! and supplemented with malformed-packet coverage.

use sofia_sresolv::wire::{decode_name, Packet, RData, RecordType, ResourceRecord};
use sofia_sresolv::SresError;

fn put_pointer(packet: &mut [u8], at: usize, target: usize) {
    packet[at] = 0xc0 | ((target >> 8) & 0x3f) as u8;
    packet[at + 1] = (target & 0xff) as u8;
}

fn compression_error(result: Result<(String, usize), SresError>) -> String {
    match result {
        Err(SresError::Decode(message)) => message,
        other => panic!("expected compression decode error, got {other:?}"),
    }
}

#[test]
fn torture_pointer_cycle_is_rejected() {
    // Upstream torture_sres_domain.c: offset 12 -> 14 -> 12.
    let mut packet = [0_u8; 64];
    put_pointer(&mut packet, 12, 14);
    put_pointer(&mut packet, 14, 12);
    assert_eq!(
        compression_error(decode_name(&packet, 12)),
        "invalid domain compression"
    );

    // Upstream torture_sres_domain.c: offset 12 points to itself.
    let mut packet = [0_u8; 64];
    put_pointer(&mut packet, 12, 12);
    assert_eq!(
        compression_error(decode_name(&packet, 12)),
        "invalid domain compression"
    );
}

#[test]
fn torture_valid_backward_compression_decodes_full_name() {
    let mut packet = [0_u8; 64];
    let mut offset = 12;
    for label in ["sip", "example", "com"] {
        packet[offset] = label.len() as u8;
        offset += 1;
        packet[offset..offset + label.len()].copy_from_slice(label.as_bytes());
        offset += label.len();
    }
    packet[offset] = 0;
    offset += 1;

    let second_name = offset;
    packet[offset] = 3;
    packet[offset + 1..offset + 4].copy_from_slice(b"www");
    put_pointer(&mut packet, offset + 4, 12);

    let (name, next) = decode_name(&packet, second_name).unwrap();
    assert_eq!(name, "www.sip.example.com.");
    assert_eq!(name.len(), 20);
    assert_eq!(next, second_name + 6);
}

#[test]
fn compression_rejects_out_of_range_and_extended_labels() {
    let mut packet = [0_u8; 32];
    put_pointer(&mut packet, 12, 200);
    assert_eq!(
        compression_error(decode_name(&packet, 12)),
        "invalid domain compression"
    );

    packet.fill(0);
    packet[12] = 0x40;
    assert_eq!(
        compression_error(decode_name(&packet, 12)),
        "unsupported extended DNS label type"
    );
}

#[test]
fn compressed_resource_record_names_decode_in_complete_packet() {
    let mut packet = Packet::new_query(0xbeef, "example.com.", RecordType::A);
    packet.header.response = true;
    packet.answers.push(ResourceRecord::new(
        "example.com.",
        60,
        RData::A([192, 0, 2, 44].into()),
    ));

    // Start from an uncompressed packet, then replace the answer owner name
    // with a pointer to the question name at offset 12. Removing the repeated
    // owner bytes requires rebuilding the tail; this fixture therefore checks
    // both the compression decoder and precise offsets without relying on an
    // encoder implementation detail.
    let encoded = packet.encode().unwrap();
    let question_len = 12 + "example".len() + 1 + "com".len() + 1 + 1 + 4;
    let answer_fixed_start = question_len + "example".len() + 1 + "com".len() + 1 + 1;
    let mut compressed = Vec::from(&encoded[..question_len]);
    compressed.extend_from_slice(&[0xc0, 0x0c]);
    compressed.extend_from_slice(&encoded[answer_fixed_start..]);

    let decoded = Packet::decode(&compressed).unwrap();
    assert_eq!(decoded.answers.len(), 1);
    assert_eq!(decoded.answers[0].name, "example.com.");
    assert!(matches!(decoded.answers[0].data, RData::A(_)));
}

#[test]
fn malformed_packets_and_rdata_lengths_are_rejected() {
    assert!(Packet::decode(&[0_u8; 11]).is_err());

    // A typed A record with a bad three-byte RDATA length must be rejected.
    let mut typed = Packet::new_query(1, "example.com.", RecordType::A)
        .encode()
        .unwrap()
        .to_vec();
    typed[6] = 0;
    typed[7] = 1; // answer count
    typed.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, // owner
        0, 1, // type A
        0, 1, // class IN
        0, 0, 0, 60, // TTL
        0, 3, // invalid rdlen for A
        1, 2, 3,
    ]);
    assert!(Packet::decode(&typed).is_err());
}

#[test]
fn empty_txt_rdata_is_rejected() {
    let mut typed = Packet::new_query(1, "example.com.", RecordType::Txt)
        .encode()
        .unwrap()
        .to_vec();
    typed[6] = 0;
    typed[7] = 1;
    typed.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, // owner
        0, 16, // type TXT
        0, 1, // class IN
        0, 0, 0, 60, // TTL
        0, 0, // empty RDATA is not a character-string sequence
    ]);
    assert!(Packet::decode(&typed).is_err());
}
