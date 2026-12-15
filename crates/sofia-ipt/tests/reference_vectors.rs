use sofia_ipt::error::IptError;
use sofia_ipt::{base64, token64, utf8, Rc4};

fn c_string_prefix(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    &bytes[..end]
}

fn assert_base64_encoding_truncation(data: &[u8], expectations: &[(usize, &str)]) {
    for &(capacity, expected) in expectations {
        let mut backing = [b'x'; 32];
        backing[capacity..capacity + 12].copy_from_slice(b"not changed\0");

        let encoded_len = base64::encode_into(&mut backing[..capacity], data);

        assert_eq!(encoded_len, 4);
        assert_eq!(
            c_string_prefix(&backing[..capacity]),
            expected.as_bytes(),
            "capacity {capacity}"
        );
        assert_eq!(
            &backing[capacity..capacity + 12],
            b"not changed\0",
            "capacity {capacity} must not write beyond its output slice"
        );
    }
}

#[test]
fn base64_encoding_matches_torture_base64_vectors() {
    assert_eq!(base64::encode(&[0x00, 0x10, 0x83]), "ABCD");
    assert_base64_encoding_truncation(
        &[0x00, 0x10, 0x83],
        &[(5, "ABCD"), (4, "ABC"), (3, "AB"), (2, "A"), (1, "")],
    );

    assert_eq!(base64::encode(&[0x00, 0x10]), "ABA=");
    assert_base64_encoding_truncation(
        &[0x00, 0x10],
        &[(5, "ABA="), (4, "ABA"), (3, "AB"), (2, "A"), (1, "")],
    );

    assert_eq!(base64::encode(&[0x00]), "AA==");
    assert_base64_encoding_truncation(
        &[0x00],
        &[(5, "AA=="), (4, "AA="), (3, "AA"), (2, "A"), (1, "")],
    );

    let mut empty_output = [];
    assert_eq!(
        base64::encode_into(&mut empty_output, &[0x00, 0x10, 0x83]),
        4
    );
}

#[test]
fn base64_decoding_matches_torture_base64_vectors() {
    let mut buffer = *b"not changed\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    assert_eq!(base64::decode_into(&mut buffer[..0], b"ABCD"), 3);
    assert_eq!(&buffer[..11], b"not changed");

    assert_eq!(base64::decode_into(&mut buffer[..3], b"ABCD"), 3);
    assert_eq!(&buffer[..3], &[0x00, 0x10, 0x83]);

    assert_eq!(base64::decoded_len(b"ABCD"), 3);
    assert_eq!(base64::decode(b"ABCD").as_ref(), &[0x00, 0x10, 0x83]);

    assert_eq!(base64::decode_into(&mut buffer[..3], b"A B C D !!"), 3);
    assert_eq!(&buffer[..3], &[0x00, 0x10, 0x83]);
    assert_eq!(base64::decode(b"A B C D !!").as_ref(), &[0x00, 0x10, 0x83]);
}

#[test]
fn base64_decoding_uses_sofia_padding_rules() {
    assert_eq!(base64::decoded_len(b"ABA="), 2);
    assert_eq!(base64::decode(b"ABA=").as_ref(), &[0x00, 0x10]);
    assert_eq!(base64::decoded_len(b"AA=="), 1);
    assert_eq!(base64::decode(b"AA==").as_ref(), &[0x00]);
    assert_eq!(base64::decoded_len(b"AB=CD"), 1);
    assert_eq!(base64::decode(b"AB=CD").as_ref(), &[0x00]);
    assert_eq!(base64::decoded_len(b""), 0);
    assert_eq!(base64::decode(b"").len(), 0);
}

#[test]
fn base64_round_trips_binary_data() {
    for len in 0..64usize {
        let data = (0..len)
            .map(|index| (index as u8).wrapping_mul(37).wrapping_add(len as u8))
            .collect::<Vec<_>>();
        assert_eq!(
            base64::decode(base64::encode(&data).as_bytes()).as_ref(),
            data
        );
    }
}

#[test]
fn token64_encoding_uses_upstream_alphabet_and_bit_packing() {
    assert_eq!(token64::encode(&[0x00, 0x10, 0x83]), "0123");
    assert_eq!(token64::encode(&[0xff, 0xff, 0xff]), "ZZNZ");
    assert_eq!(token64::encode(&[0x01, 0x23, 0x45]), "0hL5");

    assert_eq!(token64::encode_canonical(&[0x00, 0x10, 0x83]), "0123");
    assert_eq!(token64::encode_canonical(&[0xff, 0xff, 0xff]), "ZZZZ");
    assert_eq!(token64::encode_canonical(&[0x01, 0x23, 0x45]), "0hc5");

    assert_eq!(token64::encode(&[]), "");
    assert_eq!(token64::encode(&[0x00]), "00");
    assert_eq!(token64::encode(&[0x00, 0x00]), "000");
    assert_eq!(token64::encode(&[0x00, 0x00, 0x00]), "0000");

    // Upstream's full-triplet packing drops bits 2 and 3 of the middle byte
    // for these inputs, so decoding its output yields the canonical preimage
    // rather than the original bytes.
    assert_eq!(
        token64::decode(b"0hL5").unwrap().as_ref(),
        &[0x01, 0x2c, 0x45]
    );
    assert_eq!(
        token64::decode(b"ZZNZ").unwrap().as_ref(),
        &[0xff, 0xfc, 0xff]
    );
}

#[test]
fn token64_encode_into_truncates_like_upstream() {
    let data = [0x00, 0x10, 0x83];
    for (capacity, expected) in [(5, "0123"), (4, "012"), (3, "01"), (2, "0"), (1, "")] {
        let mut output = [b'x'; 8];
        assert_eq!(token64::encode_into(&mut output[..capacity], &data), 4);
        assert_eq!(c_string_prefix(&output[..capacity]), expected.as_bytes());
    }

    let mut empty_output = [];
    assert_eq!(token64::encode_into(&mut empty_output, &data), 4);
}

#[test]
fn token64_canonical_round_trips_binary_data() {
    for len in 0..64usize {
        let data = (0..len)
            .map(|index| {
                (index as u8)
                    .wrapping_mul(73)
                    .wrapping_add((len as u8).wrapping_mul(19))
            })
            .collect::<Vec<_>>();
        let encoded = token64::encode_canonical(&data);
        assert_eq!(encoded.len(), token64::encoded_len(len));
        assert_eq!(token64::decode(encoded.as_bytes()).unwrap().as_ref(), data);
    }
}

#[test]
fn token64_decode_validates_input() {
    assert_eq!(
        token64::decode(b"0").unwrap_err(),
        IptError::InvalidToken64Length { length: 1 }
    );
    assert_eq!(
        token64::decode(b"0!0").unwrap_err(),
        IptError::InvalidToken64Character {
            position: 1,
            byte: b'!'
        }
    );

    let mut with_nul = b"000".to_vec();
    with_nul.push(0);
    with_nul.extend_from_slice(b"ignored");
    assert_eq!(token64::decode(&with_nul).unwrap().as_ref(), &[0, 0]);
}

fn assert_rc4_vector(key: &[u8], input: &[u8], expected: &[u8]) {
    let mut buffer = input.to_vec();
    let mut rc4 = Rc4::new(key);
    rc4.apply_keystream(&mut buffer);
    assert_eq!(buffer, expected);
}

#[test]
fn rc4_matches_short_upstream_vectors() {
    let key = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

    assert_rc4_vector(
        &key,
        &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
        &[0x75, 0xb7, 0x87, 0x80, 0x99, 0xe0, 0xc5, 0x96],
    );
    assert_rc4_vector(
        &key,
        &[0; 8],
        &[0x74, 0x94, 0xc2, 0xe7, 0x10, 0x4b, 0x08, 0x79],
    );
    assert_rc4_vector(
        &[0; 8],
        &[0; 8],
        &[0xde, 0x18, 0x89, 0x41, 0xa3, 0x37, 0x5d, 0x3a],
    );
    assert_rc4_vector(
        &[0xef, 0x01, 0x23, 0x45],
        &[0; 10],
        &[0xd6, 0xa1, 0x41, 0xa7, 0xec, 0x3c, 0x38, 0xdf, 0xbd, 0x61],
    );
}

#[test]
fn rc4_matches_long_upstream_vector() {
    let key = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let input = [1u8; 512];
    let expected = hex::decode(concat!(
        "7595c3e6114a09780c4ad452338e1ffd9a1be9498f813d76533449b6778dca",
        "d8c78a8d2ba9ac66085d0e53d59c26c2d1c490c1ebbe0ce66d1b6b1b13b6",
        "b919b847c25a91447a95e75e4ef16779cde8bf0a95850e32af9689444fd3",
        "77108f98fdcbd4e726567500990bcc7e0ca3c4aaa304a387d20f3b8fbbcd",
        "42a1bd311d7a4303dda5ab078896ae80c18b0af66dff319616eb784e495a",
        "d2ce90d7f772a81747b65f62093b1e0db9e5ba532fafec47508323e67132",
        "7df9444432cb7367cec82f5d44c0d00b67d650a075cd4b70dedd77eb9b10",
        "231b6b5b741347396d62897421d43df9b42e446e358e9c11a9b2184ecbef",
        "0cd8e7a877ef968f1390ec9b3d35a5585cb009290e2fcde7b5ec66d9084b",
        "e44055a619d9dd7fc3166f9487f7cb272912426445998514c15d53a18c86",
        "4ce3a2b7555793988126520eacf2e3066e230c91bee4dd5304f5fd0405b3",
        "5bd99c73135d3d9bc335ee049ef69b3867bf2d7bd1eaa595d8bfc0066ff8",
        "d31509eb0c6caa006c807a623ef84c3d33c195d23ee320c40de0558157c8",
        "22d4b8c569d849aed59d4e0fd7f379586b4b7ff684ed6a189f7486d49b9c",
        "4bad9ba24b96abf924372c8a8fffb10d55354900a77a3db5f205e1b99fcd",
        "8660863a159ad4abe40fa48934163ddde542a6585540fd683cbfd8c00f12",
        "129a284deacc4cdefe58be7137541c047126c8d49e2755ab181ab7e940b0c0"
    ))
    .unwrap();

    assert_eq!(expected.len(), 512);
    assert_rc4_vector(&key, &input, &expected);
}

#[test]
fn rc4_round_trip_and_streaming_state() {
    let plaintext = b"RC4 stream cipher round-trip test".to_vec();
    let key = b"secret-key";

    let mut one_shot = plaintext.clone();
    Rc4::new(key).apply_keystream(&mut one_shot);

    let mut split = plaintext.clone();
    let mut streaming = Rc4::new(key);
    streaming.apply_keystream(&mut split[..7]);
    streaming.apply_keystream(&mut split[7..]);
    assert_eq!(split, one_shot);

    let mut decrypted = one_shot.clone();
    Rc4::new(key).apply_keystream(&mut decrypted);
    assert_eq!(decrypted, plaintext);

    assert!(matches!(Rc4::try_new(&[]), Err(IptError::EmptyRc4Key)));
}

const UCS4_TEST0: [u32; 7] = [0x41, 0xc1, 0x841, 0x1_0041, 0x20_0041, 0x400_0041, 0];
const UCS4_TEST1: &[u8] =
    b"A\xC3\x81\xE0\xA1\x81\xF0\x90\x81\x81\xF8\x88\x80\x81\x81\xFC\x84\x80\x80\x81\x81";
const UCS2_TEST0: [u16; 4] = [0x41, 0xc1, 0x841, 0];
const UCS2_TEST1: &[u8] = b"A\xC3\x81\xE0\xA1\x81";

#[test]
fn utf8test_ucs4_vectors_match_upstream() {
    assert_eq!(utf8::ucs4len(&UCS4_TEST0), 6);
    assert_eq!(utf8::ucs4declen(UCS4_TEST1), 6);
    assert_eq!(utf8::ucs4enclen(&UCS4_TEST0[..6], None), 22);
    assert_eq!(utf8::ucs4enclen(&UCS4_TEST0[..5], None), 16);

    let encoded = utf8::ucs4encode(&UCS4_TEST0[..6], None);
    assert_eq!(encoded.len(), 22);
    assert_eq!(&encoded[..encoded.len() - 1], UCS4_TEST1);
    assert_eq!(encoded[encoded.len() - 1], 0);

    let mut decoded = [0u32; 1024];
    assert_eq!(utf8::ucs4decode(&mut decoded, UCS4_TEST1), 6);
    assert_eq!(utf8::ucs4cmp(&decoded, &UCS4_TEST0), 0);
}

#[test]
fn utf8test_ucs2_vectors_match_upstream() {
    assert_eq!(utf8::ucs2len(&UCS2_TEST0), 3);
    assert_eq!(utf8::ucs2declen(UCS2_TEST1), 3);
    assert_eq!(utf8::ucs2enclen(&UCS2_TEST0[..3], None), 7);
    assert_eq!(utf8::ucs2enclen(&UCS2_TEST0[..2], None), 4);

    let encoded = utf8::ucs2encode(&UCS2_TEST0[..3], None);
    assert_eq!(encoded.len(), 7);
    assert_eq!(&encoded[..encoded.len() - 1], UCS2_TEST1);
    assert_eq!(encoded[encoded.len() - 1], 0);

    let mut decoded = [0u16; 1024];
    assert_eq!(utf8::ucs2decode(&mut decoded, UCS2_TEST1), 3);
    assert_eq!(utf8::ucs2cmp(&decoded, &UCS2_TEST0), 0);
}

#[test]
fn utf8_width_and_validation_match_legacy_rules() {
    assert_eq!(utf8::utf8_width(b"plain ascii"), 1);
    assert_eq!(utf8::utf8_width(b"\xc3\x81"), 1);
    assert_eq!(utf8::utf8_width(b"\xc4\x80"), 2);
    assert_eq!(utf8::utf8_width(b"\xe0\xa1\x81"), 2);
    assert_eq!(utf8::utf8_width(b"\xf0\x90\x81\x81"), 4);
    assert_eq!(utf8::utf8_width(b"\xfc\x84\x80\x80\x81\x81"), 4);
    assert_eq!(utf8::utf8_width(b"\x80"), 0);
    assert_eq!(utf8::utf8_width(b"\xc3"), 0);

    assert!(utf8::validate(UCS4_TEST1).is_ok());
    assert_eq!(
        utf8::validate(b"a\xf0\x90"),
        Err(IptError::InvalidUtf8Sequence { position: 1 })
    );

    let mut terminated = b"ok".to_vec();
    terminated.push(0);
    terminated.push(0xff);
    assert!(utf8::validate(&terminated).is_ok());
}

#[test]
fn utf8_quote_table_uses_overlong_ascii_encoding() {
    let mut quote = [0u8; 128];
    quote[b'a' as usize] = 1;
    quote[0] = 1;

    assert_eq!(utf8::ucs2encode(&[0x61], None).as_ref(), b"a\0");
    assert_eq!(
        utf8::ucs2encode(&[0x61], Some(&quote)).as_ref(),
        b"\xc1\xa1\0"
    );
    assert_eq!(utf8::ucs2enclen(&[0x61], Some(&quote)), 3);

    assert_eq!(utf8::ucs2encode(&[0], None).as_ref(), b"\0");
    assert_eq!(utf8::ucs2encode(&[0], Some(&quote)).as_ref(), b"\xc0\x80\0");
    assert_eq!(utf8::ucs2enclen(&[0], Some(&quote)), 3);
}

#[test]
fn latin1_conversion_round_trips() {
    let latin1 = [0x41, 0xc1, 0xff];
    let encoded = utf8::ucs1encode(&latin1, None);

    assert_eq!(encoded.as_ref(), b"A\xc3\x81\xc3\xbf\0");
    assert_eq!(utf8::ucs1enclen(&latin1, None), encoded.len());
    assert_eq!(utf8::ucs1declen(&encoded[..encoded.len() - 1]), 3);

    let mut decoded = [0u8; 8];
    assert_eq!(utf8::ucs18decode(&mut decoded, &encoded), 3);
    assert_eq!(&decoded[..3], &latin1);
    assert_eq!(utf8::try_ucs1decode(&encoded).unwrap(), latin1);
}

#[test]
fn utf8_lossy_decode_skips_malformed_input() {
    let mut decoded2 = [0u16; 8];
    assert_eq!(utf8::ucs2decode(&mut decoded2, b"a\xffb"), 2);
    assert_eq!(&decoded2[..3], &[0x61, 0x62, 0]);

    let mut decoded4 = [0u32; 8];
    assert_eq!(utf8::ucs4decode(&mut decoded4, b"a\xffb"), 2);
    assert_eq!(&decoded4[..3], &[0x61, 0x62, 0]);
}

#[test]
fn utf8_strict_decode_reports_errors() {
    assert_eq!(
        utf8::try_ucs4decode(b"a\xffb"),
        Err(IptError::InvalidUtf8Sequence { position: 1 })
    );
    assert_eq!(
        utf8::try_ucs2decode(b"\xf0\x90\x81\x81"),
        Err(IptError::Ucs2OutOfRange {
            code_point: 0x10041
        })
    );
    assert_eq!(
        utf8::try_ucs1decode(b"\xc4\x80"),
        Err(IptError::Latin1OutOfRange { code_point: 0x100 })
    );

    // Sofia's analyzer classifies this overlong slash as a three-byte UCS-2
    // sequence, not as an ISO-8859-1 sequence.
    assert_eq!(utf8::ucs1declen(b"\xe0\x80\xaf"), 0);
    assert_eq!(
        utf8::try_ucs1decode(b"\xe0\x80\xaf"),
        Err(IptError::Latin1OutOfRange { code_point: 0x2f })
    );
    let mut latin1 = [0xffu8; 2];
    assert_eq!(utf8::ucs18decode(&mut latin1, b"\xe0\x80\xaf"), 0);
    assert_eq!(latin1[0], 0);
}

#[test]
fn ucs_comparison_helpers_match_upstream_scan_semantics() {
    assert_eq!(utf8::ucs2cmp(&UCS2_TEST0, &UCS2_TEST0), 0);
    assert_eq!(utf8::ucs2cmp(&[0x41, 0], &[0x42, 0]), 0);
    assert_eq!(utf8::ucs2cmp(&[0x41, 0x58, 0], &[0x41, 0x59, 0]), 0);
    assert_eq!(utf8::ucs2cmp(&[0x41, 0], &[0x42, 0x43, 0]), -0x43);
    assert_eq!(utf8::ucs2ncmp(&[0x41, 0], &[0x42, 0], 1), -1);
    assert_eq!(utf8::ucs2ncmp(&[0x41, 0], &[0x42, 0], 2), 0);
    assert_eq!(utf8::ucs2ncmp(&UCS2_TEST0, &[0x41, 0xc1, 0xffff, 0], 3), 0);

    assert_eq!(utf8::ucs4cmp(&UCS4_TEST0, &UCS4_TEST0), 0);
    assert_eq!(utf8::ucs4cmp(&[0x41, 0], &[0x42, 0]), 0);
    assert_eq!(utf8::ucs4cmp(&[0x41, 0x58, 0], &[0x41, 0x59, 0]), 0);
    assert_eq!(utf8::ucs4cmp(&[0x41, 0], &[0x42, 0x43, 0]), -0x43);
    assert_eq!(utf8::ucs4ncmp(&[0x41, 0], &[0x42, 0], 1), -1);
    assert_eq!(utf8::ucs4ncmp(&[0x41, 0], &[0x42, 0], 2), 0);
    assert_eq!(utf8::ucs4ncmp(&UCS4_TEST0, &[0x41, 0xc1, 0xffff, 0], 3), 0);
}
