//! MESSAGE-INTEGRITY HMAC-SHA1 and FINGERPRINT CRC-32 support.
//!
//! The implementation deliberately separates the RFC 5389 algorithm from the
//! legacy RFC 3489 algorithm. RFC 3489 zero-padded the HMAC input to a
//! multiple of 64 bytes; RFC 5389 removed that padding step. The cookie in the
//! transaction-id wire field selects between the two formats.

use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::error::{Result, StunError};
use crate::message::{
    packet_end_checks, ATTR_FINGERPRINT, ATTR_FINGERPRINT_DRAFT, ATTR_MESSAGE_INTEGRITY,
    HEADER_BYTES, MAGIC_COOKIE,
};

/// XOR mask applied to the CRC-32 when encoding a FINGERPRINT attribute.
pub const FINGERPRINT_XOR: u32 = 0x5354_554e;

type HmacSha1 = Hmac<Sha1>;

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                0xedb8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

/// Computes the standard IEEE CRC-32 used by RFC 5389 FINGERPRINT.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for byte in data {
        let index = ((crc ^ u32::from(*byte)) & 0xff) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[index];
    }
    !crc
}

pub(crate) fn integrity_digest(input: &[u8], password: &[u8], legacy_rfc3489: bool) -> [u8; 20] {
    integrity_mac(input, password, legacy_rfc3489)
        .finalize()
        .into_bytes()
        .into()
}

fn integrity_mac(input: &[u8], password: &[u8], legacy_rfc3489: bool) -> HmacSha1 {
    let mut mac = HmacSha1::new_from_slice(password).expect("HMAC-SHA1 accepts keys of any size");
    if legacy_rfc3489 {
        let padded_len = input.len() + ((64 - (input.len() % 64)) % 64);
        let mut padded = Vec::with_capacity(padded_len);
        padded.extend_from_slice(input);
        padded.resize(padded_len, 0);
        mac.update(&padded);
    } else {
        mac.update(input);
    }
    mac
}

#[derive(Debug)]
struct RawAttribute {
    attribute_type: u16,
    start: usize,
    value_len: usize,
}

impl RawAttribute {
    fn value_range(&self) -> std::ops::Range<usize> {
        self.start + 4..self.start + 4 + self.value_len
    }
}

fn raw_attributes(input: &[u8]) -> Result<(usize, Vec<RawAttribute>)> {
    let end = packet_end_checks(input)?;
    let mut offset = HEADER_BYTES;
    let mut attributes = Vec::new();

    while offset < end {
        if end - offset < 4 {
            return Err(StunError::decode("truncated STUN attribute header"));
        }
        let attribute_type = u16::from_be_bytes([input[offset], input[offset + 1]]);
        let value_len = usize::from(u16::from_be_bytes([input[offset + 2], input[offset + 3]]));
        let value_start = offset + 4;
        let value_end = value_start
            .checked_add(value_len)
            .ok_or_else(|| StunError::decode("STUN attribute length overflow"))?;
        let attribute_end = if legacy_format(input) {
            value_end
        } else {
            value_start
                .checked_add(value_len + ((4 - (value_len % 4)) % 4))
                .ok_or_else(|| StunError::decode("STUN attribute padding overflow"))?
        };
        if value_end > end || attribute_end > end {
            return Err(StunError::decode(
                "STUN attribute extends beyond the declared message length",
            ));
        }
        attributes.push(RawAttribute {
            attribute_type,
            start: offset,
            value_len,
        });
        offset = attribute_end;
    }

    if offset != end {
        return Err(StunError::decode(
            "STUN attributes end before message length",
        ));
    }
    Ok((end, attributes))
}

fn find_attribute(attributes: &[RawAttribute], attribute_type: u16) -> Option<&RawAttribute> {
    attributes
        .iter()
        .find(|attribute| attribute.attribute_type == attribute_type)
}

fn legacy_format(input: &[u8]) -> bool {
    input.len() < 8 || input[4..8] != MAGIC_COOKIE.to_be_bytes()
}

fn integrity_input(input: &[u8]) -> Result<(Vec<u8>, bool, RawAttribute)> {
    let (_end, attributes) = raw_attributes(input)?;
    let Some(attribute) = find_attribute(&attributes, ATTR_MESSAGE_INTEGRITY) else {
        return Err(StunError::IntegrityMissing);
    };
    if attribute.value_len != 20 {
        return Err(StunError::decode("MESSAGE-INTEGRITY length is not 20"));
    }
    if attribute.start < HEADER_BYTES {
        return Err(StunError::decode(
            "MESSAGE-INTEGRITY starts inside the header",
        ));
    }

    let adjusted_body_len = attribute.start - HEADER_BYTES + 24;
    if adjusted_body_len > usize::from(u16::MAX) {
        return Err(StunError::decode(
            "MESSAGE-INTEGRITY position overflows the length field",
        ));
    }

    let mut hmac_input = Vec::with_capacity(attribute.start);
    hmac_input.extend_from_slice(&input[..HEADER_BYTES]);
    hmac_input[2..4].copy_from_slice(&(adjusted_body_len as u16).to_be_bytes());
    hmac_input.extend_from_slice(&input[HEADER_BYTES..attribute.start]);
    Ok((
        hmac_input,
        legacy_format(input),
        RawAttribute {
            attribute_type: attribute.attribute_type,
            start: attribute.start,
            value_len: attribute.value_len,
        },
    ))
}

/// Derives the RFC 5389 long-term credential key.
///
/// The returned 16-byte value is `MD5(username ":" realm ":" password)`.
/// RFC 5389 requires the textual inputs to be SASLprep-processed before this
/// digest is formed; this helper accepts bytes so callers can provide the
/// correctly prepared representation for their deployment.
pub fn long_term_key(username: &[u8], realm: &[u8], password: &[u8]) -> [u8; 16] {
    let mut input = Vec::with_capacity(username.len() + realm.len() + password.len() + 2);
    input.extend_from_slice(username);
    input.push(b':');
    input.extend_from_slice(realm);
    input.push(b':');
    input.extend_from_slice(password);
    sofia_su::md5::md5_bytes(&input)
}

/// Calculates the HMAC-SHA1 digest for an encoded STUN message containing a
/// MESSAGE-INTEGRITY attribute. The digest bytes already present in the
/// attribute are ignored; the RFC-required adjusted length input is rebuilt.
pub fn calculate_message_integrity(input: &[u8], password: &[u8]) -> Result<[u8; 20]> {
    let (hmac_input, legacy, _) = integrity_input(input)?;
    Ok(integrity_digest(&hmac_input, password, legacy))
}

/// Verifies the first MESSAGE-INTEGRITY attribute in an encoded STUN message.
/// RFC 3489 or RFC 5389 processing is selected by the magic cookie.
pub fn verify_message_integrity(input: &[u8], password: &[u8]) -> Result<()> {
    let (hmac_input, legacy, attribute) = integrity_input(input)?;
    let mac = integrity_mac(&hmac_input, password, legacy);
    mac.verify_slice(&input[attribute.value_range()])
        .map_err(|_| StunError::IntegrityMismatch)
}

fn fingerprint_input(input: &[u8]) -> Result<(Vec<u8>, RawAttribute)> {
    let (_end, attributes) = raw_attributes(input)?;
    let attribute = find_attribute(&attributes, ATTR_FINGERPRINT).or_else(|| {
        attributes
            .iter()
            .find(|attribute| attribute.attribute_type == ATTR_FINGERPRINT_DRAFT)
    });
    let Some(attribute) = attribute else {
        return Err(StunError::FingerprintMissing);
    };
    if attribute.value_len != 4 {
        return Err(StunError::decode("FINGERPRINT length is not 4"));
    }
    if attribute.start < HEADER_BYTES {
        return Err(StunError::decode("FINGERPRINT starts inside the header"));
    }

    let adjusted_body_len = attribute.start - HEADER_BYTES + 8;
    if adjusted_body_len > usize::from(u16::MAX) {
        return Err(StunError::decode(
            "FINGERPRINT position overflows the length field",
        ));
    }

    let mut crc_input = Vec::with_capacity(attribute.start);
    crc_input.extend_from_slice(&input[..HEADER_BYTES]);
    crc_input[2..4].copy_from_slice(&(adjusted_body_len as u16).to_be_bytes());
    crc_input.extend_from_slice(&input[HEADER_BYTES..attribute.start]);
    Ok((
        crc_input,
        RawAttribute {
            attribute_type: attribute.attribute_type,
            start: attribute.start,
            value_len: attribute.value_len,
        },
    ))
}

/// Calculates the RFC 5389 FINGERPRINT value for an encoded STUN message
/// containing a FINGERPRINT attribute. The existing value bytes are ignored.
pub fn calculate_fingerprint(input: &[u8]) -> Result<u32> {
    let (crc_input, _) = fingerprint_input(input)?;
    Ok(crc32_ieee(&crc_input) ^ FINGERPRINT_XOR)
}

/// Verifies the first FINGERPRINT attribute in an encoded STUN message. A
/// draft-era `0x0023` fingerprint is accepted for Sofia/3489bis compatibility,
/// but newly encoded messages always use the RFC 5389 `0x8028` type.
pub fn verify_fingerprint(input: &[u8]) -> Result<()> {
    let (crc_input, attribute) = fingerprint_input(input)?;
    let expected = crc32_ieee(&crc_input) ^ FINGERPRINT_XOR;
    let received = u32::from_be_bytes([
        input[attribute.value_range().start],
        input[attribute.value_range().start + 1],
        input[attribute.value_range().start + 2],
        input[attribute.value_range().start + 3],
    ]);
    if expected == received {
        Ok(())
    } else {
        Err(StunError::FingerprintMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{StunAttribute, StunMessage};

    #[test]
    fn crc32_ieee_matches_standard_check_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn modern_message_integrity_and_fingerprint_round_trip() {
        let message = StunMessage::binding_request()
            .with_attribute(StunAttribute::Username(bytes::Bytes::from_static(b"alice")));
        let encoded = message.encode_authenticated(b"secret", true).unwrap();
        verify_message_integrity(&encoded, b"secret").unwrap();
        verify_fingerprint(&encoded).unwrap();
        assert_eq!(
            calculate_message_integrity(&encoded, b"secret").unwrap(),
            match crate::message::StunMessage::decode(&encoded)
                .unwrap()
                .attribute(ATTR_MESSAGE_INTEGRITY)
                .unwrap()
            {
                StunAttribute::MessageIntegrity(digest) => *digest,
                _ => unreachable!(),
            }
        );
    }

    #[test]
    fn modern_integrity_rejects_wrong_password() {
        let encoded = StunMessage::binding_request()
            .encode_authenticated(b"secret", false)
            .unwrap();
        assert!(matches!(
            verify_message_integrity(&encoded, b"wrong"),
            Err(StunError::IntegrityMismatch)
        ));
    }

    #[test]
    fn legacy_integrity_uses_rfc3489_zero_padding() {
        let transaction_id = crate::message::StunTransactionId::from_bytes([
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        ]);
        let message = StunMessage::with_transaction_id(
            crate::message::StunMessageType::BindingRequest,
            transaction_id,
        )
        .with_attribute(StunAttribute::Username(bytes::Bytes::from_static(b"alice")));
        let encoded = message.encode_authenticated(b"secret", false).unwrap();
        verify_message_integrity(&encoded, b"secret").unwrap();

        let expected: [u8; 20] = [
            0xbc, 0x35, 0xe4, 0x39, 0xd1, 0xd9, 0xb2, 0x32, 0x08, 0x86, 0x33, 0x73, 0x6a, 0xcb,
            0xcb, 0x10, 0x29, 0xb1, 0x22, 0xeb,
        ];
        assert_eq!(
            calculate_message_integrity(&encoded, b"secret").unwrap(),
            expected
        );

        // The legacy padded algorithm differs from RFC 5389 for this input.
        let (hmac_input, _, _) = integrity_input(&encoded).unwrap();
        assert!(!hmac_input.len().is_multiple_of(64));
    }

    #[test]
    fn fingerprint_rejects_bit_errors() {
        let mut encoded = StunMessage::binding_request()
            .encode_with_fingerprint()
            .unwrap()
            .to_vec();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        assert!(matches!(
            verify_fingerprint(&encoded),
            Err(StunError::FingerprintMismatch)
        ));
    }
}
