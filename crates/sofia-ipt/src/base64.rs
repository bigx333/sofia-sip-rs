//! Base64 encoding and decoding compatible with Sofia SIP's `base64.c`.
//!
//! The decoder implements Sofia SIP's permissive RFC 2045 behavior: bytes
//! outside the base64 alphabet are skipped, and decoding stops at the first
//! padding byte (`=`) or NUL byte.

use bytes::Bytes;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Returns the number of base64 characters needed to encode `input_len`
/// bytes, including padding but excluding any NUL terminator.
///
/// This is the Rust equivalent of Sofia SIP's `BASE64_SIZE()` macro.
pub fn encoded_len(input_len: usize) -> usize {
    input_len.div_ceil(3).saturating_mul(4)
}

/// Encodes `data` as padded base64.
pub fn encode(data: &[u8]) -> String {
    let mut output = String::with_capacity(encoded_len(data.len()));

    for chunk in data.chunks_exact(3) {
        let word = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        output.push(ALPHABET[(word >> 18) as usize & 0x3f] as char);
        output.push(ALPHABET[(word >> 12) as usize & 0x3f] as char);
        output.push(ALPHABET[(word >> 6) as usize & 0x3f] as char);
        output.push(ALPHABET[word as usize & 0x3f] as char);
    }

    let remainder = data.chunks_exact(3).remainder();
    if !remainder.is_empty() {
        let first = u32::from(remainder[0]);
        let second = remainder.get(1).copied().map_or(0, u32::from);
        let word = (first << 16) | (second << 8);

        output.push(ALPHABET[(word >> 18) as usize & 0x3f] as char);
        output.push(ALPHABET[(word >> 12) as usize & 0x3f] as char);
        if remainder.len() == 2 {
            output.push(ALPHABET[(word >> 6) as usize & 0x3f] as char);
        } else {
            output.push('=');
        }
        output.push('=');
    }

    output
}

/// Encodes `data` into `output` using the buffer behavior of `base64_e()`.
///
/// The return value is the full encoded length, excluding the NUL
/// terminator, even when `output` is too small. If `output` is non-empty,
/// this function writes as much of the encoding as fits while reserving one
/// byte for a NUL terminator, then writes that terminator. Bytes after the
/// terminator are left unchanged.
pub fn encode_into(output: &mut [u8], data: &[u8]) -> usize {
    let encoded = encode(data);
    let encoded_len = encoded.len();

    if output.is_empty() {
        return encoded_len;
    }

    let copy_len = encoded_len.min(output.len() - 1);
    output[..copy_len].copy_from_slice(&encoded.as_bytes()[..copy_len]);
    output[copy_len] = 0;

    encoded_len
}

fn decode_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Returns the number of bytes that can be decoded from `input`.
///
/// Like `base64_d(NULL, 0, input)`, this counts alphabet bytes until the
/// first `=` or NUL, skips every other non-alphabet byte, and returns
/// `floor(3 * alphabet_count / 4)`.
pub fn decoded_len(input: &[u8]) -> usize {
    let alphabet_count = input
        .iter()
        .take_while(|&&byte| byte != b'=' && byte != 0)
        .filter(|&&byte| decode_value(byte).is_some())
        .count();

    alphabet_count * 3 / 4
}

/// Decodes `input` into `output` and returns the full decoded length.
///
/// The return value is not capped by `output.len()`, matching `base64_d()`.
/// At most `output.len()` bytes are written.
pub fn decode_into(output: &mut [u8], input: &[u8]) -> usize {
    let total_len = decoded_len(input);
    let write_limit = total_len.min(output.len());

    let mut written = 0usize;
    let mut accumulator = 0u32;
    let mut bits = 0u32;

    for &byte in input {
        if byte == b'=' || byte == 0 {
            break;
        }
        let Some(value) = decode_value(byte) else {
            continue;
        };

        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;

        if bits >= 8 {
            bits -= 8;
            if written < write_limit {
                output[written] = (accumulator >> bits) as u8;
            }
            written += 1;

            accumulator = if bits == 0 {
                0
            } else {
                accumulator & ((1 << bits) - 1)
            };

            if written == total_len {
                break;
            }
        }
    }

    total_len
}

/// Decodes `input` and returns exactly the number of bytes reported by
/// [`decoded_len`].
pub fn decode(input: &[u8]) -> Bytes {
    let mut output = vec![0; decoded_len(input)];
    decode_into(&mut output, input);
    Bytes::from(output)
}
