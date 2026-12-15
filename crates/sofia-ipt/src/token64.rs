//! Token64 encoding and decoding.
//!
//! Token64 uses the URL- and SIP-token-safe alphabet from Sofia SIP's
//! `token64.c`: digits, `-`, lowercase letters, `_`, and uppercase letters.
//! Unlike base64, token64 output is not padded.
//!
//! Sofia SIP has no `token64_d()` implementation. The decoder here uses the
//! normal base64-style bit packing for that alphabet. The upstream encoder's
//! full-three-byte path has a long-standing bit-packing quirk in its third
//! output character, so [`encode`] is byte-compatible with upstream but is
//! not injective for every possible input. Use [`encode_canonical`] when a
//! reversible token64 encoding is required.

use bytes::Bytes;

use crate::IptError;

const ALPHABET: &[u8; 64] = b"0123456789-abcdefghijklmnopqrstuvwxyz_ABCDEFGHIJKLMNOPQRSTUVWXYZ";

#[derive(Clone, Copy)]
enum Packing {
    Sofia,
    Canonical,
}

/// Returns the number of token64 characters needed to encode `input_len`
/// bytes, excluding any NUL terminator.
pub fn encoded_len(input_len: usize) -> usize {
    input_len.saturating_mul(8).saturating_add(5) / 6
}

/// Encodes `data` using Sofia SIP's exact `token64_e()` bit packing.
///
/// This preserves upstream behavior byte-for-byte, including the historical
/// third-character calculation in each complete three-byte group. That
/// calculation does not preserve all bits of the middle byte for arbitrary
/// binary input. Prefer [`encode_canonical`] when the output must be
/// decodeable back to the original bytes.
pub fn encode(data: &[u8]) -> String {
    encode_with_packing(data, Packing::Sofia)
}

/// Encodes `data` using canonical unpadded base64-style bit packing and the
/// token64 alphabet.
///
/// For inputs whose complete groups have zero in bits 2 and 3 of each middle
/// byte, this returns the same string as [`encode`]. Unlike upstream
/// `token64_e()`, this transformation is injective and [`decode`] is its
/// inverse.
pub fn encode_canonical(data: &[u8]) -> String {
    encode_with_packing(data, Packing::Canonical)
}

fn encode_with_packing(data: &[u8], packing: Packing) -> String {
    let mut output = String::with_capacity(encoded_len(data.len()));
    let mut chunks = data.chunks_exact(3);

    for chunk in &mut chunks {
        let h0 = u32::from(chunk[0]);
        let h1 = u32::from(chunk[1]);
        let h2 = u32::from(chunk[2]);

        output.push(ALPHABET[(h0 >> 2) as usize] as char);
        output.push(ALPHABET[(((h0 << 4) | (h1 >> 4)) & 0x3f) as usize] as char);

        let third = match packing {
            Packing::Sofia => ((h1 << 4) | (h2 >> 6)) & 0x3f,
            Packing::Canonical => ((h1 & 0x0f) << 2) | (h2 >> 6),
        };
        output.push(ALPHABET[third as usize] as char);
        output.push(ALPHABET[(h2 & 0x3f) as usize] as char);
    }

    let remainder = chunks.remainder();
    if !remainder.is_empty() {
        let h0 = u32::from(remainder[0]);
        let h1 = remainder.get(1).copied().map_or(0, u32::from);
        output.push(ALPHABET[(h0 >> 2) as usize] as char);
        output.push(ALPHABET[(((h0 & 0x03) << 4) | (h1 >> 4)) as usize] as char);

        if remainder.len() == 2 {
            output.push(ALPHABET[((h1 & 0x0f) << 2) as usize] as char);
        }
    }

    output
}

/// Encodes `data` into `output` using the buffer behavior of `token64_e()`.
///
/// The return value is the full encoded length, excluding the NUL
/// terminator, even when `output` is too small. If `output` is non-empty,
/// this function writes as much of the encoding as fits while reserving one
/// byte for a NUL terminator, then writes that terminator.
pub fn encode_into(output: &mut [u8], data: &[u8]) -> usize {
    encode_into_with_packing(output, data, Packing::Sofia)
}

/// Canonical counterpart to [`encode_into`] for use with [`encode_canonical`].
pub fn encode_canonical_into(output: &mut [u8], data: &[u8]) -> usize {
    encode_into_with_packing(output, data, Packing::Canonical)
}

fn encode_into_with_packing(output: &mut [u8], data: &[u8], packing: Packing) -> usize {
    let encoded = encode_with_packing(data, packing);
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
        b'0'..=b'9' => Some(byte - b'0'),
        b'-' => Some(10),
        b'a'..=b'z' => Some(byte - b'a' + 11),
        b'_' => Some(37),
        b'A'..=b'Z' => Some(byte - b'A' + 38),
        _ => None,
    }
}

fn c_string_slice(input: &[u8]) -> &[u8] {
    let end = input
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(input.len());
    &input[..end]
}

/// Returns the byte length represented by a token64 string.
///
/// A trailing NUL is treated as the end of the string. Every other byte must
/// belong to the token64 alphabet. Because token64 is unpadded, an encoded
/// length congruent to 1 modulo 4 is invalid.
pub fn decoded_len(input: &[u8]) -> Result<usize, IptError> {
    let input = c_string_slice(input);

    if input.len() % 4 == 1 {
        return Err(IptError::InvalidToken64Length {
            length: input.len(),
        });
    }

    for (position, &byte) in input.iter().enumerate() {
        if decode_value(byte).is_none() {
            return Err(IptError::InvalidToken64Character { position, byte });
        }
    }

    Ok(input.len() * 6 / 8)
}

/// Decodes `input` into `output`.
///
/// The returned length is the full decoded length and is not capped by
/// `output.len()`. At most `output.len()` bytes are written.
pub fn decode_into(output: &mut [u8], input: &[u8]) -> Result<usize, IptError> {
    let total_len = decoded_len(input)?;
    let write_limit = total_len.min(output.len());
    let input = c_string_slice(input);

    let mut written = 0usize;
    let mut accumulator = 0u32;
    let mut bits = 0u32;

    for &byte in input {
        let value = decode_value(byte).expect("validated token64 input");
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

    Ok(total_len)
}

/// Decodes a token64 string using canonical base64-style bit packing.
///
/// This is the inverse of [`encode_canonical`]. It also decodes strings
/// produced by upstream `token64_e()`, but because that encoder is lossy for
/// some inputs, decoding such a string cannot always recover the original
/// middle bytes.
pub fn decode(input: &[u8]) -> Result<Bytes, IptError> {
    let mut output = vec![0; decoded_len(input)?];
    decode_into(&mut output, input)?;
    Ok(Bytes::from(output))
}
