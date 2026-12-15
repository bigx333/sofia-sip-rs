//! Legacy RFC 2279 UTF-8, UCS-2, UCS-4, and ISO-8859-1 helpers.
//!
//! These functions preserve Sofia SIP's historical UTF-8 behavior. In
//! particular, structurally valid five- and six-byte sequences and overlong
//! encodings are accepted even though they are rejected by modern UTF-8.
//! Byte slices are treated as NUL-terminated strings: the first zero byte
//! ends the input, matching the C APIs.

use bytes::Bytes;

use crate::IptError;

/// UTF-8 code unit used by the upstream C API.
pub type Utf8 = u8;
/// ISO-8859-1 code unit.
pub type Ucs1 = u8;
/// UCS-2 code unit.
pub type Ucs2 = u16;
/// UCS-4 code unit.
pub type Ucs4 = u32;

#[derive(Clone, Copy, Debug, Default)]
struct Analysis {
    ascii: usize,
    latin1: usize,
    ucs2: usize,
    ucs4: usize,
    errors: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SequenceClass {
    Ascii,
    Latin1,
    Ucs2,
    Ucs4,
    Invalid,
}

fn c_string_end(input: &[u8]) -> usize {
    input
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(input.len())
}

fn is_continuation(byte: u8) -> bool {
    byte & 0xc0 == 0x80
}

fn classify(lead: u8) -> (SequenceClass, usize) {
    if lead & 0x80 == 0 {
        (SequenceClass::Ascii, 1)
    } else if lead & 0xfc == 0xc0 {
        // C0..C3 are the two-byte ISO-8859-1 range in Sofia's analyzer.
        (SequenceClass::Latin1, 2)
    } else if lead & 0xe0 == 0xc0 {
        (SequenceClass::Ucs2, 2)
    } else if lead & 0xf0 == 0xe0 {
        (SequenceClass::Ucs2, 3)
    } else if lead & 0xf8 == 0xf0 {
        (SequenceClass::Ucs4, 4)
    } else if lead & 0xfc == 0xf8 {
        (SequenceClass::Ucs4, 5)
    } else if lead & 0xfe == 0xfc {
        (SequenceClass::Ucs4, 6)
    } else {
        (SequenceClass::Invalid, 0)
    }
}

fn sequence_at(input: &[u8], position: usize, end: usize) -> Option<(SequenceClass, usize)> {
    let (class, width) = classify(*input.get(position)?);
    if class == SequenceClass::Invalid || position + width > end {
        return None;
    }

    if input[position + 1..position + width]
        .iter()
        .all(|&byte| is_continuation(byte))
    {
        Some((class, width))
    } else {
        None
    }
}

fn decode_sequence(input: &[u8], position: usize, width: usize) -> u32 {
    match width {
        1 => u32::from(input[position]),
        2 => (u32::from(input[position] & 0x1f) << 6) | u32::from(input[position + 1] & 0x3f),
        3 => {
            (u32::from(input[position] & 0x0f) << 12)
                | (u32::from(input[position + 1] & 0x3f) << 6)
                | u32::from(input[position + 2] & 0x3f)
        }
        4 => {
            (u32::from(input[position] & 0x07) << 18)
                | (u32::from(input[position + 1] & 0x3f) << 12)
                | (u32::from(input[position + 2] & 0x3f) << 6)
                | u32::from(input[position + 3] & 0x3f)
        }
        5 => {
            (u32::from(input[position] & 0x03) << 24)
                | (u32::from(input[position + 1] & 0x3f) << 18)
                | (u32::from(input[position + 2] & 0x3f) << 12)
                | (u32::from(input[position + 3] & 0x3f) << 6)
                | u32::from(input[position + 4] & 0x3f)
        }
        6 => {
            (u32::from(input[position] & 0x01) << 30)
                | (u32::from(input[position + 1] & 0x3f) << 24)
                | (u32::from(input[position + 2] & 0x3f) << 18)
                | (u32::from(input[position + 3] & 0x3f) << 12)
                | (u32::from(input[position + 4] & 0x3f) << 6)
                | u32::from(input[position + 5] & 0x3f)
        }
        _ => unreachable!("invalid UTF-8 sequence width"),
    }
}

fn analyze(input: &[u8]) -> Analysis {
    let end = c_string_end(input);
    let mut analysis = Analysis::default();
    let mut position = 0usize;

    while position < end {
        match sequence_at(input, position, end) {
            Some((SequenceClass::Ascii, width)) => {
                analysis.ascii += 1;
                position += width;
            }
            Some((SequenceClass::Latin1, width)) => {
                analysis.latin1 += 1;
                position += width;
            }
            Some((SequenceClass::Ucs2, width)) => {
                analysis.ucs2 += 1;
                position += width;
            }
            Some((SequenceClass::Ucs4, width)) => {
                analysis.ucs4 += 1;
                position += width;
            }
            Some((SequenceClass::Invalid, _)) | None => {
                analysis.errors += 1;
                position += 1;
            }
        }
    }

    analysis
}

/// Validates input as Sofia SIP's structural RFC 2279 UTF-8.
///
/// This validation accepts legacy five- and six-byte forms and overlong
/// encodings. It rejects stray continuation bytes, missing continuation
/// bytes, and leading bytes `0xfe` and `0xff`.
pub fn validate(input: &[u8]) -> Result<(), IptError> {
    let end = c_string_end(input);
    let mut position = 0usize;

    while position < end {
        let Some((_, width)) = sequence_at(input, position, end) else {
            return Err(IptError::InvalidUtf8Sequence { position });
        };
        position += width;
    }

    Ok(())
}

/// Returns the width of the widest character cell in `input`.
///
/// This matches `utf8_width()`: it returns `1` for ASCII/Latin-1-only input,
/// `2` when a UCS-2 sequence is present, `4` when a UCS-4 sequence is
/// present, and `0` if any sequence is malformed.
pub fn utf8_width(input: &[u8]) -> usize {
    let analysis = analyze(input);

    if analysis.errors != 0 {
        0
    } else if analysis.ucs4 != 0 {
        4
    } else if analysis.ucs2 != 0 {
        2
    } else {
        1
    }
}

fn push_two_byte(output: &mut Vec<u8>, code_point: u32) {
    output.push(((code_point >> 6) as u8 & 0x1f) | 0xc0);
    output.push((code_point as u8 & 0x3f) | 0x80);
}

fn push_utf8(output: &mut Vec<u8>, code_point: u32) -> bool {
    if code_point <= 0x7f {
        output.push(code_point as u8);
    } else if code_point <= 0x7ff {
        push_two_byte(output, code_point);
    } else if code_point <= 0xffff {
        output.push(((code_point >> 12) as u8 & 0x0f) | 0xe0);
        output.push(((code_point >> 6) as u8 & 0x3f) | 0x80);
        output.push((code_point as u8 & 0x3f) | 0x80);
    } else if code_point <= 0x1f_ffff {
        output.push(((code_point >> 18) as u8 & 0x07) | 0xf0);
        output.push(((code_point >> 12) as u8 & 0x3f) | 0x80);
        output.push(((code_point >> 6) as u8 & 0x3f) | 0x80);
        output.push((code_point as u8 & 0x3f) | 0x80);
    } else if code_point <= 0x3ff_ffff {
        output.push(((code_point >> 24) as u8 & 0x03) | 0xf8);
        output.push(((code_point >> 18) as u8 & 0x3f) | 0x80);
        output.push(((code_point >> 12) as u8 & 0x3f) | 0x80);
        output.push(((code_point >> 6) as u8 & 0x3f) | 0x80);
        output.push((code_point as u8 & 0x3f) | 0x80);
    } else if code_point <= 0x7fff_ffff {
        output.push(((code_point >> 30) as u8 & 0x01) | 0xfc);
        output.push(((code_point >> 24) as u8 & 0x3f) | 0x80);
        output.push(((code_point >> 18) as u8 & 0x3f) | 0x80);
        output.push(((code_point >> 12) as u8 & 0x3f) | 0x80);
        output.push(((code_point >> 6) as u8 & 0x3f) | 0x80);
        output.push((code_point as u8 & 0x3f) | 0x80);
    } else {
        return false;
    }

    true
}

fn quoted(code_point: u32, quote: Option<&[u8; 128]>) -> bool {
    code_point < 0x80 && quote.is_some_and(|table| table[code_point as usize] != 0)
}

fn encode_code_units<I>(code_points: I, quote: Option<&[u8; 128]>) -> Vec<u8>
where
    I: IntoIterator<Item = u32>,
{
    let mut output = Vec::new();

    for code_point in code_points {
        if code_point <= 0x7f {
            if quoted(code_point, quote) {
                push_two_byte(&mut output, code_point);
            } else {
                if code_point == 0 {
                    break;
                }
                output.push(code_point as u8);
            }
        } else {
            push_utf8(&mut output, code_point);
        }
    }

    output.push(0);
    output
}

fn encoded_len_code_units<I>(code_points: I, quote: Option<&[u8; 128]>) -> usize
where
    I: IntoIterator<Item = u32>,
{
    let mut len = 1usize;

    for code_point in code_points {
        if code_point < 0x80 {
            if quoted(code_point, quote) {
                len += 2;
            } else {
                if code_point == 0 {
                    break;
                }
                len += 1;
            }
        } else if code_point < 0x800 {
            len += 2;
        } else if code_point < 0x1_0000 {
            len += 3;
        } else if code_point < 0x20_0000 {
            len += 4;
        } else if code_point < 0x400_0000 {
            len += 5;
        } else if code_point < 0x8000_0000 {
            len += 6;
        }
    }

    len
}

/// Decodes a UTF-8 C string into a UCS-2 buffer, skipping malformed bytes.
///
/// The return value is the number of UCS-2 elements written, excluding the
/// terminating zero. If capacity remains, `output[returned]` is set to zero.
/// Only one-, two-, and three-byte UTF-8 sequences are decoded, matching
/// `ucs2decode()`.
pub fn ucs2decode(output: &mut [Ucs2], input: &[Utf8]) -> usize {
    let end = c_string_end(input);
    let mut position = 0usize;
    let mut written = 0usize;

    while position < end {
        if written == output.len() {
            break;
        }

        if let Some((_, width @ (1..=3))) = sequence_at(input, position, end) {
            output[written] = decode_sequence(input, position, width) as u16;
            written += 1;
            position += width;
        } else {
            position += 1;
        }
    }

    if written < output.len() {
        output[written] = 0;
    }

    written
}

/// Decodes a UTF-8 C string into a UCS-4 buffer, skipping malformed bytes.
///
/// The return value is the number of UCS-4 elements written, excluding the
/// terminating zero. If capacity remains, `output[returned]` is set to zero.
pub fn ucs4decode(output: &mut [Ucs4], input: &[Utf8]) -> usize {
    let end = c_string_end(input);
    let mut position = 0usize;
    let mut written = 0usize;

    while position < end {
        if written == output.len() {
            break;
        }

        if let Some((_, width)) = sequence_at(input, position, end) {
            output[written] = decode_sequence(input, position, width);
            written += 1;
            position += width;
        } else {
            position += 1;
        }
    }

    if written < output.len() {
        output[written] = 0;
    }

    written
}

/// Decodes a UTF-8 C string into an ISO-8859-1 buffer.
///
/// Malformed sequences, characters outside the Latin-1 range, and wider
/// overlong forms classified as UCS-2 or UCS-4 by Sofia's analyzer are
/// skipped. The upstream implementation of this function was never
/// completed, so this behavior follows the lossy decoding style of
/// `ucs2decode()` and `ucs4decode()`.
pub fn ucs18decode(output: &mut [u8], input: &[Utf8]) -> usize {
    let end = c_string_end(input);
    let mut position = 0usize;
    let mut written = 0usize;

    while position < end {
        if written == output.len() {
            break;
        }

        if let Some((_, width)) = sequence_at(input, position, end) {
            let code_point = decode_sequence(input, position, width);
            if width <= 2 && code_point <= 0xff {
                output[written] = code_point as u8;
                written += 1;
            }
            position += width;
        } else {
            position += 1;
        }
    }

    if written < output.len() {
        output[written] = 0;
    }

    written
}

/// Encodes ISO-8859-1 bytes as legacy UTF-8 and appends a NUL terminator.
///
/// The returned byte string includes the terminator, matching the byte count
/// returned by the upstream-length helpers. ASCII characters whose entries
/// in `quote` are nonzero are encoded in their two-byte overlong form. An
/// unquoted zero byte ends the input.
pub fn ucs1encode(input: &[Ucs1], quote: Option<&[u8; 128]>) -> Bytes {
    Bytes::from(encode_code_units(
        input.iter().map(|&byte| u32::from(byte)),
        quote,
    ))
}

/// Encodes UCS-2 as legacy UTF-8 and appends a NUL terminator.
///
/// The returned byte string includes the terminator. ASCII characters whose
/// entries in `quote` are nonzero are encoded in their two-byte overlong
/// form. An unquoted zero element ends the input.
pub fn ucs2encode(input: &[Ucs2], quote: Option<&[u8; 128]>) -> Bytes {
    Bytes::from(encode_code_units(
        input.iter().map(|&unit| u32::from(unit)),
        quote,
    ))
}

/// Encodes UCS-4 as legacy UTF-8 and appends a NUL terminator.
///
/// Values above `0x7fff_ffff` cannot be represented in RFC 2279 UTF-8 and
/// are skipped, matching `ucs4encode()`. The returned byte string includes
/// the terminator.
pub fn ucs4encode(input: &[Ucs4], quote: Option<&[u8; 128]>) -> Bytes {
    Bytes::from(encode_code_units(input.iter().copied(), quote))
}

/// Number of ISO-8859-1 characters represented by valid UTF-8 input, or zero
/// when the input is malformed or contains a non-Latin-1 sequence.
pub fn ucs1declen(input: &[Utf8]) -> usize {
    let analysis = analyze(input);

    if analysis.errors != 0 || analysis.ucs2 != 0 || analysis.ucs4 != 0 {
        0
    } else {
        analysis.ascii + analysis.latin1
    }
}

/// Number of UCS-2 characters represented by valid UTF-8 input, or zero when
/// the input is malformed or contains a sequence requiring UCS-4.
pub fn ucs2declen(input: &[Utf8]) -> usize {
    let analysis = analyze(input);

    if analysis.errors != 0 || analysis.ucs4 != 0 {
        0
    } else {
        analysis.ascii + analysis.latin1 + analysis.ucs2
    }
}

/// Number of UCS-4 characters represented by valid UTF-8 input, or zero when
/// the input is malformed.
pub fn ucs4declen(input: &[Utf8]) -> usize {
    let analysis = analyze(input);

    if analysis.errors != 0 {
        0
    } else {
        analysis.ascii + analysis.latin1 + analysis.ucs2 + analysis.ucs4
    }
}

/// Length of the legacy UTF-8 encoding of an ISO-8859-1 string, including
/// the final NUL byte.
pub fn ucs1enclen(input: &[Ucs1], quote: Option<&[u8; 128]>) -> usize {
    encoded_len_code_units(input.iter().map(|&byte| u32::from(byte)), quote)
}

/// Length of the legacy UTF-8 encoding of a UCS-2 string, including the
/// final NUL byte.
pub fn ucs2enclen(input: &[Ucs2], quote: Option<&[u8; 128]>) -> usize {
    encoded_len_code_units(input.iter().map(|&unit| u32::from(unit)), quote)
}

/// Length of the legacy UTF-8 encoding of a UCS-4 string, including the
/// final NUL byte.
pub fn ucs4enclen(input: &[Ucs4], quote: Option<&[u8; 128]>) -> usize {
    encoded_len_code_units(input.iter().copied(), quote)
}

/// Number of nonzero UCS-2 elements before the first zero element.
pub fn ucs2len(input: &[Ucs2]) -> usize {
    input
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(input.len())
}

/// Number of nonzero UCS-4 elements before the first zero element.
pub fn ucs4len(input: &[Ucs4]) -> usize {
    input
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(input.len())
}

/// Compares two NUL-terminated UCS-2 strings using upstream's exact scan.
///
/// This preserves the nonstandard behavior of `ucs2cmp()`: differing
/// nonzero elements are skipped, and comparison stops with zero at the first
/// equal element. Consequently, strings with an equal first element compare
/// equal regardless of their suffixes.
pub fn ucs2cmp(left: &[Ucs2], right: &[Ucs2]) -> i32 {
    ucs2ncmp(left, right, left.len().max(right.len()).saturating_add(1))
}

/// Compares at most `n` elements using upstream's exact `ucs2ncmp()` scan.
///
/// This is not a lexicographic comparison. It returns the difference found
/// at a terminating zero or at the end of the scan, but returns zero when an
/// equal element is reached first.
pub fn ucs2ncmp(left: &[Ucs2], right: &[Ucs2], n: usize) -> i32 {
    let mut difference = 0;

    for index in 0..n {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        difference = i32::from(a) - i32::from(b);

        if difference == 0 || a == 0 || b == 0 {
            break;
        }
    }

    difference
}

/// Compares two NUL-terminated UCS-4 strings using upstream's exact scan.
///
/// This preserves the same nonstandard comparison behavior as [`ucs2cmp`].
pub fn ucs4cmp(left: &[Ucs4], right: &[Ucs4]) -> i32 {
    ucs4ncmp(left, right, left.len().max(right.len()).saturating_add(1))
}

/// Compares at most `n` elements using upstream's exact `ucs4ncmp()` scan.
///
/// This is not a lexicographic comparison; see [`ucs2ncmp`] for the scan
/// semantics preserved here.
pub fn ucs4ncmp(left: &[Ucs4], right: &[Ucs4], n: usize) -> i32 {
    let mut difference = 0;

    for index in 0..n {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        difference = a.wrapping_sub(b) as i32;

        if difference == 0 || a == 0 || b == 0 {
            break;
        }
    }

    difference
}

fn decode_validated(input: &[Utf8]) -> Result<Vec<(u32, usize)>, IptError> {
    validate(input)?;

    let end = c_string_end(input);
    let mut position = 0usize;
    let mut output = Vec::new();

    while position < end {
        let (_, width) =
            sequence_at(input, position, end).expect("validated UTF-8 sequence must remain valid");
        output.push((decode_sequence(input, position, width), width));
        position += width;
    }

    Ok(output)
}

/// Strictly decodes legacy UTF-8 into UCS-2 elements.
///
/// Unlike [`ucs2decode`], malformed input and sequences wider than three
/// bytes return an error instead of being skipped.
pub fn try_ucs2decode(input: &[Utf8]) -> Result<Vec<Ucs2>, IptError> {
    decode_validated(input)?
        .into_iter()
        .map(|(code_point, width)| {
            if width <= 3 && code_point <= 0xffff {
                Ok(code_point as u16)
            } else {
                Err(IptError::Ucs2OutOfRange { code_point })
            }
        })
        .collect()
}

/// Strictly decodes legacy UTF-8 into UCS-4 elements.
pub fn try_ucs4decode(input: &[Utf8]) -> Result<Vec<Ucs4>, IptError> {
    Ok(decode_validated(input)?
        .into_iter()
        .map(|(code_point, _)| code_point)
        .collect())
}

/// Strictly decodes legacy UTF-8 into ISO-8859-1 bytes.
pub fn try_ucs1decode(input: &[Utf8]) -> Result<Vec<Ucs1>, IptError> {
    decode_validated(input)?
        .into_iter()
        .map(|(code_point, width)| {
            if width <= 2 && code_point <= 0xff {
                Ok(code_point as u8)
            } else {
                Err(IptError::Latin1OutOfRange { code_point })
            }
        })
        .collect()
}
