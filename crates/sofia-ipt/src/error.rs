//! Error type for fallible IPT helper operations.

use thiserror::Error;

/// Errors returned by fallible encoding, decoding, and cipher operations.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum IptError {
    /// RC4 key scheduling requires at least one key byte.
    #[error("RC4 key must not be empty")]
    EmptyRc4Key,

    /// A token64 input byte is outside the token64 alphabet.
    #[error("invalid token64 character 0x{byte:02x} at byte {position}")]
    InvalidToken64Character {
        /// Byte offset in the encoded input.
        position: usize,
        /// Invalid input byte.
        byte: u8,
    },

    /// Unpadded base64-style encodings cannot have a length congruent to 1
    /// modulo 4.
    #[error("token64 input length {length} is not representable without padding")]
    InvalidToken64Length {
        /// Encoded input length in bytes.
        length: usize,
    },

    /// The input is not a structurally valid RFC 2279 UTF-8 byte sequence.
    #[error("invalid UTF-8 sequence at byte {position}")]
    InvalidUtf8Sequence {
        /// Byte offset at which the invalid sequence starts.
        position: usize,
    },

    /// A UCS-4 value cannot be represented in UCS-2.
    #[error("UCS-4 code point U+{code_point:04X} cannot be represented in UCS-2")]
    Ucs2OutOfRange {
        /// Code point that is outside the basic multilingual plane.
        code_point: u32,
    },

    /// A UCS-4 value cannot be represented in ISO-8859-1.
    #[error("UCS-4 code point U+{code_point:04X} cannot be represented in ISO-8859-1")]
    Latin1OutOfRange {
        /// Code point that is outside the Latin-1 range.
        code_point: u32,
    },
}
