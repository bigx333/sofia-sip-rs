//! RFC 3489 and RFC 5389 STUN wire-format encoding and decoding.
//!
//! RFC 3489 used a 128-bit transaction ID occupying bytes 4 through 19 of the
//! header. RFC 5389 split that field into the magic cookie (`0x2112A442`) and
//! a 96-bit transaction ID. [`StunTransactionId`] deliberately stores the
//! complete 16-byte wire field so one type can represent both formats exactly.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{BufMut, Bytes, BytesMut};
use rand::RngCore;

use crate::error::{Result, StunError};
use crate::integrity::{crc32_ieee, integrity_digest, FINGERPRINT_XOR};

/// RFC 5389 magic cookie.
pub const MAGIC_COOKIE: u32 = 0x2112_a442;
/// Default STUN port assigned for both UDP and TCP.
pub const STUN_DEFAULT_PORT: u16 = 3478;
/// Number of bytes in the transaction-id wire field.
pub const TRANSACTION_ID_BYTES: usize = 16;
/// STUN header length in bytes.
pub const HEADER_BYTES: usize = 20;

pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_RESPONSE_ADDRESS: u16 = 0x0002;
pub const ATTR_CHANGE_REQUEST: u16 = 0x0003;
pub const ATTR_SOURCE_ADDRESS: u16 = 0x0004;
pub const ATTR_CHANGED_ADDRESS: u16 = 0x0005;
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_PASSWORD: u16 = 0x0007;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_UNKNOWN_ATTRIBUTES: u16 = 0x000a;
pub const ATTR_REFLECTED_FROM: u16 = 0x000b;
pub const ATTR_REALM: u16 = 0x0014;
pub const ATTR_NONCE: u16 = 0x0015;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// Draft-era fingerprint type used by 3489bis implementations, including the
/// upstream Sofia headers.
pub const ATTR_FINGERPRINT_DRAFT: u16 = 0x0023;
pub const ATTR_SOFTWARE: u16 = 0x8022;
pub const ATTR_ALTERNATE_SERVER: u16 = 0x8023;
pub const ATTR_REFRESH_INTERVAL: u16 = 0x8024;
/// RFC 5389 fingerprint type.
pub const ATTR_FINGERPRINT: u16 = 0x8028;

const CHANGE_IP_BIT: u32 = 0x0004;
const CHANGE_PORT_BIT: u32 = 0x0002;
const IPV4_ADDRESS_LEN: usize = 8;
const IPV6_ADDRESS_LEN: usize = 20;

/// STUN message type in wire-encoded form.
///
/// Binding Request/Response values are numerically identical in RFC 3489 and
/// RFC 5389. Unknown values are preserved so extension methods such as TURN
/// can be carried without loss.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum StunMessageType {
    /// Binding Request (`0x0001`).
    BindingRequest,
    /// Binding Response (`0x0101`).
    BindingResponse,
    /// Binding Error Response (`0x0111`).
    BindingErrorResponse,
    /// RFC 3489 Shared Secret Request (`0x0002`).
    SharedSecretRequest,
    /// RFC 3489 Shared Secret Response (`0x0102`).
    SharedSecretResponse,
    /// RFC 3489 Shared Secret Error Response (`0x0112`).
    SharedSecretErrorResponse,
    /// RFC 5389 Binding Indication (`0x0011`).
    BindingIndication,
    /// Another wire-encoded message type.
    Unknown(u16),
}

impl StunMessageType {
    /// Converts a wire value into a typed message type.
    pub const fn from_u16(value: u16) -> Self {
        match value {
            0x0001 => Self::BindingRequest,
            0x0101 => Self::BindingResponse,
            0x0111 => Self::BindingErrorResponse,
            0x0002 => Self::SharedSecretRequest,
            0x0102 => Self::SharedSecretResponse,
            0x0112 => Self::SharedSecretErrorResponse,
            0x0011 => Self::BindingIndication,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire-encoded message type.
    pub const fn code(self) -> u16 {
        match self {
            Self::BindingRequest => 0x0001,
            Self::BindingResponse => 0x0101,
            Self::BindingErrorResponse => 0x0111,
            Self::SharedSecretRequest => 0x0002,
            Self::SharedSecretResponse => 0x0102,
            Self::SharedSecretErrorResponse => 0x0112,
            Self::BindingIndication => 0x0011,
            Self::Unknown(value) => value,
        }
    }

    /// Returns true when this is any response type rather than a request or indication.
    pub const fn is_response(self) -> bool {
        matches!(
            self,
            Self::BindingResponse
                | Self::BindingErrorResponse
                | Self::SharedSecretResponse
                | Self::SharedSecretErrorResponse
        ) || matches!(self, Self::Unknown(value) if value & 0x0100 != 0)
    }

    /// Returns true when this is one of the legacy RFC 3489 binding types.
    pub const fn is_legacy_binding_type(self) -> bool {
        matches!(
            self,
            Self::BindingRequest | Self::BindingResponse | Self::BindingErrorResponse
        )
    }
}

impl std::fmt::Display for StunMessageType {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::BindingRequest => "Binding Request",
            Self::BindingResponse => "Binding Response",
            Self::BindingErrorResponse => "Binding Error Response",
            Self::SharedSecretRequest => "Shared Secret Request",
            Self::SharedSecretResponse => "Shared Secret Response",
            Self::SharedSecretErrorResponse => "Shared Secret Error Response",
            Self::BindingIndication => "Binding Indication",
            Self::Unknown(value) => return write!(formatter, "Unknown STUN type 0x{value:04x}"),
        };
        formatter.write_str(name)
    }
}

/// Complete 16-byte transaction-id wire field.
///
/// For RFC 5389 messages the first four bytes are the magic cookie and the
/// remaining twelve bytes are the actual transaction ID. For RFC 3489 all 16
/// bytes are the transaction ID. Keeping the wire field intact makes response
/// matching and XOR-MAPPED-ADDRESS processing unambiguous across both formats.
#[derive(Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct StunTransactionId([u8; TRANSACTION_ID_BYTES]);

impl StunTransactionId {
    /// Generates an RFC 5389 wire field: magic cookie plus a random 96-bit ID.
    pub fn new() -> Self {
        let mut bytes = [0_u8; TRANSACTION_ID_BYTES];
        rand::thread_rng().fill_bytes(&mut bytes[4..]);
        bytes[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        Self(bytes)
    }

    /// Generates a legacy RFC 3489 128-bit transaction ID. The extremely
    /// unlikely cookie collision is avoided so format detection stays stable.
    pub fn new_legacy() -> Self {
        loop {
            let mut bytes = [0_u8; TRANSACTION_ID_BYTES];
            rand::thread_rng().fill_bytes(&mut bytes);
            let id = Self(bytes);
            if !id.has_magic_cookie() {
                return id;
            }
        }
    }

    /// Creates a wire field from all 16 bytes exactly as they appear in a packet.
    pub const fn from_bytes(bytes: [u8; TRANSACTION_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// Creates an RFC 5389 wire field from the 96-bit transaction ID that
    /// follows the magic cookie on the wire.
    pub fn from_rfc5389_id(transaction_id: [u8; 12]) -> Self {
        let mut bytes = [0_u8; TRANSACTION_ID_BYTES];
        bytes[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        bytes[4..].copy_from_slice(&transaction_id);
        Self(bytes)
    }

    /// Returns the complete 16-byte wire field.
    pub const fn as_bytes(&self) -> &[u8; TRANSACTION_ID_BYTES] {
        &self.0
    }

    /// Returns true when the field starts with the RFC 5389 magic cookie.
    pub fn has_magic_cookie(&self) -> bool {
        self.0[..4] == MAGIC_COOKIE.to_be_bytes()
    }

    /// Returns the 96-bit RFC 5389 transaction ID when the cookie is present.
    pub fn rfc5389_id(&self) -> Option<[u8; 12]> {
        if !self.has_magic_cookie() {
            return None;
        }
        let mut transaction_id = [0_u8; 12];
        transaction_id.copy_from_slice(&self.0[4..]);
        Some(transaction_id)
    }
}

impl Default for StunTransactionId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for StunTransactionId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StunTransactionId(")?;
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

impl std::fmt::Display for StunTransactionId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// CHANGE-REQUEST attribute bits.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub struct ChangeRequest(u32);

impl ChangeRequest {
    /// Creates a change request from the RFC 3489 change-IP/change-port flags.
    pub const fn new(change_ip: bool, change_port: bool) -> Self {
        Self(
            (if change_ip { CHANGE_IP_BIT } else { 0 })
                | (if change_port { CHANGE_PORT_BIT } else { 0 }),
        )
    }

    /// Preserves raw attribute bits, including extension bits unknown to this crate.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the complete 32-bit value.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether the server is asked to use a different source IP address.
    pub const fn change_ip(self) -> bool {
        self.0 & CHANGE_IP_BIT != 0
    }

    /// Whether the server is asked to use a different source port.
    pub const fn change_port(self) -> bool {
        self.0 & CHANGE_PORT_BIT != 0
    }

    /// Whether neither standard change flag is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// ERROR-CODE attribute payload.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct StunErrorCode {
    /// Numeric error code, normally in the range 300 through 699 for RFC 5389.
    pub code: u16,
    /// UTF-8 reason phrase without wire padding.
    pub reason: String,
}

impl StunErrorCode {
    /// Creates an error-code value.
    pub fn new(code: u16, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }

    /// Returns Sofia/RFC reason text for a standard STUN error code.
    pub fn standard_reason(code: u16) -> Option<&'static str> {
        match code {
            400 => Some("Bad Request"),
            401 => Some("Unauthorized"),
            420 => Some("Unknown Attribute"),
            430 => Some("Stale Credentials"),
            431 => Some("Integrity Check Failure"),
            432 => Some("Missing Username"),
            433 => Some("Use TLS"),
            438 => Some("Stale Nonce"),
            500 => Some("Server Error"),
            600 => Some("Global Failure"),
            _ => None,
        }
    }

    fn validate(&self) -> Result<()> {
        let class = self.code / 100;
        if !(1..=6).contains(&class) {
            return Err(StunError::encode(format!(
                "error code {} is outside the RFC 3489 range 100 through 699",
                self.code
            )));
        }
        if self.reason.len() > u16::MAX as usize - 4 {
            return Err(StunError::encode("ERROR-CODE reason phrase is too long"));
        }
        Ok(())
    }
}

/// Typed STUN attribute. Unknown attributes retain their exact type and bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StunAttribute {
    /// RFC 3489 MAPPED-ADDRESS.
    MappedAddress(SocketAddr),
    /// RFC 3489 RESPONSE-ADDRESS.
    ResponseAddress(SocketAddr),
    /// RFC 3489 CHANGE-REQUEST.
    ChangeRequest(ChangeRequest),
    /// RFC 3489 SOURCE-ADDRESS.
    SourceAddress(SocketAddr),
    /// RFC 3489 CHANGED-ADDRESS.
    ChangedAddress(SocketAddr),
    /// USERNAME bytes.
    Username(Bytes),
    /// PASSWORD bytes (primarily legacy Shared Secret Responses).
    Password(Bytes),
    /// MESSAGE-INTEGRITY HMAC-SHA1 digest. Methods such as
    /// [`StunMessage::encode_authenticated`] replace this value with a computed one.
    MessageIntegrity([u8; 20]),
    /// ERROR-CODE payload.
    ErrorCode(StunErrorCode),
    /// UNKNOWN-ATTRIBUTES list in an error response.
    UnknownAttributes(Vec<u16>),
    /// RFC 3489 REFLECTED-FROM.
    ReflectedFrom(SocketAddr),
    /// RFC 5389 REALM text used with long-term credentials.
    Realm(String),
    /// RFC 5389 NONCE bytes used with long-term credentials.
    Nonce(Bytes),
    /// RFC 5389 XOR-MAPPED-ADDRESS. The value stored here is already un-xored.
    XorMappedAddress(SocketAddr),
    /// RFC 5389 SOFTWARE text.
    Software(String),
    /// RFC 5389 ALTERNATE-SERVER address.
    AlternateServer(SocketAddr),
    /// RFC 5389 FINGERPRINT CRC-32 value. Methods that compute fingerprints
    /// replace this value with a computed one.
    Fingerprint(u32),
    /// Draft 3489bis FINGERPRINT CRC-32 value using attribute type `0x0023`.
    DraftFingerprint(u32),
    /// Raw attribute not interpreted by this crate.
    Unknown {
        /// Numeric attribute type.
        attribute_type: u16,
        /// Exact value bytes, excluding padding.
        value: Bytes,
    },
}

impl StunAttribute {
    /// Returns the wire attribute type used when encoding this value.
    pub const fn attribute_type(&self) -> u16 {
        match self {
            Self::MappedAddress(_) => ATTR_MAPPED_ADDRESS,
            Self::ResponseAddress(_) => ATTR_RESPONSE_ADDRESS,
            Self::ChangeRequest(_) => ATTR_CHANGE_REQUEST,
            Self::SourceAddress(_) => ATTR_SOURCE_ADDRESS,
            Self::ChangedAddress(_) => ATTR_CHANGED_ADDRESS,
            Self::Username(_) => ATTR_USERNAME,
            Self::Password(_) => ATTR_PASSWORD,
            Self::MessageIntegrity(_) => ATTR_MESSAGE_INTEGRITY,
            Self::ErrorCode(_) => ATTR_ERROR_CODE,
            Self::UnknownAttributes(_) => ATTR_UNKNOWN_ATTRIBUTES,
            Self::ReflectedFrom(_) => ATTR_REFLECTED_FROM,
            Self::Realm(_) => ATTR_REALM,
            Self::Nonce(_) => ATTR_NONCE,
            Self::XorMappedAddress(_) => ATTR_XOR_MAPPED_ADDRESS,
            Self::Software(_) => ATTR_SOFTWARE,
            Self::AlternateServer(_) => ATTR_ALTERNATE_SERVER,
            Self::Fingerprint(_) => ATTR_FINGERPRINT,
            Self::DraftFingerprint(_) => ATTR_FINGERPRINT_DRAFT,
            Self::Unknown { attribute_type, .. } => *attribute_type,
        }
    }

    /// Returns true when this is a comprehension-required attribute (`0x0000..=0x7fff`).
    pub const fn comprehension_required(&self) -> bool {
        self.attribute_type() < 0x8000
    }
}

/// A complete STUN message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunMessage {
    /// Wire-encoded message type.
    pub message_type: StunMessageType,
    /// Complete transaction-id wire field.
    pub transaction_id: StunTransactionId,
    /// Attributes in wire order.
    pub attributes: Vec<StunAttribute>,
}

impl StunMessage {
    /// Creates an RFC 5389 message with a random transaction ID.
    pub fn new(message_type: StunMessageType) -> Self {
        Self {
            message_type,
            transaction_id: StunTransactionId::new(),
            attributes: Vec::new(),
        }
    }

    /// Creates a legacy RFC 3489 message with a random 128-bit transaction ID.
    ///
    /// Legacy framing is Sofia-compatible: ordinary
    /// variable-length attributes are packed by their exact lengths rather
    /// than using RFC 5389 outer padding, while RFC 3489's internally padded
    /// ERROR-CODE and UNKNOWN-ATTRIBUTES forms are preserved.
    pub fn new_legacy(message_type: StunMessageType) -> Self {
        Self {
            message_type,
            transaction_id: StunTransactionId::new_legacy(),
            attributes: Vec::new(),
        }
    }

    /// Creates a message with an explicit transaction-id wire field.
    pub fn with_transaction_id(
        message_type: StunMessageType,
        transaction_id: StunTransactionId,
    ) -> Self {
        Self {
            message_type,
            transaction_id,
            attributes: Vec::new(),
        }
    }

    /// Creates an empty RFC 5389 Binding Request.
    pub fn binding_request() -> Self {
        Self::new(StunMessageType::BindingRequest)
    }

    /// Appends one attribute and returns the message for builder-style use.
    pub fn with_attribute(mut self, attribute: StunAttribute) -> Self {
        self.attributes.push(attribute);
        self
    }

    /// Appends one attribute.
    pub fn push_attribute(&mut self, attribute: StunAttribute) {
        self.attributes.push(attribute);
    }

    /// Returns true when the transaction-id field carries the RFC 5389 cookie.
    pub fn is_rfc5389(&self) -> bool {
        self.transaction_id.has_magic_cookie()
    }

    /// Returns the first attribute of a numeric type.
    pub fn attribute(&self, attribute_type: u16) -> Option<&StunAttribute> {
        self.attributes
            .iter()
            .find(|attribute| attribute.attribute_type() == attribute_type)
    }

    /// Returns the first ERROR-CODE payload, if present.
    pub fn error_code(&self) -> Option<&StunErrorCode> {
        self.attributes
            .iter()
            .find_map(|attribute| match attribute {
                StunAttribute::ErrorCode(error_code) => Some(error_code),
                _ => None,
            })
    }

    /// Encodes the message exactly as represented. MESSAGE-INTEGRITY and
    /// FINGERPRINT values are written literally; use
    /// [`Self::encode_authenticated`] or [`Self::encode_with_fingerprint`] to
    /// compute those values over the wire image.
    pub fn encode(&self) -> Result<Bytes> {
        let body = encode_body(self.attributes.iter(), &self.transaction_id)?;
        let total_len = checked_u16_len(body.len(), "message body")?;
        let mut output = header_bytes(self.message_type, total_len, &self.transaction_id);
        output.extend_from_slice(&body);
        Ok(output.freeze())
    }

    /// Encodes the message, replacing any existing MESSAGE-INTEGRITY and
    /// FINGERPRINT attributes with freshly computed values.
    ///
    /// MESSAGE-INTEGRITY is appended after the regular attributes. When
    /// `fingerprint` is true, FINGERPRINT is appended after it. For RFC 5389
    /// messages the HMAC input follows RFC 5389; for legacy transaction IDs it
    /// follows RFC 3489's zero-padding rule.
    pub fn encode_authenticated(&self, password: &[u8], fingerprint: bool) -> Result<Bytes> {
        let regular_attributes = self.attributes.iter().filter(|attribute| {
            !matches!(
                attribute,
                StunAttribute::MessageIntegrity(_)
                    | StunAttribute::Fingerprint(_)
                    | StunAttribute::DraftFingerprint(_)
            )
        });
        let body = encode_body(regular_attributes, &self.transaction_id)?;
        let integrity_body_len = checked_u16_len(body.len() + 24, "message body")?;

        let mut output = header_bytes(self.message_type, integrity_body_len, &self.transaction_id);
        output.extend_from_slice(&body);

        let digest = integrity_digest(&output, password, !self.is_rfc5389());
        append_attribute(&mut output, ATTR_MESSAGE_INTEGRITY, &digest, true)?;

        if fingerprint {
            let fingerprint_body_len = checked_u16_len(body.len() + 24 + 8, "message body")?;
            output[2..4].copy_from_slice(&fingerprint_body_len.to_be_bytes());
            let fingerprint_value = crc32_ieee(&output) ^ FINGERPRINT_XOR;
            append_attribute(
                &mut output,
                ATTR_FINGERPRINT,
                &fingerprint_value.to_be_bytes(),
                true,
            )?;
        }

        Ok(output.freeze())
    }

    /// Encodes the message and appends a freshly computed RFC 5389
    /// FINGERPRINT. Any pre-existing FINGERPRINT attributes are omitted and
    /// replaced by this final computed attribute.
    pub fn encode_with_fingerprint(&self) -> Result<Bytes> {
        let regular_attributes = self.attributes.iter().filter(|attribute| {
            !matches!(
                attribute,
                StunAttribute::Fingerprint(_) | StunAttribute::DraftFingerprint(_)
            )
        });
        let body = encode_body(regular_attributes, &self.transaction_id)?;
        let body_len = checked_u16_len(body.len() + 8, "message body")?;

        let mut output = header_bytes(self.message_type, body_len, &self.transaction_id);
        output.extend_from_slice(&body);
        let fingerprint_value = crc32_ieee(&output) ^ FINGERPRINT_XOR;
        append_attribute(
            &mut output,
            ATTR_FINGERPRINT,
            &fingerprint_value.to_be_bytes(),
            true,
        )?;
        Ok(output.freeze())
    }

    /// Decodes one complete datagram. Trailing bytes are rejected; use
    /// [`Self::decode_prefix`] when framing permits bytes after the message.
    pub fn decode(input: &[u8]) -> Result<Self> {
        let (message, consumed) = Self::decode_prefix(input)?;
        if consumed != input.len() {
            return Err(StunError::decode(format!(
                "trailing {} byte(s) after STUN message",
                input.len() - consumed
            )));
        }
        Ok(message)
    }

    /// Decodes one message from the beginning of `input` and returns it with
    /// the number of bytes consumed.
    pub fn decode_prefix(input: &[u8]) -> Result<(Self, usize)> {
        if input.len() < HEADER_BYTES {
            return Err(StunError::decode("truncated STUN header"));
        }
        if input[0] & 0xc0 != 0 {
            return Err(StunError::decode("STUN message type has nonzero high bits"));
        }

        let message_type = StunMessageType::from_u16(u16::from_be_bytes([input[0], input[1]]));
        let message_len = usize::from(u16::from_be_bytes([input[2], input[3]]));
        let mut transaction_id = [0_u8; TRANSACTION_ID_BYTES];
        transaction_id.copy_from_slice(&input[4..20]);
        let transaction_id = StunTransactionId::from_bytes(transaction_id);
        let modern_padding = transaction_id.has_magic_cookie();
        if modern_padding && !message_len.is_multiple_of(4) {
            return Err(StunError::decode(
                "STUN message length is not 32-bit aligned",
            ));
        }
        let end = HEADER_BYTES
            .checked_add(message_len)
            .ok_or_else(|| StunError::decode("STUN message length overflow"))?;
        if input.len() < end {
            return Err(StunError::decode(format!(
                "truncated STUN message: header declares {message_len} body bytes"
            )));
        }

        let mut attributes = Vec::new();
        let mut offset = HEADER_BYTES;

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
            let attribute_end = if modern_padding {
                value_start
                    .checked_add(padded_len(value_len))
                    .ok_or_else(|| StunError::decode("STUN attribute padding overflow"))?
            } else {
                value_end
            };
            if value_end > end || attribute_end > end {
                return Err(StunError::decode(format!(
                    "attribute 0x{attribute_type:04x} extends beyond the STUN message"
                )));
            }
            let value = &input[value_start..value_end];
            attributes.push(decode_attribute(attribute_type, value, &transaction_id)?);
            offset = attribute_end;
        }

        if offset != end {
            return Err(StunError::decode("STUN attribute framing is inconsistent"));
        }

        Ok((
            Self {
                message_type,
                transaction_id,
                attributes,
            },
            end,
        ))
    }
}

fn padded_len(len: usize) -> usize {
    len + ((4 - (len % 4)) % 4)
}

pub(crate) fn packet_end_checks(input: &[u8]) -> Result<usize> {
    if input.len() < HEADER_BYTES {
        return Err(StunError::decode("truncated STUN header"));
    }
    if input[0] & 0xc0 != 0 {
        return Err(StunError::decode("STUN message type has nonzero high bits"));
    }
    let message_len = usize::from(u16::from_be_bytes([input[2], input[3]]));
    let modern_padding = input[4..8] == MAGIC_COOKIE.to_be_bytes();
    if modern_padding && !message_len.is_multiple_of(4) {
        return Err(StunError::decode(
            "STUN message length is not 32-bit aligned",
        ));
    }
    let end = HEADER_BYTES
        .checked_add(message_len)
        .ok_or_else(|| StunError::decode("STUN message length overflow"))?;
    if input.len() < end {
        return Err(StunError::decode(
            "truncated STUN message before declared length",
        ));
    }
    Ok(end)
}

fn checked_u16_len(len: usize, what: &'static str) -> Result<u16> {
    u16::try_from(len).map_err(|_| StunError::encode(format!("{what} exceeds 65535 bytes")))
}

fn header_bytes(
    message_type: StunMessageType,
    body_len: u16,
    transaction_id: &StunTransactionId,
) -> BytesMut {
    let mut output = BytesMut::with_capacity(HEADER_BYTES + usize::from(body_len));
    output.put_u16(message_type.code());
    output.put_u16(body_len);
    output.extend_from_slice(transaction_id.as_bytes());
    output
}

fn encode_body<'a>(
    attributes: impl Iterator<Item = &'a StunAttribute>,
    transaction_id: &StunTransactionId,
) -> Result<BytesMut> {
    let mut output = BytesMut::new();
    let modern_padding = transaction_id.has_magic_cookie();
    for attribute in attributes {
        let value = encode_attribute_value(attribute, transaction_id)?;
        append_attribute(
            &mut output,
            attribute.attribute_type(),
            &value,
            modern_padding,
        )?;
    }
    Ok(output)
}

fn append_attribute(
    output: &mut BytesMut,
    attribute_type: u16,
    value: &[u8],
    modern_padding: bool,
) -> Result<()> {
    if value.len() > usize::from(u16::MAX) {
        return Err(StunError::encode(format!(
            "attribute 0x{attribute_type:04x} value exceeds 65535 bytes"
        )));
    }
    output.put_u16(attribute_type);
    output.put_u16(value.len() as u16);
    output.extend_from_slice(value);
    if modern_padding {
        output.resize(output.len() + padded_len(value.len()) - value.len(), 0);
    }
    Ok(())
}

fn encode_attribute_value(
    attribute: &StunAttribute,
    transaction_id: &StunTransactionId,
) -> Result<Vec<u8>> {
    match attribute {
        StunAttribute::MappedAddress(address)
        | StunAttribute::ResponseAddress(address)
        | StunAttribute::SourceAddress(address)
        | StunAttribute::ChangedAddress(address)
        | StunAttribute::ReflectedFrom(address)
        | StunAttribute::AlternateServer(address) => {
            encode_socket_address(*address, false, transaction_id)
        }
        StunAttribute::XorMappedAddress(address) => {
            encode_socket_address(*address, true, transaction_id)
        }
        StunAttribute::ChangeRequest(change_request) => {
            Ok(change_request.bits().to_be_bytes().to_vec())
        }
        StunAttribute::Username(value) => {
            if transaction_id.has_magic_cookie() && value.len() >= 513 {
                return Err(StunError::encode(
                    "USERNAME exceeds the RFC 5389 limit of 512 bytes",
                ));
            }
            Ok(value.to_vec())
        }
        StunAttribute::Password(value) => Ok(value.to_vec()),
        StunAttribute::MessageIntegrity(digest) => Ok(digest.to_vec()),
        StunAttribute::ErrorCode(error_code) => {
            error_code.validate()?;
            if transaction_id.has_magic_cookie() {
                if !(300..=699).contains(&error_code.code) {
                    return Err(StunError::encode(format!(
                        "error code {} is outside the RFC 5389 range 300 through 699",
                        error_code.code
                    )));
                }
                if error_code.reason.len() > 763 {
                    return Err(StunError::encode(
                        "ERROR-CODE reason exceeds the RFC 5389 limit",
                    ));
                }
            }
            let class = (error_code.code / 100) as u8;
            let number = (error_code.code % 100) as u8;
            let mut reason_len = error_code.reason.len();
            if !transaction_id.has_magic_cookie() {
                reason_len += (4 - (reason_len % 4)) % 4;
            }
            let mut value = Vec::with_capacity(reason_len + 4);
            value.extend_from_slice(&[0, 0, class, number]);
            value.extend_from_slice(error_code.reason.as_bytes());
            value.resize(reason_len + 4, b' ');
            Ok(value)
        }
        StunAttribute::UnknownAttributes(types) => {
            let legacy_repeat = !transaction_id.has_magic_cookie() && types.len() % 2 == 1;
            let mut value = Vec::with_capacity(types.len() * 2 + usize::from(legacy_repeat) * 2);
            for attribute_type in types {
                value.extend_from_slice(&attribute_type.to_be_bytes());
            }
            if legacy_repeat {
                if let Some(attribute_type) = types.last() {
                    value.extend_from_slice(&attribute_type.to_be_bytes());
                }
            }
            Ok(value)
        }
        StunAttribute::Realm(realm) => {
            if transaction_id.has_magic_cookie() && realm.len() > 763 {
                return Err(StunError::encode("REALM exceeds the RFC 5389 limit"));
            }
            Ok(realm.as_bytes().to_vec())
        }
        StunAttribute::Nonce(nonce) => {
            if transaction_id.has_magic_cookie() && nonce.len() > 763 {
                return Err(StunError::encode("NONCE exceeds the RFC 5389 limit"));
            }
            Ok(nonce.to_vec())
        }
        StunAttribute::Software(software) => {
            if software.len() > 763 {
                return Err(StunError::encode("SOFTWARE exceeds the RFC 5389 limit"));
            }
            Ok(software.as_bytes().to_vec())
        }
        StunAttribute::Fingerprint(value) | StunAttribute::DraftFingerprint(value) => {
            Ok(value.to_be_bytes().to_vec())
        }
        StunAttribute::Unknown { value, .. } => Ok(value.to_vec()),
    }
}

fn encode_socket_address(
    address: SocketAddr,
    xor: bool,
    transaction_id: &StunTransactionId,
) -> Result<Vec<u8>> {
    let port = if xor {
        address.port() ^ ((MAGIC_COOKIE >> 16) as u16)
    } else {
        address.port()
    };
    let mut value = Vec::new();
    value.push(0);
    match address.ip() {
        IpAddr::V4(ipv4) => {
            value.push(0x01);
            value.extend_from_slice(&port.to_be_bytes());
            let mut octets = ipv4.octets();
            if xor {
                let cookie = MAGIC_COOKIE.to_be_bytes();
                for (index, byte) in octets.iter_mut().enumerate() {
                    *byte ^= cookie[index];
                }
            }
            value.extend_from_slice(&octets);
        }
        IpAddr::V6(ipv6) => {
            value.push(0x02);
            value.extend_from_slice(&port.to_be_bytes());
            let mut octets = ipv6.octets();
            if xor {
                let mut mask = [0_u8; 16];
                mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                mask[4..].copy_from_slice(&transaction_id.as_bytes()[4..]);
                for (index, byte) in octets.iter_mut().enumerate() {
                    *byte ^= mask[index];
                }
            }
            value.extend_from_slice(&octets);
        }
    }
    Ok(value)
}

fn decode_attribute(
    attribute_type: u16,
    value: &[u8],
    transaction_id: &StunTransactionId,
) -> Result<StunAttribute> {
    match attribute_type {
        ATTR_MAPPED_ADDRESS => Ok(StunAttribute::MappedAddress(decode_socket_address(
            value,
            false,
            transaction_id,
        )?)),
        ATTR_RESPONSE_ADDRESS => Ok(StunAttribute::ResponseAddress(decode_socket_address(
            value,
            false,
            transaction_id,
        )?)),
        ATTR_SOURCE_ADDRESS => Ok(StunAttribute::SourceAddress(decode_socket_address(
            value,
            false,
            transaction_id,
        )?)),
        ATTR_CHANGED_ADDRESS => Ok(StunAttribute::ChangedAddress(decode_socket_address(
            value,
            false,
            transaction_id,
        )?)),
        ATTR_REFLECTED_FROM => Ok(StunAttribute::ReflectedFrom(decode_socket_address(
            value,
            false,
            transaction_id,
        )?)),
        ATTR_ALTERNATE_SERVER => Ok(StunAttribute::AlternateServer(decode_socket_address(
            value,
            false,
            transaction_id,
        )?)),
        ATTR_REALM => {
            let realm = std::str::from_utf8(value)
                .map_err(|_| StunError::decode("REALM is not valid UTF-8"))?;
            Ok(StunAttribute::Realm(realm.to_owned()))
        }
        ATTR_NONCE => Ok(StunAttribute::Nonce(Bytes::copy_from_slice(value))),
        ATTR_XOR_MAPPED_ADDRESS => Ok(StunAttribute::XorMappedAddress(decode_socket_address(
            value,
            true,
            transaction_id,
        )?)),
        ATTR_CHANGE_REQUEST => {
            if value.len() != 4 {
                return Err(StunError::decode("CHANGE-REQUEST length is not 4"));
            }
            Ok(StunAttribute::ChangeRequest(ChangeRequest::from_bits(
                u32::from_be_bytes([value[0], value[1], value[2], value[3]]),
            )))
        }
        ATTR_USERNAME => Ok(StunAttribute::Username(Bytes::copy_from_slice(value))),
        ATTR_PASSWORD => Ok(StunAttribute::Password(Bytes::copy_from_slice(value))),
        ATTR_MESSAGE_INTEGRITY => {
            if value.len() != 20 {
                return Err(StunError::decode("MESSAGE-INTEGRITY length is not 20"));
            }
            let mut digest = [0_u8; 20];
            digest.copy_from_slice(value);
            Ok(StunAttribute::MessageIntegrity(digest))
        }
        ATTR_ERROR_CODE => decode_error_code(value, transaction_id.has_magic_cookie())
            .map(StunAttribute::ErrorCode),
        ATTR_UNKNOWN_ATTRIBUTES => {
            if !value.len().is_multiple_of(2) {
                return Err(StunError::decode(
                    "UNKNOWN-ATTRIBUTES length is not a multiple of 2",
                ));
            }
            let mut types: Vec<u16> = value
                .as_chunks::<2>()
                .0
                .iter()
                .map(|chunk| u16::from_be_bytes(*chunk))
                .collect();
            if !transaction_id.has_magic_cookie()
                && types.len() >= 2
                && types.len().is_multiple_of(2)
                && types.last() == types.get(types.len() - 2)
            {
                types.pop();
            }
            Ok(StunAttribute::UnknownAttributes(types))
        }
        ATTR_SOFTWARE => {
            let software = std::str::from_utf8(value)
                .map_err(|_| StunError::decode("SOFTWARE is not valid UTF-8"))?;
            Ok(StunAttribute::Software(software.to_owned()))
        }
        ATTR_FINGERPRINT | ATTR_FINGERPRINT_DRAFT => {
            if value.len() != 4 {
                return Err(StunError::decode("FINGERPRINT length is not 4"));
            }
            let fingerprint = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
            if attribute_type == ATTR_FINGERPRINT {
                Ok(StunAttribute::Fingerprint(fingerprint))
            } else {
                Ok(StunAttribute::DraftFingerprint(fingerprint))
            }
        }
        _ => Ok(StunAttribute::Unknown {
            attribute_type,
            value: Bytes::copy_from_slice(value),
        }),
    }
}

fn decode_error_code(value: &[u8], modern: bool) -> Result<StunErrorCode> {
    if value.len() < 4 {
        return Err(StunError::decode("ERROR-CODE length is less than 4"));
    }
    let class = u16::from(value[2] & 0x07);
    let number = u16::from(value[3]);
    let code = class * 100 + number;
    let reason = std::str::from_utf8(&value[4..])
        .map_err(|_| StunError::decode("ERROR-CODE reason is not valid UTF-8"))?;
    let reason = if modern {
        reason
    } else {
        reason.trim_end_matches(['\0', ' '])
    };
    Ok(StunErrorCode {
        code,
        reason: reason.to_owned(),
    })
}

fn decode_socket_address(
    value: &[u8],
    xor: bool,
    transaction_id: &StunTransactionId,
) -> Result<SocketAddr> {
    if value.len() != IPV4_ADDRESS_LEN && value.len() != IPV6_ADDRESS_LEN {
        return Err(StunError::decode(format!(
            "address attribute length is {} rather than 8 or 20",
            value.len()
        )));
    }
    if value[0] != 0 {
        return Err(StunError::decode(
            "address attribute leading reserved byte is nonzero",
        ));
    }
    let family = value[1];
    let expected_len = match family {
        0x01 => IPV4_ADDRESS_LEN,
        0x02 => IPV6_ADDRESS_LEN,
        other => {
            return Err(StunError::decode(format!(
                "unsupported STUN address family 0x{other:02x}"
            )))
        }
    };
    if value.len() != expected_len {
        return Err(StunError::decode(
            "address attribute length does not match its family",
        ));
    }

    let encoded_port = u16::from_be_bytes([value[2], value[3]]);
    let port = if xor {
        encoded_port ^ ((MAGIC_COOKIE >> 16) as u16)
    } else {
        encoded_port
    };

    match family {
        0x01 => {
            let mut octets = [value[4], value[5], value[6], value[7]];
            if xor {
                let cookie = MAGIC_COOKIE.to_be_bytes();
                for (index, byte) in octets.iter_mut().enumerate() {
                    *byte ^= cookie[index];
                }
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&value[4..20]);
            if xor {
                let mut mask = [0_u8; 16];
                mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                mask[4..].copy_from_slice(&transaction_id.as_bytes()[4..]);
                for (index, byte) in octets.iter_mut().enumerate() {
                    *byte ^= mask[index];
                }
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => unreachable!(),
    }
}

fn legacy_demux_type(message_type: u16) -> bool {
    matches!(
        StunMessageType::from_u16(message_type),
        StunMessageType::BindingRequest
            | StunMessageType::BindingResponse
            | StunMessageType::BindingErrorResponse
            | StunMessageType::SharedSecretRequest
            | StunMessageType::SharedSecretResponse
            | StunMessageType::SharedSecretErrorResponse
    )
}

/// Returns the complete length of the STUN message at the start of `data`, or
/// `None` when the bytes cannot be a STUN message.
///
/// RFC 5389 packets are recognized by the magic cookie. Legacy RFC 3489
/// packets are recognized conservatively using the six message types defined
/// by that RFC. This deliberately avoids treating arbitrary binary traffic as
/// legacy STUN while remaining sufficient for demultiplexing ASCII SIP traffic.
pub fn stun_message_length(data: &[u8]) -> Option<usize> {
    if data.len() < HEADER_BYTES || data[0] & 0xc0 != 0 {
        return None;
    }
    let message_type = u16::from_be_bytes([data[0], data[1]]);
    let body_len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    let modern_cookie = data[4..8] == MAGIC_COOKIE.to_be_bytes();
    if modern_cookie && !body_len.is_multiple_of(4) {
        return None;
    }
    let total = HEADER_BYTES.checked_add(body_len)?;
    if total > data.len() {
        return None;
    }
    if modern_cookie || legacy_demux_type(message_type) {
        Some(total)
    } else {
        None
    }
}

/// Returns true when `data` is exactly one STUN datagram.
///
/// This is the demuxer needed by transports that share a UDP socket between
/// SIP and STUN: SIP's ASCII method tokens never pass the STUN high-bit,
/// modern length-alignment, and cookie/legacy-type checks together.
pub fn is_stun_message(data: &[u8]) -> bool {
    stun_message_length(data) == Some(data.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), port)
    }

    #[test]
    fn rfc5389_transaction_id_contains_cookie_and_random_suffix() {
        let id = StunTransactionId::new();
        assert!(id.has_magic_cookie());
        assert!(id.rfc5389_id().is_some());
        assert_ne!(id.rfc5389_id().unwrap(), [0; 12]);
    }

    #[test]
    fn legacy_transaction_id_does_not_contain_cookie() {
        let id = StunTransactionId::new_legacy();
        assert!(!id.has_magic_cookie());
        assert_eq!(id.rfc5389_id(), None);
    }

    #[test]
    fn binding_request_round_trips_exactly() {
        let message = StunMessage::binding_request()
            .with_attribute(StunAttribute::Username(Bytes::from_static(b"alice")))
            .with_attribute(StunAttribute::Software("sofia-stun-rs".to_owned()));
        let encoded = message.encode().unwrap();
        assert!(is_stun_message(&encoded));
        let decoded = StunMessage::decode(&encoded).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn legacy_binding_request_round_trips_exactly() {
        let message = StunMessage::new_legacy(StunMessageType::BindingRequest)
            .with_attribute(StunAttribute::ChangeRequest(ChangeRequest::new(true, true)));
        let encoded = message.encode().unwrap();
        assert!(is_stun_message(&encoded));
        assert_ne!(&encoded[4..8], &MAGIC_COOKIE.to_be_bytes());
        assert_eq!(StunMessage::decode(&encoded).unwrap(), message);
    }

    #[test]
    fn xor_mapped_address_ipv4_round_trip_unxors_value() {
        let address = ipv4(4433);
        let message = StunMessage::new(StunMessageType::BindingResponse)
            .with_attribute(StunAttribute::XorMappedAddress(address));
        let encoded = message.encode().unwrap();
        let decoded = StunMessage::decode(&encoded).unwrap();
        assert_eq!(
            decoded.attribute(ATTR_XOR_MAPPED_ADDRESS),
            Some(&StunAttribute::XorMappedAddress(address))
        );
    }

    #[test]
    fn xor_mapped_address_ipv6_round_trip_unxors_value() {
        let address = SocketAddr::new(
            IpAddr::V6("2001:db8::1234".parse::<Ipv6Addr>().unwrap()),
            5349,
        );
        let message = StunMessage::new(StunMessageType::BindingResponse)
            .with_attribute(StunAttribute::XorMappedAddress(address));
        let encoded = message.encode().unwrap();
        let decoded = StunMessage::decode(&encoded).unwrap();
        assert_eq!(
            decoded.attribute(ATTR_XOR_MAPPED_ADDRESS),
            Some(&StunAttribute::XorMappedAddress(address))
        );
    }

    #[test]
    fn error_code_and_unknown_attributes_round_trip() {
        let message = StunMessage::new(StunMessageType::BindingErrorResponse)
            .with_attribute(StunAttribute::ErrorCode(StunErrorCode::new(
                420,
                "Unknown Attribute",
            )))
            .with_attribute(StunAttribute::UnknownAttributes(vec![0x0027, 0x1234]));
        let decoded = StunMessage::decode(&message.encode().unwrap()).unwrap();
        assert_eq!(decoded.error_code().unwrap().code, 420);
        assert_eq!(
            decoded.attribute(ATTR_UNKNOWN_ATTRIBUTES),
            Some(&StunAttribute::UnknownAttributes(vec![0x0027, 0x1234]))
        );
    }

    #[test]
    fn legacy_error_reason_and_unknown_list_use_rfc3489_internal_padding() {
        let message = StunMessage::new_legacy(StunMessageType::BindingErrorResponse)
            .with_attribute(StunAttribute::ErrorCode(StunErrorCode::new(400, "Error")))
            .with_attribute(StunAttribute::UnknownAttributes(vec![0x1234]));
        let encoded = message.encode().unwrap();

        assert_eq!(&encoded[22..24], &[0, 12]);
        assert_eq!(&encoded[28..32], b"Erro");
        assert_eq!(&encoded[32..36], b"r   ");
        assert_eq!(&encoded[38..40], &[0, 4]);
        assert_eq!(&encoded[40..44], &[0x12, 0x34, 0x12, 0x34]);

        let decoded = StunMessage::decode(&encoded).unwrap();
        assert_eq!(decoded.error_code().unwrap().reason, "Error");
        assert_eq!(
            decoded.attribute(ATTR_UNKNOWN_ATTRIBUTES),
            Some(&StunAttribute::UnknownAttributes(vec![0x1234]))
        );
    }

    #[test]
    fn legacy_addresses_response_address_and_password_round_trip() {
        let message = StunMessage::new_legacy(StunMessageType::SharedSecretResponse)
            .with_attribute(StunAttribute::MappedAddress(ipv4(3478)))
            .with_attribute(StunAttribute::SourceAddress(ipv4(3479)))
            .with_attribute(StunAttribute::ChangedAddress(ipv4(3480)))
            .with_attribute(StunAttribute::ReflectedFrom(ipv4(3481)))
            .with_attribute(StunAttribute::ResponseAddress(ipv4(3482)))
            .with_attribute(StunAttribute::Username(Bytes::from_static(b"user")))
            .with_attribute(StunAttribute::Password(Bytes::from_static(b"pass")));
        let decoded = StunMessage::decode(&message.encode().unwrap()).unwrap();
        assert_eq!(decoded, message);
    }

    #[test]
    fn unknown_attribute_preserves_type_and_value() {
        let value = Bytes::from_static(b"\x01\x02\x03");
        let message = StunMessage::binding_request().with_attribute(StunAttribute::Unknown {
            attribute_type: 0x7777,
            value: value.clone(),
        });
        let decoded = StunMessage::decode(&message.encode().unwrap()).unwrap();
        assert_eq!(
            decoded.attribute(0x7777),
            Some(&StunAttribute::Unknown {
                attribute_type: 0x7777,
                value,
            })
        );
    }

    #[test]
    fn non_multiple_of_four_attribute_is_padded_on_wire() {
        let message = StunMessage::binding_request()
            .with_attribute(StunAttribute::Username(Bytes::from_static(b"abc")));
        let encoded = message.encode().unwrap();
        assert_eq!(encoded.len(), 20 + 4 + 4);
        assert_eq!(&encoded[20..24], b"\x00\x06\x00\x03");
        assert_eq!(&encoded[27], &0);
        assert_eq!(StunMessage::decode(&encoded).unwrap(), message);
    }

    #[test]
    fn legacy_variable_attributes_are_packed_without_rfc5389_outer_padding() {
        let message = StunMessage::new_legacy(StunMessageType::BindingRequest)
            .with_attribute(StunAttribute::Username(Bytes::from_static(b"abc")));
        let encoded = message.encode().unwrap();
        assert_eq!(encoded.len(), 20 + 4 + 3);
        assert_eq!(u16::from_be_bytes([encoded[2], encoded[3]]), 7);
        assert!(is_stun_message(&encoded));
        assert_eq!(StunMessage::decode(&encoded).unwrap(), message);
    }

    #[test]
    fn malformed_lengths_are_rejected() {
        assert!(StunMessage::decode(&[0; 19]).is_err());

        let mut unaligned = vec![0x00, 0x01, 0x00, 0x01];
        unaligned.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        unaligned.extend_from_slice(&[0; 12]);
        unaligned.push(0);
        assert!(StunMessage::decode(&unaligned).is_err());
    }

    #[test]
    fn sip_and_stun_demuxing_is_unambiguous() {
        let stun = StunMessage::binding_request().encode().unwrap();
        assert!(is_stun_message(&stun));
        assert!(!is_stun_message(
            b"INVITE sip:alice@example.com SIP/2.0\r\n\r\n"
        ));
        assert!(!is_stun_message(&stun[..19]));
        assert_eq!(stun_message_length(&stun), Some(stun.len()));
    }

    #[test]
    fn legacy_packet_is_accepted_by_demuxer() {
        let legacy = StunMessage::new_legacy(StunMessageType::BindingRequest)
            .encode()
            .unwrap();
        assert!(is_stun_message(&legacy));
    }

    #[test]
    fn draft_fingerprint_type_is_preserved_and_verified() {
        let mut encoded = StunMessage::binding_request()
            .encode_with_fingerprint()
            .unwrap()
            .to_vec();
        let fingerprint_offset = encoded.len() - 8;
        encoded[fingerprint_offset..fingerprint_offset + 2]
            .copy_from_slice(&ATTR_FINGERPRINT_DRAFT.to_be_bytes());

        crate::integrity::verify_fingerprint(&encoded).unwrap();
        let decoded = StunMessage::decode(&encoded).unwrap();
        assert!(matches!(
            decoded.attribute(ATTR_FINGERPRINT_DRAFT),
            Some(StunAttribute::DraftFingerprint(_))
        ));
    }

    #[test]
    fn message_type_response_detection_uses_the_rfc5389_class_bits() {
        assert!(!StunMessageType::BindingRequest.is_response());
        assert!(!StunMessageType::BindingIndication.is_response());
        assert!(StunMessageType::BindingResponse.is_response());
        assert!(StunMessageType::BindingErrorResponse.is_response());
        assert!(!StunMessageType::Unknown(0x0012).is_response());
        assert!(StunMessageType::Unknown(0x0103).is_response());
        assert!(StunMessageType::Unknown(0x0113).is_response());
    }

    #[test]
    fn change_request_uses_rfc_wire_bits() {
        let change = ChangeRequest::new(true, true);
        assert_eq!(change.bits(), 0x0006);
        assert!(change.change_ip());
        assert!(change.change_port());
    }
}
