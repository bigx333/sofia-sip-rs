//! DNS wire-format encoding and decoding.
//!
//! The decoder implements the RFC 1035 message format, including compression
//! pointers with cycle protection. Typed resource-data support covers the
//! records Sofia uses for SIP resolution as well as MX, TXT, and SOA records.
//! Domain labels and NAPTR character-strings are exposed as UTF-8 `String`
//! values; malformed non-UTF-8 wire data is rejected rather than lossily
//! rewritten. TXT and unknown RDATA preserve arbitrary bytes exactly.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str;

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::SresError;

/// DNS class for Internet records.
pub const CLASS_IN: u16 = 1;
/// DNS class wildcard used in queries.
pub const CLASS_ANY: u16 = 255;
/// Maximum length of a domain name in wire format, including the root byte.
pub const MAX_NAME_WIRE_LEN: usize = 255;
/// Maximum length of one label.
pub const MAX_LABEL_LEN: usize = 63;

/// DNS resource record or query type.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordType {
    /// IPv4 address record (RFC 1035).
    A,
    /// Canonical name record (RFC 1035).
    Cname,
    /// Start of authority record (RFC 1035).
    Soa,
    /// Pointer record (RFC 1035).
    Ptr,
    /// Mail exchange record (RFC 1035).
    Mx,
    /// Text strings record (RFC 1035).
    Txt,
    /// IPv6 address record (RFC 3596).
    Aaaa,
    /// Service location record (RFC 2782).
    Srv,
    /// Naming authority pointer record (RFC 3403).
    Naptr,
    /// Wildcard query type.
    Any,
    /// Another numeric record type.
    Unknown(u16),
}

impl RecordType {
    /// Converts a numeric DNS type into a typed value.
    pub const fn from_u16(value: u16) -> Self {
        match value {
            1 => Self::A,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            35 => Self::Naptr,
            255 => Self::Any,
            other => Self::Unknown(other),
        }
    }

    /// Returns the numeric DNS type.
    pub const fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Naptr => 35,
            Self::Any => 255,
            Self::Unknown(value) => value,
        }
    }

    /// Returns the conventional mnemonic for display and diagnostics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Cname => "CNAME",
            Self::Soa => "SOA",
            Self::Ptr => "PTR",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Aaaa => "AAAA",
            Self::Srv => "SRV",
            Self::Naptr => "NAPTR",
            Self::Any => "ANY",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

impl std::fmt::Display for RecordType {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown(value) => write!(formatter, "TYPE{value}"),
            _ => formatter.write_str(self.name()),
        }
    }
}

/// DNS response code carried in the low four bits of the header flags.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ResponseCode {
    /// No error condition.
    NoError,
    /// Server could not interpret the query.
    FormatError,
    /// Server failure.
    ServerFailure,
    /// Name does not exist (NXDOMAIN).
    NameError,
    /// Query type is not implemented by the server.
    NotImplemented,
    /// Server refused the query.
    Refused,
    /// Another response code.
    Unknown(u8),
}

impl ResponseCode {
    /// Converts the low four response-code bits into a typed value.
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::NoError,
            1 => Self::FormatError,
            2 => Self::ServerFailure,
            3 => Self::NameError,
            4 => Self::NotImplemented,
            5 => Self::Refused,
            other => Self::Unknown(other),
        }
    }

    /// Returns the numeric response code.
    pub const fn code(self) -> u8 {
        match self {
            Self::NoError => 0,
            Self::FormatError => 1,
            Self::ServerFailure => 2,
            Self::NameError => 3,
            Self::NotImplemented => 4,
            Self::Refused => 5,
            Self::Unknown(value) => value & 0x0f,
        }
    }
}

/// DNS message header. Section counts are not stored here; they are derived
/// from the vectors in [`Packet`] during encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Query identifier used to match responses to queries.
    pub id: u16,
    /// Whether this message is a response.
    pub response: bool,
    /// Four-bit DNS opcode.
    pub opcode: u8,
    /// Authoritative-answer bit.
    pub authoritative: bool,
    /// Truncation bit. UDP resolvers retry truncated responses over TCP.
    pub truncated: bool,
    /// Recursion-desired bit.
    pub recursion_desired: bool,
    /// Recursion-available bit.
    pub recursion_available: bool,
    /// DNSSEC authentic-data bit.
    pub authentic_data: bool,
    /// DNSSEC checking-disabled bit.
    pub checking_disabled: bool,
    /// Response code.
    pub response_code: ResponseCode,
}

impl Header {
    /// Creates a query header with recursion desired.
    pub fn query(id: u16) -> Self {
        Self {
            id,
            response: false,
            opcode: 0,
            authoritative: false,
            truncated: false,
            recursion_desired: true,
            recursion_available: false,
            authentic_data: false,
            checking_disabled: false,
            response_code: ResponseCode::NoError,
        }
    }

    /// Creates a successful response header copying the query identifier and
    /// recursion-desired state.
    pub fn response_for(query: &Header) -> Self {
        Self {
            id: query.id,
            response: true,
            opcode: query.opcode,
            authoritative: false,
            truncated: false,
            recursion_desired: query.recursion_desired,
            recursion_available: true,
            authentic_data: false,
            checking_disabled: false,
            response_code: ResponseCode::NoError,
        }
    }

    fn flags(self) -> u16 {
        (u16::from(self.response) << 15)
            | (u16::from(self.opcode & 0x0f) << 11)
            | (u16::from(self.authoritative) << 10)
            | (u16::from(self.truncated) << 9)
            | (u16::from(self.recursion_desired) << 8)
            | (u16::from(self.recursion_available) << 7)
            | (u16::from(self.authentic_data) << 5)
            | (u16::from(self.checking_disabled) << 4)
            | u16::from(self.response_code.code())
    }

    fn from_flags(id: u16, flags: u16) -> Self {
        Self {
            id,
            response: flags & 0x8000 != 0,
            opcode: ((flags >> 11) & 0x0f) as u8,
            authoritative: flags & 0x0400 != 0,
            truncated: flags & 0x0200 != 0,
            recursion_desired: flags & 0x0100 != 0,
            recursion_available: flags & 0x0080 != 0,
            authentic_data: flags & 0x0020 != 0,
            checking_disabled: flags & 0x0010 != 0,
            response_code: ResponseCode::from_u8((flags & 0x000f) as u8),
        }
    }
}

/// DNS question-section entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// Absolute domain name. Decoded names include a trailing dot.
    pub name: String,
    /// Query type.
    pub qtype: RecordType,
    /// Query class, normally [`CLASS_IN`].
    pub qclass: u16,
}

impl Question {
    /// Creates an Internet-class question.
    pub fn new(name: impl Into<String>, qtype: RecordType) -> Self {
        Self {
            name: name.into(),
            qtype,
            qclass: CLASS_IN,
        }
    }
}

/// Parsed resource-record data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    /// IPv4 address.
    A(Ipv4Addr),
    /// IPv6 address.
    Aaaa(Ipv6Addr),
    /// Canonical host name.
    Cname(String),
    /// PTR target domain name.
    Ptr(String),
    /// Mail exchange.
    Mx {
        /// MX preference value; lower values are preferred.
        preference: u16,
        /// Mail exchange host name.
        exchange: String,
    },
    /// One or more TXT character strings, preserved as bytes.
    Txt(Vec<Bytes>),
    /// Service location.
    Srv {
        /// SRV priority; lower values are preferred.
        priority: u16,
        /// Weight used for randomized selection within one priority.
        weight: u16,
        /// Service port.
        port: u16,
        /// Target host name.
        target: String,
    },
    /// Naming authority pointer.
    Naptr {
        /// Processing order; lower values must be considered first.
        order: u16,
        /// Preference within equal-order records.
        preference: u16,
        /// NAPTR flags.
        flags: String,
        /// Service field such as `SIP+D2U`.
        services: String,
        /// Substitution expression.
        regexp: String,
        /// Replacement domain name.
        replacement: String,
    },
    /// Start of authority.
    Soa {
        /// Primary nameserver.
        mname: String,
        /// Responsible mailbox encoded as a domain name.
        rname: String,
        /// Zone serial.
        serial: u32,
        /// Refresh interval.
        refresh: u32,
        /// Retry interval.
        retry: u32,
        /// Expiration interval.
        expire: u32,
        /// Negative-cache minimum TTL.
        minimum: u32,
    },
    /// Unparsed data for a record type this crate does not interpret.
    Unknown {
        /// Numeric record type.
        record_type: u16,
        /// Raw RDATA bytes.
        data: Bytes,
    },
}

impl RData {
    /// Returns the record type represented by this value.
    pub const fn record_type(&self) -> RecordType {
        match self {
            Self::A(_) => RecordType::A,
            Self::Aaaa(_) => RecordType::Aaaa,
            Self::Cname(_) => RecordType::Cname,
            Self::Ptr(_) => RecordType::Ptr,
            Self::Mx { .. } => RecordType::Mx,
            Self::Txt(_) => RecordType::Txt,
            Self::Srv { .. } => RecordType::Srv,
            Self::Naptr { .. } => RecordType::Naptr,
            Self::Soa { .. } => RecordType::Soa,
            Self::Unknown { record_type, .. } => RecordType::Unknown(*record_type),
        }
    }
}

/// DNS resource record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceRecord {
    /// Owner name. Decoded names include a trailing dot.
    pub name: String,
    /// Record class, normally [`CLASS_IN`].
    pub class: u16,
    /// Time-to-live in seconds.
    pub ttl: u32,
    /// Typed or raw record data.
    pub data: RData,
}

impl ResourceRecord {
    /// Creates an Internet-class resource record.
    pub fn new(name: impl Into<String>, ttl: u32, data: RData) -> Self {
        Self {
            name: name.into(),
            class: CLASS_IN,
            ttl,
            data,
        }
    }

    /// Returns this record's type.
    pub const fn record_type(&self) -> RecordType {
        self.data.record_type()
    }
}

/// A complete DNS packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Message header.
    pub header: Header,
    /// Question section.
    pub questions: Vec<Question>,
    /// Answer section.
    pub answers: Vec<ResourceRecord>,
    /// Authority section.
    pub authorities: Vec<ResourceRecord>,
    /// Additional section.
    pub additionals: Vec<ResourceRecord>,
}

impl Packet {
    /// Creates a recursion-desired standard query.
    pub fn new_query(id: u16, name: impl Into<String>, qtype: RecordType) -> Self {
        Self {
            header: Header::query(id),
            questions: vec![Question::new(name, qtype)],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    /// Encodes the packet without inventing compression pointers. Compressed
    /// names are an optional wire-space optimization; decoders must support
    /// them, encoders are not required to emit them.
    pub fn encode(&self) -> Result<Bytes, SresError> {
        let mut output = BytesMut::with_capacity(512);
        for count in [
            self.questions.len(),
            self.answers.len(),
            self.authorities.len(),
            self.additionals.len(),
        ] {
            if count > usize::from(u16::MAX) {
                return Err(SresError::encode("too many DNS message section entries"));
            }
        }

        output.put_u16(self.header.id);
        output.put_u16(self.header.flags());
        output.put_u16(self.questions.len() as u16);
        output.put_u16(self.answers.len() as u16);
        output.put_u16(self.authorities.len() as u16);
        output.put_u16(self.additionals.len() as u16);

        for question in &self.questions {
            encode_name_into(&question.name, &mut output)?;
            output.put_u16(question.qtype.code());
            output.put_u16(question.qclass);
        }
        for record in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            encode_record(record, &mut output)?;
        }

        Ok(output.freeze())
    }

    /// Decodes a complete DNS packet.
    pub fn decode(input: &[u8]) -> Result<Self, SresError> {
        if input.len() < 12 {
            return Err(SresError::decode("truncated DNS header"));
        }

        let id = u16::from_be_bytes([input[0], input[1]]);
        let flags = u16::from_be_bytes([input[2], input[3]]);
        let qdcount = usize::from(u16::from_be_bytes([input[4], input[5]]));
        let ancount = usize::from(u16::from_be_bytes([input[6], input[7]]));
        let nscount = usize::from(u16::from_be_bytes([input[8], input[9]]));
        let arcount = usize::from(u16::from_be_bytes([input[10], input[11]]));
        let header = Header::from_flags(id, flags);
        let mut offset = 12;

        let mut questions = Vec::with_capacity(qdcount.min(64));
        for _ in 0..qdcount {
            let (name, next) = decode_name(input, offset)?;
            offset = next;
            let qtype = RecordType::from_u16(read_u16(input, &mut offset)?);
            let qclass = read_u16(input, &mut offset)?;
            questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }

        let mut answers = Vec::with_capacity(ancount.min(256));
        for _ in 0..ancount {
            answers.push(decode_record(input, &mut offset)?);
        }
        let mut authorities = Vec::with_capacity(nscount.min(256));
        for _ in 0..nscount {
            authorities.push(decode_record(input, &mut offset)?);
        }
        let mut additionals = Vec::with_capacity(arcount.min(256));
        for _ in 0..arcount {
            additionals.push(decode_record(input, &mut offset)?);
        }

        Ok(Self {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }
}

fn read_u16(input: &[u8], offset: &mut usize) -> Result<u16, SresError> {
    if input.len().saturating_sub(*offset) < 2 {
        return Err(SresError::decode("truncated message"));
    }
    let value = u16::from_be_bytes([input[*offset], input[*offset + 1]]);
    *offset += 2;
    Ok(value)
}

fn read_u32(input: &[u8], offset: &mut usize) -> Result<u32, SresError> {
    if input.len().saturating_sub(*offset) < 4 {
        return Err(SresError::decode("truncated message"));
    }
    let value = u32::from_be_bytes([
        input[*offset],
        input[*offset + 1],
        input[*offset + 2],
        input[*offset + 3],
    ]);
    *offset += 4;
    Ok(value)
}

fn read_u16_within(
    input: &[u8],
    offset: &mut usize,
    end: usize,
    what: &'static str,
) -> Result<u16, SresError> {
    if end.saturating_sub(*offset) < 2 {
        return Err(SresError::decode(format!("truncated {what} record")));
    }
    read_u16(input, offset)
}

fn read_u32_within(
    input: &[u8],
    offset: &mut usize,
    end: usize,
    what: &'static str,
) -> Result<u32, SresError> {
    if end.saturating_sub(*offset) < 4 {
        return Err(SresError::decode(format!("truncated {what} record")));
    }
    read_u32(input, offset)
}

/// Decodes one possibly compressed domain name from `input` at `offset`.
///
/// The returned name is absolute and ends in a dot (`example.com.`); the root
/// name is returned as `.`. The second return value is the offset immediately
/// after the name in the original sequence. When compression is used, this is
/// the position after the first compression pointer, not after the jump
/// target.
///
/// Compression cycles, out-of-range pointers, extended label types, overlong
/// labels, and names whose wire representation exceeds 255 octets are
/// rejected.
pub fn decode_name(input: &[u8], offset: usize) -> Result<(String, usize), SresError> {
    if offset >= input.len() {
        return Err(SresError::decode("domain name offset outside message"));
    }

    let mut position = offset;
    let mut consumed_end = None;
    let mut labels: Vec<String> = Vec::new();
    let mut visited_positions = HashSet::new();
    let mut pointers = 0_usize;
    let mut wire_len = 1_usize; // Root terminator.

    loop {
        if position >= input.len() {
            return Err(SresError::decode("truncated domain name"));
        }
        if !visited_positions.insert(position) {
            return Err(SresError::decode("invalid domain compression"));
        }

        let length = input[position];
        position += 1;

        if length & 0xc0 == 0xc0 {
            if position >= input.len() {
                return Err(SresError::decode("truncated compression pointer"));
            }
            let target = (usize::from(length & 0x3f) << 8) | usize::from(input[position]);
            position += 1;
            if consumed_end.is_none() {
                consumed_end = Some(position);
            }

            pointers += 1;
            if target == 0
                || target >= input.len()
                || pointers > input.len() / 2 + 1
                || visited_positions.contains(&target)
            {
                return Err(SresError::decode("invalid domain compression"));
            }
            position = target;
            continue;
        }

        if length & 0xc0 != 0 {
            return Err(SresError::decode("unsupported extended DNS label type"));
        }

        if length == 0 {
            break;
        }

        let length = usize::from(length);
        if length > MAX_LABEL_LEN {
            return Err(SresError::decode("domain label is too long"));
        }
        if input.len().saturating_sub(position) < length {
            return Err(SresError::decode("truncated domain label"));
        }
        wire_len += length + 1;
        if wire_len > MAX_NAME_WIRE_LEN {
            return Err(SresError::decode("domain name is too long"));
        }
        let label = str::from_utf8(&input[position..position + length])
            .map_err(|_| SresError::decode("domain label is not valid UTF-8"))?;
        labels.push(label.to_owned());
        position += length;
    }

    let name = if labels.is_empty() {
        ".".to_owned()
    } else {
        let mut name = labels.join(".");
        name.push('.');
        name
    };
    Ok((name, consumed_end.unwrap_or(position)))
}

/// Validates and encodes a domain name in uncompressed wire format.
pub fn encode_name_into(name: &str, output: &mut BytesMut) -> Result<(), SresError> {
    if name.is_empty() || name == "." {
        output.put_u8(0);
        return Ok(());
    }

    let mut wire_len = 1_usize;
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        output.put_u8(0);
        return Ok(());
    }

    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(SresError::encode(format!(
                "empty label in domain name {name:?}"
            )));
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(SresError::encode(format!(
                "label {label:?} is longer than {MAX_LABEL_LEN} octets"
            )));
        }
        wire_len += label.len() + 1;
        if wire_len > MAX_NAME_WIRE_LEN {
            return Err(SresError::encode(format!(
                "domain name {name:?} exceeds {MAX_NAME_WIRE_LEN} octets"
            )));
        }
        output.put_u8(label.len() as u8);
        output.extend_from_slice(label.as_bytes());
    }
    output.put_u8(0);
    Ok(())
}

fn encode_character_string(value: &[u8], output: &mut BytesMut) -> Result<(), SresError> {
    if value.len() > usize::from(u8::MAX) {
        return Err(SresError::encode("character-string exceeds 255 octets"));
    }
    output.put_u8(value.len() as u8);
    output.extend_from_slice(value);
    Ok(())
}

fn encode_rdata(data: &RData, output: &mut BytesMut) -> Result<(), SresError> {
    let length_position = output.len();
    output.put_u16(0);
    let start = output.len();

    match data {
        RData::A(address) => output.extend_from_slice(&address.octets()),
        RData::Aaaa(address) => output.extend_from_slice(&address.octets()),
        RData::Cname(name) | RData::Ptr(name) => encode_name_into(name, output)?,
        RData::Mx {
            preference,
            exchange,
        } => {
            output.put_u16(*preference);
            encode_name_into(exchange, output)?;
        }
        RData::Txt(strings) => {
            if strings.is_empty() {
                return Err(SresError::encode(
                    "TXT record contains no character-strings",
                ));
            }
            for string in strings {
                encode_character_string(string, output)?;
            }
        }
        RData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            output.put_u16(*priority);
            output.put_u16(*weight);
            output.put_u16(*port);
            encode_name_into(target, output)?;
        }
        RData::Naptr {
            order,
            preference,
            flags,
            services,
            regexp,
            replacement,
        } => {
            output.put_u16(*order);
            output.put_u16(*preference);
            encode_character_string(flags.as_bytes(), output)?;
            encode_character_string(services.as_bytes(), output)?;
            encode_character_string(regexp.as_bytes(), output)?;
            encode_name_into(replacement, output)?;
        }
        RData::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            encode_name_into(mname, output)?;
            encode_name_into(rname, output)?;
            output.put_u32(*serial);
            output.put_u32(*refresh);
            output.put_u32(*retry);
            output.put_u32(*expire);
            output.put_u32(*minimum);
        }
        RData::Unknown { data, .. } => output.extend_from_slice(data),
    }

    let length = output.len() - start;
    if length > usize::from(u16::MAX) {
        return Err(SresError::encode("resource data exceeds 65535 octets"));
    }
    output[length_position..length_position + 2].copy_from_slice(&(length as u16).to_be_bytes());
    Ok(())
}

fn encode_record(record: &ResourceRecord, output: &mut BytesMut) -> Result<(), SresError> {
    encode_name_into(&record.name, output)?;
    output.put_u16(record.record_type().code());
    output.put_u16(record.class);
    output.put_u32(record.ttl);
    encode_rdata(&record.data, output)
}

fn read_character_string_within(
    input: &[u8],
    offset: &mut usize,
    end: usize,
    what: &'static str,
) -> Result<String, SresError> {
    if end.saturating_sub(*offset) < 1 {
        return Err(SresError::decode(format!("truncated {what} record")));
    }
    let length = usize::from(input[*offset]);
    *offset += 1;
    if end.saturating_sub(*offset) < length {
        return Err(SresError::decode(format!("truncated {what} record")));
    }
    let bytes = &input[*offset..*offset + length];
    *offset += length;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| SresError::decode(format!("{what} string is not valid UTF-8")))
}

fn decode_rdata_name(
    input: &[u8],
    offset: &mut usize,
    end: usize,
    what: &'static str,
) -> Result<String, SresError> {
    let (name, next) = decode_name(input, *offset)?;
    if next > end {
        return Err(SresError::decode(format!(
            "{what} record extends beyond its RDATA length"
        )));
    }
    *offset = next;
    Ok(name)
}

fn decode_rdata(
    input: &[u8],
    offset: usize,
    end: usize,
    record_type: RecordType,
) -> Result<RData, SresError> {
    let mut position = offset;
    let data = match record_type {
        RecordType::A => {
            if end - offset != 4 {
                return Err(SresError::decode("A record RDATA length is not 4"));
            }
            position = end;
            RData::A(Ipv4Addr::new(
                input[offset],
                input[offset + 1],
                input[offset + 2],
                input[offset + 3],
            ))
        }
        RecordType::Aaaa => {
            if end - offset != 16 {
                return Err(SresError::decode("AAAA record RDATA length is not 16"));
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&input[offset..end]);
            position = end;
            RData::Aaaa(Ipv6Addr::from(octets))
        }
        RecordType::Cname => {
            let name = decode_rdata_name(input, &mut position, end, "CNAME")?;
            RData::Cname(name)
        }
        RecordType::Ptr => {
            let name = decode_rdata_name(input, &mut position, end, "PTR")?;
            RData::Ptr(name)
        }
        RecordType::Mx => {
            let preference = read_u16_within(input, &mut position, end, "MX")?;
            let exchange = decode_rdata_name(input, &mut position, end, "MX")?;
            RData::Mx {
                preference,
                exchange,
            }
        }
        RecordType::Txt => {
            let mut strings = Vec::new();
            while position < end {
                let length = usize::from(input[position]);
                position += 1;
                if end.saturating_sub(position) < length {
                    return Err(SresError::decode("truncated TXT character-string"));
                }
                strings.push(Bytes::copy_from_slice(&input[position..position + length]));
                position += length;
            }
            if strings.is_empty() {
                return Err(SresError::decode(
                    "TXT record contains no character-strings",
                ));
            }
            RData::Txt(strings)
        }
        RecordType::Srv => {
            let priority = read_u16_within(input, &mut position, end, "SRV")?;
            let weight = read_u16_within(input, &mut position, end, "SRV")?;
            let port = read_u16_within(input, &mut position, end, "SRV")?;
            let target = decode_rdata_name(input, &mut position, end, "SRV")?;
            RData::Srv {
                priority,
                weight,
                port,
                target,
            }
        }
        RecordType::Naptr => {
            let order = read_u16_within(input, &mut position, end, "NAPTR")?;
            let preference = read_u16_within(input, &mut position, end, "NAPTR")?;
            let flags = read_character_string_within(input, &mut position, end, "NAPTR")?;
            let services = read_character_string_within(input, &mut position, end, "NAPTR")?;
            let regexp = read_character_string_within(input, &mut position, end, "NAPTR")?;
            let replacement = decode_rdata_name(input, &mut position, end, "NAPTR")?;
            RData::Naptr {
                order,
                preference,
                flags,
                services,
                regexp,
                replacement,
            }
        }
        RecordType::Soa => {
            let mname = decode_rdata_name(input, &mut position, end, "SOA")?;
            let rname = decode_rdata_name(input, &mut position, end, "SOA")?;
            let serial = read_u32_within(input, &mut position, end, "SOA")?;
            let refresh = read_u32_within(input, &mut position, end, "SOA")?;
            let retry = read_u32_within(input, &mut position, end, "SOA")?;
            let expire = read_u32_within(input, &mut position, end, "SOA")?;
            let minimum = read_u32_within(input, &mut position, end, "SOA")?;
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            }
        }
        RecordType::Any => {
            position = end;
            RData::Unknown {
                record_type: RecordType::Any.code(),
                data: Bytes::copy_from_slice(&input[offset..end]),
            }
        }
        RecordType::Unknown(record_type) => {
            position = end;
            RData::Unknown {
                record_type,
                data: Bytes::copy_from_slice(&input[offset..end]),
            }
        }
    };

    if position != end {
        return Err(SresError::decode(format!(
            "{} record has {} unconsumed RDATA octet(s)",
            record_type.name(),
            end - position
        )));
    }
    Ok(data)
}

fn decode_record(input: &[u8], offset: &mut usize) -> Result<ResourceRecord, SresError> {
    let (name, next) = decode_name(input, *offset)?;
    *offset = next;
    let record_type = RecordType::from_u16(read_u16(input, offset)?);
    let class = read_u16(input, offset)?;
    let ttl = read_u32(input, offset)?;
    let rdlen = usize::from(read_u16(input, offset)?);
    if input.len().saturating_sub(*offset) < rdlen {
        return Err(SresError::decode("truncated resource record data"));
    }
    let end = *offset + rdlen;
    let data = decode_rdata(input, *offset, end, record_type)?;
    *offset = end;
    Ok(ResourceRecord {
        name,
        class,
        ttl,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_encoding_matches_rfc1035_wire_layout() {
        let packet = Packet::new_query(0x1234, "www.example.com", RecordType::A);
        let encoded = packet.encode().unwrap();
        let expected = [
            0x12, 0x34, // ID
            0x01, 0x00, // RD
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // counts
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0, 0x00, 0x01, 0x00, 0x01,
        ];
        assert_eq!(&encoded[..], &expected[..]);
    }

    #[test]
    fn encoded_packets_round_trip_all_supported_rdata_types() {
        let mut packet = Packet::new_query(7, "example.com.", RecordType::Any);
        packet.header.response = true;
        packet.answers = vec![
            ResourceRecord::new("example.com.", 60, RData::A(Ipv4Addr::new(192, 0, 2, 1))),
            ResourceRecord::new(
                "example.com.",
                60,
                RData::Aaaa("2001:db8::1".parse().unwrap()),
            ),
            ResourceRecord::new(
                "alias.example.com.",
                60,
                RData::Cname("example.com.".into()),
            ),
            ResourceRecord::new(
                "1.2.0.192.in-addr.arpa.",
                60,
                RData::Ptr("example.com.".into()),
            ),
            ResourceRecord::new(
                "example.com.",
                60,
                RData::Mx {
                    preference: 10,
                    exchange: "mail.example.com.".into(),
                },
            ),
            ResourceRecord::new(
                "example.com.",
                60,
                RData::Txt(vec![Bytes::from_static(b"foo"), Bytes::from_static(b"bar")]),
            ),
            ResourceRecord::new(
                "_sip._tcp.example.com.",
                60,
                RData::Srv {
                    priority: 1,
                    weight: 100,
                    port: 5060,
                    target: "sip.example.com.".into(),
                },
            ),
            ResourceRecord::new(
                "example.com.",
                60,
                RData::Naptr {
                    order: 20,
                    preference: 50,
                    flags: "s".into(),
                    services: "SIP+D2T".into(),
                    regexp: String::new(),
                    replacement: "_sip._tcp.example.com.".into(),
                },
            ),
            ResourceRecord::new(
                "example.com.",
                60,
                RData::Soa {
                    mname: "ns.example.com.".into(),
                    rname: "hostmaster.example.com.".into(),
                    serial: 1,
                    refresh: 7200,
                    retry: 600,
                    expire: 36000000,
                    minimum: 60,
                },
            ),
            ResourceRecord::new(
                "example.com.",
                60,
                RData::Unknown {
                    record_type: 99,
                    data: Bytes::from_static(&[1, 2, 3, 4]),
                },
            ),
        ];

        let decoded = Packet::decode(&packet.encode().unwrap()).unwrap();
        assert_eq!(decoded, packet);
    }
}
