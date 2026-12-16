//! RFC 4566 SDP parser, ported from upstream `sdp_parse.c`.

use bitflags::bitflags;

use crate::ast::*;
use crate::error::SdpError;

bitflags! {
    /// Flags controlling SDP parsing.
    ///
    /// The bit values mirror upstream `enum sdp_parse_flags_e`. A few bits
    /// are meaningful only to the printer but are retained here because the
    /// upstream API uses one shared flag namespace.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SdpParseFlags: u32 {
        /// Accept only conforming SDP and require `s=` and `t=` fields.
        const STRICT = 1;
        /// Accept unknown network and address types as opaque text.
        const ANYNET = 2;
        /// Printer compatibility bit: permit output buffer reallocation.
        const REALLOC = 4;
        /// Printer compatibility bit: include predefined RTP maps.
        const ALL_RTPMAPS = 8;
        /// Printer compatibility bit: append to an existing prefix.
        const PRINT_PREFIX = 16;
        /// Treat an `IN IP4 0.0.0.0` or `IN IP6 ::` connection as not
        /// receiving, matching the upstream `sdp_f_mode_0000` behavior.
        const MODE_0000 = 32;
        /// Do not run the mandatory-field sanity check.
        const INSANE = 64;
        /// Do not require a connection for every non-rejected media block.
        const C_MISSING = 128;
        /// Parse permissive SDP configuration files. This implies
        /// [`Self::C_MISSING`], permits missing mandatory fields, and accepts
        /// wildcard RTP payload entries.
        const CONFIG = 256;
        /// Do not interpret or synthesize directionality mode attributes.
        const MODE_MANUAL = 512;
        /// Printer compatibility bit: always emit media-level mode attributes.
        const MODE_ALWAYS = 1024;
    }
}

/// Parsed representation plus the flags with which it was produced.
#[derive(Debug, Clone)]
pub struct SdpParser {
    flags: SdpParseFlags,
    session: SdpSession,
}

impl SdpParser {
    /// Parse an SDP message with the given flags.
    pub fn parse(input: impl AsRef<[u8]>, flags: SdpParseFlags) -> Result<Self, SdpError> {
        let bytes = input.as_ref();
        let end = bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(bytes.len());
        let input = std::str::from_utf8(&bytes[..end])
            .map_err(|err| SdpError::InvalidInput(err.to_string()))?;
        let session = parse_session_text(input, flags)?;
        Ok(Self { flags, session })
    }

    /// Parse an SDP message using the default permissive mode.
    pub fn parse_lenient(input: impl AsRef<[u8]>) -> Result<Self, SdpError> {
        Self::parse(input, SdpParseFlags::empty())
    }

    /// Parse an SDP message using strict RFC-oriented validation.
    pub fn parse_strict(input: impl AsRef<[u8]>) -> Result<Self, SdpError> {
        Self::parse(input, SdpParseFlags::STRICT)
    }

    /// Flags used by this parser.
    pub fn flags(&self) -> SdpParseFlags {
        self.flags
    }

    /// Borrow the parsed session.
    pub fn session(&self) -> &SdpSession {
        &self.session
    }

    /// Consume the parser and return the parsed session.
    pub fn into_session(self) -> SdpSession {
        self.session
    }
}

/// Parse an SDP message into an [`SdpSession`].
pub fn parse_sdp(input: impl AsRef<[u8]>, flags: SdpParseFlags) -> Result<SdpSession, SdpError> {
    Ok(SdpParser::parse(input, flags)?.into_session())
}

#[derive(Debug, Clone, Copy)]
struct Record<'a> {
    line: usize,
    text: &'a str,
}

fn collect_records(input: &str, strict: bool) -> Result<Vec<Record<'_>>, SdpError> {
    // The C parser treats CR and LF as a set of line terminators, so LF-only
    // input is accepted as well as CRLF input. A NUL byte terminates the
    // message even when an explicit input length included bytes after it.
    let input = input.split('\0').next().unwrap_or("");
    let mut records = Vec::new();
    let bytes = input.as_bytes();
    let mut position = 0usize;
    let mut line_no = 1usize;

    while position < bytes.len() {
        let start = position;
        while position < bytes.len() && bytes[position] != b'\r' && bytes[position] != b'\n' {
            position += 1;
        }
        let end = position;
        if position < bytes.len() {
            if bytes[position] == b'\r'
                && position + 1 < bytes.len()
                && bytes[position + 1] == b'\n'
            {
                position += 2;
            } else {
                position += 1;
            }
        }

        let mut text = &input[start..end];
        if !strict {
            text = text.trim_start_matches([' ', '\t']);
        }
        if text.is_empty() && (strict || records.is_empty() && line_no == 1) {
            return Err(SdpError::parse(line_no, "empty line"));
        }
        if !text.is_empty() {
            records.push(Record {
                line: line_no,
                text,
            });
        }
        line_no += 1;
    }

    Ok(records)
}

struct ParseContext {
    flags: SdpParseFlags,
}

impl ParseContext {
    fn strict(&self) -> bool {
        self.flags.contains(SdpParseFlags::STRICT)
    }

    fn config(&self) -> bool {
        self.flags.contains(SdpParseFlags::CONFIG)
    }

    fn parse_connection(&self, text: &str) -> Result<SdpConnection, String> {
        parse_connection(text, self.flags)
    }

    fn parse_bandwidth(&self, text: &str) -> Result<SdpBandwidth, String> {
        parse_bandwidth(text, self.strict())
    }

    fn parse_time(&self, text: &str) -> Result<SdpTime, String> {
        parse_time(text, self.strict())
    }

    fn parse_repeat(&self, text: &str) -> Result<SdpRepeat, String> {
        parse_repeat(text, self.strict())
    }

    fn parse_zone(&self, text: &str) -> Result<SdpZone, String> {
        parse_zone(text, self.strict())
    }

    fn parse_key(&self, text: &str) -> Result<SdpKey, String> {
        parse_key(text, self.strict())
    }

    fn parse_media(&self, text: &str, session_mode: SdpMode) -> Result<SdpMedia, String> {
        parse_media(text, self.flags, session_mode)
    }

    fn parse_media_attr(&self, text: &str, media: &mut SdpMedia) -> Result<(), String> {
        parse_media_attr(text, media, self.flags)
    }
}

fn parse_session_text(input: &str, flags: SdpParseFlags) -> Result<SdpSession, SdpError> {
    let ctx = ParseContext { flags };
    let strict = ctx.strict();
    let records = collect_records(input, strict)?;
    if records.is_empty() {
        return Err(SdpError::parse(1, "bad SDP message"));
    }

    let mut pos = 0usize;
    let first = records[0];
    if first.text == "v=0" {
        pos = 1;
    } else if !(ctx.config() && first.text.len() >= 2 && first.text.as_bytes()[1] == b'=') {
        return Err(SdpError::parse(first.line, "bad SDP message"));
    }

    let mut session = SdpSession {
        version: SDP_CURRENT_VERSION,
        ..SdpSession::default()
    };
    let mut session_mode = SdpMode::SENDRECV;
    let mut in_media = false;
    let mut allow_zone = false;

    for record in records.iter().copied().skip(pos) {
        let text = record.text;
        if text.len() < 2 || text.as_bytes()[1] != b'=' {
            return Err(SdpError::parse(record.line, format!("bad line \"{text}\"")));
        }

        let field = text.as_bytes()[0];
        let mut rest = &text[2..];
        // RFC 4566 defines s= and i= as free text. In particular, "s= " is
        // the recommended unnamed-session representation, so their leading
        // whitespace is significant and must not be canonicalized away.
        if !strict && !matches!(field, b's' | b'i') {
            rest = rest.trim_start_matches([' ', '\t']);
        }

        if !in_media {
            match field {
                b'o' => {
                    session.origin = Some(
                        parse_origin(rest, &ctx)
                            .map_err(|message| SdpError::parse(record.line, message))?,
                    );
                }
                b's' => session.subject = Some(rest.to_owned()),
                b'i' => session.information = Some(rest.to_owned()),
                b'u' => session.uri = Some(rest.to_owned()),
                b'e' => session.emails.push(rest.to_owned()),
                b'p' => session.phones.push(rest.to_owned()),
                b'c' => {
                    session.connection = Some(
                        ctx.parse_connection(rest)
                            .map_err(|message| SdpError::parse(record.line, message))?,
                    );
                }
                b'b' => {
                    session.bandwidths.push(
                        ctx.parse_bandwidth(rest)
                            .map_err(|message| SdpError::parse(record.line, message))?,
                    );
                }
                b't' => {
                    session.times.push(
                        ctx.parse_time(rest)
                            .map_err(|message| SdpError::parse(record.line, message))?,
                    );
                    allow_zone = true;
                }
                b'r' => {
                    let Some(time) = session.times.last_mut() else {
                        return Err(SdpError::parse(
                            record.line,
                            "repeat field without time field",
                        ));
                    };
                    time.repeats.push(
                        ctx.parse_repeat(rest)
                            .map_err(|message| SdpError::parse(record.line, message))?,
                    );
                }
                b'z' => {
                    let Some(time) = session.times.last_mut() else {
                        return Err(SdpError::parse(
                            record.line,
                            "zone field without time field",
                        ));
                    };
                    if !allow_zone {
                        return Err(SdpError::parse(
                            record.line,
                            "zone field without time field",
                        ));
                    }
                    time.zone = Some(
                        ctx.parse_zone(rest)
                            .map_err(|message| SdpError::parse(record.line, message))?,
                    );
                    allow_zone = false;
                }
                b'k' => {
                    session.key = Some(
                        ctx.parse_key(rest)
                            .map_err(|message| SdpError::parse(record.line, message))?,
                    );
                }
                b'a' => {
                    match parse_session_attr(rest, flags)
                        .map_err(|message| SdpError::parse(record.line, message))?
                    {
                        SessionAttribute::Charset(charset) => session.charset = charset,
                        SessionAttribute::Attribute { attribute, mode } => {
                            if let Some(mode) = mode {
                                session_mode = mode;
                            }
                            session.attributes.push(attribute);
                        }
                    }
                }
                b'm' => {
                    let media = ctx
                        .parse_media(rest, session_mode)
                        .map_err(|message| SdpError::parse(record.line, message))?;
                    session.media.push(media);
                    in_media = true;
                }
                _ => {
                    return Err(SdpError::parse(
                        record.line,
                        format!("unknown field \"{text}\""),
                    ));
                }
            }
        } else {
            match field {
                b'c' => {
                    let connection = ctx
                        .parse_connection(rest)
                        .map_err(|message| SdpError::parse(record.line, message))?;
                    if let Some(media) = session.media.last_mut() {
                        media.connections.push(connection);
                    }
                }
                b'b' => {
                    let bandwidth = ctx
                        .parse_bandwidth(rest)
                        .map_err(|message| SdpError::parse(record.line, message))?;
                    if let Some(media) = session.media.last_mut() {
                        media.bandwidths.push(bandwidth);
                    }
                }
                b'i' => {
                    if let Some(media) = session.media.last_mut() {
                        media.information = Some(rest.to_owned());
                    }
                }
                b'k' => {
                    let key = ctx
                        .parse_key(rest)
                        .map_err(|message| SdpError::parse(record.line, message))?;
                    if let Some(media) = session.media.last_mut() {
                        media.key = Some(key);
                    }
                }
                b'a' => {
                    if let Some(media) = session.media.last_mut() {
                        ctx.parse_media_attr(rest, media)
                            .map_err(|message| SdpError::parse(record.line, message))?;
                    }
                }
                b'm' => {
                    let media = ctx
                        .parse_media(rest, session_mode)
                        .map_err(|message| SdpError::parse(record.line, message))?;
                    session.media.push(media);
                }
                _ => {
                    // Upstream parse_descs() has no default case: unknown and
                    // out-of-place session fields after the first media block
                    // are silently ignored in both permissive and strict modes.
                }
            }
        }
    }

    post_process_session(&mut session, flags)?;
    Ok(session)
}

fn post_process_session(session: &mut SdpSession, flags: SdpParseFlags) -> Result<(), SdpError> {
    if flags.contains(SdpParseFlags::CONFIG) {
        if session.version != SDP_CURRENT_VERSION {
            return Err(SdpError::semantic("Incorrect version"));
        }
        return Ok(());
    }

    for media in &mut session.media {
        if media.port == 0 {
            media.mode = SdpMode::INACTIVE;
            media.rejected = true;
            continue;
        }

        if flags.contains(SdpParseFlags::MODE_0000) {
            let connection = media.connections.first().or(session.connection.as_ref());
            if connection_is_inaddr_any(connection) {
                // Upstream implements sdp_f_mode_0000 by clearing the
                // receive bit rather than forcing the inactive state.
                media.mode.remove(SdpMode::RECVONLY);
            }
        }
    }

    if flags.contains(SdpParseFlags::INSANE) {
        return Ok(());
    }

    sdp_sanity_check(session, flags)
}

/// Validate the mandatory structure of a parsed or manually constructed
/// session using the same rules applied after parsing.
pub fn sdp_sanity_check(session: &SdpSession, flags: SdpParseFlags) -> Result<(), SdpError> {
    if session.version != SDP_CURRENT_VERSION {
        return Err(SdpError::semantic("Incorrect version"));
    }
    if session.origin.is_none() {
        return Err(SdpError::semantic("No o= present"));
    }
    if flags.contains(SdpParseFlags::STRICT) && session.subject.is_none() {
        return Err(SdpError::semantic("No s= present"));
    }
    if flags.contains(SdpParseFlags::STRICT) && session.times.is_empty() {
        return Err(SdpError::semantic("No t= present"));
    }

    let c_missing =
        flags.contains(SdpParseFlags::C_MISSING) || flags.contains(SdpParseFlags::CONFIG);
    if !c_missing && session.connection.is_none() {
        for media in &session.media {
            if media.connections.is_empty() && !media.rejected {
                return Err(SdpError::semantic(
                    "No c= on either session level or all mediums",
                ));
            }
        }
    }

    Ok(())
}

fn connection_is_inaddr_any(connection: Option<&SdpConnection>) -> bool {
    let Some(connection) = connection else {
        return false;
    };
    connection.net_type == SdpNetType::Internet
        && ((connection.addr_type == SdpAddrType::Ip4 && connection.address == "0.0.0.0")
            || (connection.addr_type == SdpAddrType::Ip6 && connection.address == "::"))
}

fn parse_origin(text: &str, ctx: &ParseContext) -> Result<SdpOrigin, String> {
    let (username, rest) = token_until_ws(text).ok_or_else(|| "invalid username".to_owned())?;
    let (id, rest) = parse_u64_prefix(rest, None).ok_or_else(|| "invalid session id".to_owned())?;
    let (version, rest) =
        parse_u64_prefix(rest, None).ok_or_else(|| "invalid session version".to_owned())?;
    let address = ctx.parse_connection(rest)?;
    Ok(SdpOrigin {
        username: username.to_owned(),
        id,
        version,
        address,
    })
}

fn parse_connection(text: &str, flags: SdpParseFlags) -> Result<SdpConnection, String> {
    let strict = flags.contains(SdpParseFlags::STRICT);
    let looks_internet = text
        .as_bytes()
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"IN"));

    if looks_internet {
        let (_nettype, rest) = token_until_ws(text).ok_or_else(|| "invalid address".to_owned())?;
        let (addrtype, rest) =
            token_until_ws(rest).ok_or_else(|| "unknown IN address type".to_owned())?;
        let addr_type = if addrtype.eq_ignore_ascii_case("IP4") {
            SdpAddrType::Ip4
        } else if addrtype.eq_ignore_ascii_case("IP6") {
            SdpAddrType::Ip6
        } else {
            return Err(format!("unknown IN address type: {addrtype}"));
        };
        let (address_token, rest) =
            token_until_ws(rest).ok_or_else(|| "invalid address".to_owned())?;
        if strict && !rest.is_empty() {
            return Err(format!("extra data after c (\"{rest}\")"));
        }

        let mut parts = address_token.split('/');
        let address = parts.next().unwrap_or("");
        if address.is_empty() || (strict && !valid_connection_address(address, addr_type)) {
            return Err("invalid address".to_owned());
        }

        let mut ttl = 0u8;
        let mut groups = 1u64;
        let mut multicast = false;

        if let Some(first_suffix) = parts.next() {
            if addr_type == SdpAddrType::Ip6 {
                // RFC 4566 uses the single IPv6 multicast suffix as the
                // number of contiguous group addresses; IPv6 multicast has
                // no TTL scoping field.
                groups = parse_u64_exact(first_suffix)
                    .ok_or_else(|| "invalid number of multicast groups".to_owned())?;
                if groups == 0 {
                    return Err("invalid number of multicast groups".to_owned());
                }
                multicast = true;
            } else {
                let ttl_value =
                    parse_u64_exact(first_suffix).ok_or_else(|| "invalid ttl".to_owned())?;
                if ttl_value >= 256 {
                    return Err("invalid ttl".to_owned());
                }
                ttl = ttl_value as u8;
                multicast = true;

                if let Some(groups_text) = parts.next() {
                    groups = parse_u64_exact(groups_text)
                        .ok_or_else(|| "invalid number of multicast groups".to_owned())?;
                    if groups == 0 {
                        return Err("invalid number of multicast groups".to_owned());
                    }
                }
            }
            if parts.next().is_some() {
                return Err("invalid number of multicast groups".to_owned());
            }
        }

        Ok(SdpConnection {
            net_type: SdpNetType::Internet,
            addr_type,
            address: address.to_owned(),
            ttl,
            multicast,
            groups,
        })
    } else if flags.contains(SdpParseFlags::ANYNET) {
        if text.is_empty() {
            return Err("invalid address".to_owned());
        }
        Ok(SdpConnection {
            net_type: SdpNetType::Unknown,
            addr_type: SdpAddrType::Unknown,
            address: text.to_owned(),
            ttl: 0,
            multicast: false,
            groups: 1,
        })
    } else {
        Err("invalid address".to_owned())
    }
}

fn valid_connection_address(address: &str, addr_type: SdpAddrType) -> bool {
    match addr_type {
        SdpAddrType::Ip4 => {
            if address
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.')
            {
                address.parse::<std::net::Ipv4Addr>().is_ok()
            } else {
                valid_fqdn(address)
            }
        }
        SdpAddrType::Ip6 => {
            if address.contains(':') {
                address.parse::<std::net::Ipv6Addr>().is_ok()
            } else {
                valid_fqdn(address)
            }
        }
        _ => true,
    }
}

fn valid_fqdn(address: &str) -> bool {
    let hostname = address.strip_suffix('.').unwrap_or(address);
    !hostname.is_empty()
        && hostname.len() <= 253
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn parse_bandwidth(text: &str, strict: bool) -> Result<SdpBandwidth, String> {
    let (name, rest) =
        split_once_token_at_colon(text).ok_or_else(|| "invalid bandwidth".to_owned())?;
    let (value, rest) =
        parse_u64_prefix(rest, None).ok_or_else(|| "invalid bandwidth".to_owned())?;
    if strict && !rest.is_empty() {
        return Err(format!("extra data after b (\"{rest}\")"));
    }

    let (modifier, modifier_name) = if name.eq_ignore_ascii_case("CT") {
        (SdpBandwidthType::Ct, "CT".to_owned())
    } else if name.eq_ignore_ascii_case("TIAS") {
        (SdpBandwidthType::Tias, "TIAS".to_owned())
    } else if name.eq_ignore_ascii_case("AS") {
        (SdpBandwidthType::As, "AS".to_owned())
    } else if name.eq_ignore_ascii_case("RS") {
        (SdpBandwidthType::Rs, "RS".to_owned())
    } else if name.eq_ignore_ascii_case("RR") {
        (SdpBandwidthType::Rr, "RR".to_owned())
    } else {
        (SdpBandwidthType::Unknown, name.to_owned())
    };

    Ok(SdpBandwidth {
        modifier,
        modifier_name,
        value,
    })
}

fn parse_time(text: &str, strict: bool) -> Result<SdpTime, String> {
    let (start, rest) = parse_u64_prefix(text, None).ok_or_else(|| "invalid time".to_owned())?;
    let (stop, rest) = parse_u64_prefix(rest, None).ok_or_else(|| "invalid time".to_owned())?;
    if strict && !rest.is_empty() {
        return Err(format!("extra data after t (\"{rest}\")"));
    }
    Ok(SdpTime {
        start,
        stop,
        repeats: Vec::new(),
        zone: None,
    })
}

fn parse_repeat(text: &str, strict: bool) -> Result<SdpRepeat, String> {
    let fields = typed_time_fields(text, strict).ok_or_else(|| "invalid repeat".to_owned())?;
    let minimum_fields = if strict { 3 } else { 2 };
    if fields.len() < minimum_fields {
        return Err("invalid repeat".to_owned());
    }

    if strict && fields[0].starts_with('0') {
        return Err("invalid repeat".to_owned());
    }
    let mut values = Vec::with_capacity(fields.len());
    for field in fields {
        values.push(parse_typed_time(field, strict).ok_or_else(|| "invalid repeat".to_owned())?);
    }

    Ok(SdpRepeat {
        interval: values[0],
        duration: values[1],
        offsets: values.split_off(2),
    })
}

fn parse_zone(text: &str, strict: bool) -> Result<SdpZone, String> {
    let fields = typed_time_fields(text, strict).ok_or_else(|| "invalid timezone".to_owned())?;
    if fields.len() < 2 || !fields.len().is_multiple_of(2) {
        return Err("invalid timezone".to_owned());
    }

    let mut adjustments = Vec::with_capacity(fields.len() / 2);
    for pair in fields.as_chunks::<2>().0 {
        let at =
            parse_unsigned_decimal(pair[0], strict).ok_or_else(|| "invalid timezone".to_owned())?;
        let offset =
            parse_signed_typed_time(pair[1]).ok_or_else(|| "invalid timezone".to_owned())?;
        adjustments.push(SdpZoneAdjustment { at, offset });
    }

    Ok(SdpZone { adjustments })
}

fn parse_key(text: &str, strict: bool) -> Result<SdpKey, String> {
    let (method_token, delimiter, rest) =
        split_key_method(text).ok_or_else(|| "invalid key method".to_owned())?;

    let matches = |expected: &str| {
        if strict {
            method_token == expected
        } else {
            method_token.eq_ignore_ascii_case(expected)
        }
    };

    let (method, method_name) = if matches("clear") {
        (SdpKeyMethod::Clear, "clear".to_owned())
    } else if matches("base64") {
        (SdpKeyMethod::Base64, "base64".to_owned())
    } else if matches("uri") {
        (SdpKeyMethod::Uri, "uri".to_owned())
    } else if matches("prompt") {
        (SdpKeyMethod::Prompt, "prompt".to_owned())
    } else if !strict {
        (SdpKeyMethod::Unknown, method_token.to_owned())
    } else {
        return Err("invalid key method".to_owned());
    };

    let material = match delimiter {
        KeyDelimiter::Colon => Some(rest.to_owned()),
        // Upstream's token scanner consumes one non-colon delimiter and
        // treats the remainder as key material. This permits lenient
        // canonicalization of forms such as "k=clear secret".
        KeyDelimiter::Other if !rest.is_empty() => Some(rest.to_owned()),
        KeyDelimiter::Other | KeyDelimiter::End => None,
    };

    if strict {
        if method == SdpKeyMethod::Prompt && material.is_some() {
            return Err("invalid key material".to_owned());
        }
        if method != SdpKeyMethod::Prompt && material.as_deref().unwrap_or("").is_empty() {
            return Err("invalid key material".to_owned());
        }
    }

    Ok(SdpKey {
        method,
        method_name,
        material,
    })
}

enum SessionAttribute {
    Charset(Option<String>),
    Attribute {
        attribute: SdpAttribute,
        mode: Option<SdpMode>,
    },
}

fn parse_session_attr(text: &str, flags: SdpParseFlags) -> Result<SessionAttribute, String> {
    let (name, value) = split_attribute(text, flags.contains(SdpParseFlags::STRICT))
        .ok_or_else(|| "invalid attribute name".to_owned())?;

    if name.eq_ignore_ascii_case("charset") {
        return Ok(SessionAttribute::Charset(value.map(str::to_owned)));
    }

    let mut mode = None;
    if !flags.contains(SdpParseFlags::MODE_MANUAL) {
        mode = SdpMode::from_attribute_name(name);
    }

    Ok(SessionAttribute::Attribute {
        attribute: SdpAttribute {
            name: name.to_owned(),
            value: value.map(str::to_owned),
        },
        mode,
    })
}

fn parse_media(
    text: &str,
    flags: SdpParseFlags,
    session_mode: SdpMode,
) -> Result<SdpMedia, String> {
    let strict = flags.contains(SdpParseFlags::STRICT);
    let (media_token, rest) =
        token_until_ws(text).ok_or_else(|| "m= invalid media field".to_owned())?;
    if !media_token.bytes().all(is_token_byte) {
        return Err("m= invalid media field".to_owned());
    }

    let (media_type, type_name) = media_type_from_name(media_token);
    let mut media = SdpMedia {
        media_type,
        type_name,
        mode: session_mode,
        ..SdpMedia::default()
    };

    if flags.contains(SdpParseFlags::CONFIG)
        && media.media_type == SdpMediaType::Any
        && rest.is_empty()
    {
        media.proto = SdpProto::Any;
        media.proto_name = "*".to_owned();
        return Ok(media);
    }

    let (port_spec, rest) =
        token_until_ws(rest).ok_or_else(|| "m= invalid port number".to_owned())?;
    let (port_text, ports_text) = match port_spec.split_once('/') {
        Some((port, ports)) => (port, Some(ports)),
        None => (port_spec, None),
    };
    media.port = parse_u64_exact(port_text).ok_or_else(|| "m= invalid port number".to_owned())?;
    if let Some(ports_text) = ports_text {
        media.number_of_ports = parse_u64_exact(ports_text)
            .ok_or_else(|| "m= invalid port specification".to_owned())?;
    }

    let (proto_token, rest) =
        token_until_ws(rest).ok_or_else(|| "m= missing protocol".to_owned())?;
    if !proto_token
        .bytes()
        .all(|byte| byte == b'/' || is_token_byte(byte))
    {
        return Err("m= missing protocol".to_owned());
    }
    if !strict && proto_token.eq_ignore_ascii_case("RTP") {
        media.proto = SdpProto::Rtp;
        media.proto_name = "RTP/AVP".to_owned();
    } else {
        let (proto, proto_name) = media_proto_from_name(proto_token);
        media.proto = proto;
        media.proto_name = proto_name;
    }

    if media_uses_rtp_proto(media.proto) {
        parse_payload_list(rest, &mut media, flags)?;
    } else {
        media.formats = parse_format_list(rest, strict)?;
    }

    if strict && media.rtpmaps.is_empty() && media.formats.is_empty() {
        return Err("m= missing format list".to_owned());
    }

    Ok(media)
}

fn parse_format_list(text: &str, strict: bool) -> Result<Vec<String>, String> {
    if strict {
        if !split_space_or_tab(text).all(|token| token.bytes().all(is_token_byte)) {
            return Err("m= invalid".to_owned());
        }
        return Ok(split_space_or_tab(text).map(str::to_owned).collect());
    }

    // Upstream uses its generic token scanner for format entries. In
    // permissive mode any single non-token byte acts as a delimiter, so a
    // malformed form such as "w/b" is canonicalized to the two formats
    // "w" and "b".
    let mut formats = Vec::new();
    let mut rest = text;
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            break;
        }
        let end = rest
            .bytes()
            .position(|byte| !is_token_byte(byte))
            .unwrap_or(rest.len());
        if end == 0 {
            return Err("m= invalid".to_owned());
        }
        formats.push(rest[..end].to_owned());
        rest = &rest[end..];
        if rest.is_empty() {
            break;
        }
        let delimiter_len = rest
            .chars()
            .next()
            .map(char::len_utf8)
            .ok_or_else(|| "m= invalid".to_owned())?;
        rest = &rest[delimiter_len..];
    }
    Ok(formats)
}

fn parse_payload_list(
    text: &str,
    media: &mut SdpMedia,
    flags: SdpParseFlags,
) -> Result<(), String> {
    let mut rest = text;
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return Ok(());
        }

        if flags.contains(SdpParseFlags::CONFIG) && rest.starts_with('*') {
            let follower = rest.as_bytes().get(1).copied();
            if follower.is_none() || follower == Some(b' ') {
                media.rtpmaps.push(SdpRtpmap {
                    encoding: "*".to_owned(),
                    rate: 0,
                    params: None,
                    fmtp: None,
                    predef: true,
                    pt: 0,
                    any: true,
                });
                // Upstream treats a wildcard payload as terminating the RTP
                // format list and ignores any following tokens.
                return Ok(());
            }
        }

        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return Err("m= invalid format for RTP/AVT".to_owned());
        }
        let value = parse_u64_exact(&rest[..digits])
            .ok_or_else(|| "m= invalid format for RTP/AVT".to_owned())?;
        if value >= 128 {
            return Err("m= invalid format for RTP/AVT".to_owned());
        }
        let pt = value as u8;
        media.rtpmaps.push(static_rtpmap(pt).unwrap_or(SdpRtpmap {
            encoding: String::new(),
            rate: 0,
            params: None,
            fmtp: None,
            predef: true,
            pt,
            any: false,
        }));
        rest = &rest[digits..];
    }
}

fn parse_media_attr(text: &str, media: &mut SdpMedia, flags: SdpParseFlags) -> Result<(), String> {
    let (name, value) = split_attribute(text, flags.contains(SdpParseFlags::STRICT))
        .ok_or_else(|| "invalid attribute name".to_owned())?;

    if !flags.contains(SdpParseFlags::MODE_MANUAL) {
        if name.eq_ignore_ascii_case("inactive") {
            media.mode = SdpMode::INACTIVE;
            return Ok(());
        }
        if name.eq_ignore_ascii_case("sendonly") {
            media.mode = if media.port == 0 {
                SdpMode::INACTIVE
            } else {
                SdpMode::SENDONLY
            };
            return Ok(());
        }
        if name.eq_ignore_ascii_case("recvonly") {
            media.mode = if media.port == 0 {
                SdpMode::INACTIVE
            } else {
                SdpMode::RECVONLY
            };
            return Ok(());
        }
        if name.eq_ignore_ascii_case("sendrecv") {
            media.mode = if media.port == 0 {
                SdpMode::INACTIVE
            } else {
                SdpMode::SENDRECV
            };
            return Ok(());
        }
        if media.port == 0 {
            media.mode = SdpMode::INACTIVE;
        }
    }

    let strict = flags.contains(SdpParseFlags::STRICT);
    if media_uses_rtp_proto(media.proto) && name.eq_ignore_ascii_case("rtpmap") {
        parse_rtpmap_attr(value, media, strict)?;
        return Ok(());
    }
    if media_uses_rtp_proto(media.proto) && name.eq_ignore_ascii_case("fmtp") {
        parse_fmtp_attr(value, media, strict)?;
        return Ok(());
    }

    media.attributes.push(SdpAttribute {
        name: name.to_owned(),
        value: value.map(str::to_owned),
    });
    Ok(())
}

fn parse_rtpmap_attr(
    value: Option<&str>,
    media: &mut SdpMedia,
    strict: bool,
) -> Result<(), String> {
    let Some(value) = value else {
        if strict {
            return Err("a=rtpmap: invalid payload type".to_owned());
        }
        return Ok(());
    };

    let Some((pt_value, rest)) = parse_u64_prefix(value, Some(128)) else {
        if strict {
            return Err("a=rtpmap: invalid payload type".to_owned());
        }
        return Ok(());
    };
    let pt = pt_value as u8;
    let Some(index) = media.rtpmaps.iter().position(|rm| rm.pt == pt && !rm.any) else {
        if strict {
            return Err(format!("a=rtpmap:{pt}: unknown payload type"));
        }
        return Ok(());
    };

    let encoding_end = rest
        .bytes()
        .position(|byte| !is_token_byte(byte))
        .unwrap_or(rest.len());
    if encoding_end == 0 {
        return Err(format!("a=rtpmap:{pt}: missing encoding name"));
    }
    let encoding = &rest[..encoding_end];
    let mut after_encoding = &rest[encoding_end..];

    if let Some(first) = after_encoding.chars().next() {
        let slash_delimited = first == '/';
        if !slash_delimited && strict {
            return Err(format!("a=rtpmap:{pt}: missing <clock rate>"));
        }

        // The upstream token scanner consumes the first non-token delimiter
        // and then every consecutive '/' separator. In permissive mode this
        // accepts both a missing slash and redundant slashes.
        after_encoding = &after_encoding[first.len_utf8()..];
        let slashes = after_encoding
            .bytes()
            .take_while(|byte| *byte == b'/')
            .count();
        if strict && slash_delimited && slashes > 0 {
            return Err(format!("a=rtpmap:{pt}: missing <clock rate>"));
        }
        after_encoding = &after_encoding[slashes..];
    } else if strict {
        return Err(format!("a=rtpmap:{pt}: missing <clock rate>"));
    }

    let Some((rate, rest)) = parse_u64_prefix(after_encoding, None) else {
        return Err(format!("a=rtpmap:{pt} {encoding}: invalid <clock rate>"));
    };

    let params = if let Some(params) = rest.strip_prefix('/') {
        Some(params.to_owned())
    } else {
        if strict && !rest.is_empty() {
            return Err(format!("a=rtpmap:{pt} {encoding}: invalid parameters"));
        }
        None
    };

    let rtpmap = &mut media.rtpmaps[index];
    rtpmap.predef = false;
    rtpmap.encoding = encoding.to_owned();
    rtpmap.rate = rate;
    rtpmap.params = params;
    Ok(())
}

fn parse_fmtp_attr(value: Option<&str>, media: &mut SdpMedia, strict: bool) -> Result<(), String> {
    let Some(value) = value else {
        if strict {
            return Err("a=rtpmap: invalid payload type".to_owned());
        }
        return Ok(());
    };

    let Some((pt_value, rest)) = parse_u64_prefix(value, Some(128)) else {
        if strict {
            return Err("a=rtpmap: invalid payload type".to_owned());
        }
        return Ok(());
    };
    let pt = pt_value as u8;
    let Some(index) = media.rtpmaps.iter().position(|rm| rm.pt == pt && !rm.any) else {
        if strict {
            return Err(format!("a=fmtp:{pt}: unknown payload type"));
        }
        return Ok(());
    };

    media.rtpmaps[index].fmtp = Some(rest.to_owned());
    Ok(())
}

pub(crate) fn media_uses_rtp_proto(proto: SdpProto) -> bool {
    matches!(
        proto,
        SdpProto::Rtp | SdpProto::Srtp | SdpProto::ExtendedSrtp | SdpProto::ExtendedRtp
    )
}

pub(crate) fn media_type_from_name(name: &str) -> (SdpMediaType, String) {
    let media_type = if name == "*" {
        SdpMediaType::Any
    } else if name.eq_ignore_ascii_case("audio") {
        SdpMediaType::Audio
    } else if name.eq_ignore_ascii_case("video") {
        SdpMediaType::Video
    } else if name.eq_ignore_ascii_case("application") {
        SdpMediaType::Application
    } else if name.eq_ignore_ascii_case("data") {
        SdpMediaType::Data
    } else if name.eq_ignore_ascii_case("control") {
        SdpMediaType::Control
    } else if name.eq_ignore_ascii_case("message") {
        SdpMediaType::Message
    } else if name.eq_ignore_ascii_case("image") {
        SdpMediaType::Image
    } else if name.eq_ignore_ascii_case("red") {
        SdpMediaType::Red
    } else if name.eq_ignore_ascii_case("text") {
        SdpMediaType::Text
    } else {
        SdpMediaType::Unknown
    };

    let canonical = match media_type {
        SdpMediaType::Any => "*",
        SdpMediaType::Audio => "audio",
        SdpMediaType::Video => "video",
        SdpMediaType::Application => "application",
        SdpMediaType::Data => "data",
        SdpMediaType::Control => "control",
        SdpMediaType::Message => "message",
        SdpMediaType::Image => "image",
        SdpMediaType::Red => "red",
        SdpMediaType::Text => "text",
        SdpMediaType::Unknown => name,
    };
    (media_type, canonical.to_owned())
}

pub(crate) fn media_proto_from_name(name: &str) -> (SdpProto, String) {
    let proto = if name == "*" {
        SdpProto::Any
    } else if name.eq_ignore_ascii_case("RTP/AVP") {
        SdpProto::Rtp
    } else if name.eq_ignore_ascii_case("RTP/SAVP") || name.eq_ignore_ascii_case("UDP/TLS/RTP/SAVP")
    {
        SdpProto::Srtp
    } else if name.eq_ignore_ascii_case("RTP/SAVPF")
        || name.eq_ignore_ascii_case("UDP/TLS/RTP/SAVPF")
    {
        SdpProto::ExtendedSrtp
    } else if name.eq_ignore_ascii_case("RTP/AVPF") || name.eq_ignore_ascii_case("UDP/RTP/AVPF") {
        SdpProto::ExtendedRtp
    } else if name.eq_ignore_ascii_case("udptl") {
        SdpProto::Udptl
    } else if name.eq_ignore_ascii_case("TCP/MSRP") {
        SdpProto::Msrp
    } else if name.eq_ignore_ascii_case("TCP/TLS/MSRP") {
        SdpProto::Msrps
    } else if name.eq_ignore_ascii_case("UDP") {
        SdpProto::Udp
    } else if name.eq_ignore_ascii_case("TCP") {
        SdpProto::Tcp
    } else if name.eq_ignore_ascii_case("TLS") {
        SdpProto::Tls
    } else {
        SdpProto::Unknown
    };

    let canonical = match proto {
        SdpProto::Any => "*",
        SdpProto::Rtp => "RTP/AVP",
        SdpProto::Srtp if name.eq_ignore_ascii_case("UDP/TLS/RTP/SAVP") => "UDP/TLS/RTP/SAVP",
        SdpProto::Srtp => "RTP/SAVP",
        SdpProto::ExtendedSrtp if name.eq_ignore_ascii_case("UDP/TLS/RTP/SAVPF") => {
            "UDP/TLS/RTP/SAVPF"
        }
        SdpProto::ExtendedSrtp => "RTP/SAVPF",
        SdpProto::ExtendedRtp if name.eq_ignore_ascii_case("UDP/RTP/AVPF") => "UDP/RTP/AVPF",
        SdpProto::ExtendedRtp => "RTP/AVPF",
        SdpProto::Udptl => "udptl",
        SdpProto::Msrp => "TCP/MSRP",
        SdpProto::Msrps => "TCP/TLS/MSRP",
        SdpProto::Udp => "UDP",
        SdpProto::Tcp => "TCP",
        SdpProto::Tls => "TLS",
        SdpProto::Unknown => name,
    };
    (proto, canonical.to_owned())
}

/// Return the static RTP payload assignment from RFC 3551/RFC 1890 used by
/// the upstream parser.
pub fn static_rtpmap(pt: u8) -> Option<SdpRtpmap> {
    let (encoding, rate, params): (&str, u64, Option<&str>) = match pt {
        0 => ("PCMU", 8000, None),
        1 => ("1016", 8000, None),
        2 => ("G721", 8000, None),
        3 => ("GSM", 8000, None),
        4 => ("G723", 8000, None),
        5 => ("DVI4", 8000, None),
        6 => ("DVI4", 16000, None),
        7 => ("LPC", 8000, None),
        8 => ("PCMA", 8000, None),
        9 => ("G722", 8000, None),
        10 => ("L16", 44100, Some("2")),
        11 => ("L16", 44100, None),
        12 => ("QCELP", 8000, None),
        13 => ("CN", 8000, None),
        14 => ("MPA", 90000, None),
        15 => ("G728", 8000, None),
        16 => ("DVI4", 11025, None),
        17 => ("DVI4", 22050, None),
        18 => ("G729", 8000, None),
        19 => ("CN", 8000, None),
        25 => ("CelB", 90000, None),
        26 => ("JPEG", 90000, None),
        28 => ("nv", 90000, None),
        31 => ("H261", 90000, None),
        32 => ("MPV", 90000, None),
        33 => ("MP2T", 90000, None),
        34 => ("H263", 90000, None),
        _ => return None,
    };

    Some(SdpRtpmap {
        encoding: encoding.to_owned(),
        rate,
        params: params.map(str::to_owned),
        fmtp: None,
        predef: true,
        pt,
        any: false,
    })
}

fn split_attribute(text: &str, strict: bool) -> Option<(&str, Option<&str>)> {
    let end = text
        .bytes()
        .position(|byte| !is_token_byte(byte))
        .unwrap_or(text.len());
    if end == 0 {
        return None;
    }
    let name = &text[..end];
    let after = &text[end..];
    if after.is_empty() {
        return Some((name, None));
    }

    let first = after.chars().next()?;
    if strict && first != ':' {
        return None;
    }
    let first_len = first.len_utf8();
    // A colon is the attribute separator, not part of the value; any further
    // colons are valid byte-string data. In permissive mode, retain the
    // upstream scanner's canonicalization of malformed separators such as
    // "a=foo :value".
    let value = if first == ':' {
        &after[first_len..]
    } else {
        after[first_len..].trim_start_matches(':')
    };
    if value.is_empty() {
        Some((name, None))
    } else {
        Some((name, Some(value)))
    }
}

fn split_once_token_at_colon(text: &str) -> Option<(&str, &str)> {
    let end = text
        .bytes()
        .position(|byte| !is_token_byte(byte))
        .unwrap_or(text.len());
    if end == 0 {
        return None;
    }
    let name = &text[..end];
    let rest = &text[end..];
    if !rest.starts_with(':') {
        return None;
    }
    // The upstream token scanner consumes every consecutive colon after the
    // bandwidth modifier.
    let colon_count = rest.bytes().take_while(|byte| *byte == b':').count();
    Some((name, &rest[colon_count..]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyDelimiter {
    Colon,
    End,
    Other,
}

fn split_key_method(text: &str) -> Option<(&str, KeyDelimiter, &str)> {
    let end = text
        .bytes()
        .position(|byte| !is_token_byte(byte))
        .unwrap_or(text.len());
    if end == 0 {
        return None;
    }
    let method = &text[..end];
    let rest = &text[end..];
    if rest.is_empty() {
        return Some((method, KeyDelimiter::End, ""));
    }
    if let Some(material) = rest.strip_prefix(':') {
        // Only the first colon separates the key method from its material;
        // subsequent colons are valid key data.
        return Some((method, KeyDelimiter::Colon, material));
    }
    let delimiter_len = rest.chars().next()?.len_utf8();
    Some((
        method,
        KeyDelimiter::Other,
        rest[delimiter_len..].trim_start_matches(':'),
    ))
}

fn split_space_or_tab(text: &str) -> impl Iterator<Item = &str> {
    text.split([' ', '\t']).filter(|token| !token.is_empty())
}

fn token_until_ws(text: &str) -> Option<(&str, &str)> {
    let end = text
        .bytes()
        .position(|byte| byte == b' ' || byte == b'\t')
        .unwrap_or(text.len());
    if end == 0 {
        return None;
    }
    let token = &text[..end];
    let rest = text[end..].trim_start_matches([' ', '\t']);
    Some((token, rest))
}

fn parse_u64_prefix(text: &str, max: Option<u64>) -> Option<(u64, &str)> {
    // Upstream parse_ul()/parse_ull() skip leading and trailing SPACE/TAB
    // around every integer, even in strict mode.
    let text = text.trim_start_matches([' ', '\t']);
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let value = parse_u64_exact(&text[..digits])?;
    if max.is_some_and(|max| value >= max) {
        return None;
    }
    let rest = text[digits..].trim_start_matches([' ', '\t']);
    Some((value, rest))
}

fn parse_u64_exact(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn typed_time_fields(text: &str, strict: bool) -> Option<Vec<&str>> {
    if strict {
        if text.is_empty() || text.contains('\t') {
            return None;
        }
        let fields = text.split(' ').collect::<Vec<_>>();
        if fields.iter().any(|field| field.is_empty()) {
            return None;
        }
        Some(fields)
    } else {
        let fields = split_space_or_tab(text).collect::<Vec<_>>();
        if fields.is_empty() {
            None
        } else {
            Some(fields)
        }
    }
}

fn parse_typed_time(text: &str, strict: bool) -> Option<u64> {
    parse_unsigned_decimal_or_typed(text, strict, true)
}

fn parse_unsigned_decimal(text: &str, strict: bool) -> Option<u64> {
    if strict && text.starts_with('0') {
        return None;
    }
    parse_u64_exact(text)
}

fn parse_unsigned_decimal_or_typed(text: &str, strict: bool, allow_upper: bool) -> Option<u64> {
    if text.is_empty() {
        return None;
    }

    let split_at = text
        .bytes()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at(split_at);
    let mut value = parse_u64_exact(digits)?;
    if unit.is_empty() {
        return Some(value);
    }
    if unit.len() != 1 {
        return None;
    }
    let unit = unit.as_bytes()[0];
    let valid_unit = match unit {
        b'd' | b'h' | b'm' | b's' => true,
        b'D' | b'H' | b'M' | b'S' => allow_upper && !strict,
        _ => false,
    };
    if !valid_unit {
        return None;
    }

    let multiplier = match unit.to_ascii_lowercase() {
        b'd' => 24 * 60 * 60,
        b'h' => 60 * 60,
        b'm' => 60,
        b's' => 1,
        _ => unreachable!(),
    };
    value = value.checked_mul(multiplier)?;
    Some(value)
}

fn parse_signed_typed_time(text: &str) -> Option<i64> {
    let (negative, unsigned) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else {
        (false, text)
    };
    if unsigned.is_empty() {
        return None;
    }
    let split_at = unsigned
        .bytes()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(unsigned.len());
    let (digits, unit) = unsigned.split_at(split_at);
    let mut value = parse_u64_exact(digits)?;
    if !unit.is_empty() {
        if unit.len() != 1 {
            return None;
        }
        let multiplier = match unit.as_bytes()[0] {
            b'd' => 24 * 60 * 60,
            b'h' => 60 * 60,
            b'm' => 60,
            b's' => 1,
            _ => return None,
        };
        value = value.checked_mul(multiplier)?;
    }

    let signed = i64::try_from(value).ok()?;
    Some(if negative { -signed } else { signed })
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'!'
                | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}
