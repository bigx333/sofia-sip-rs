//! Canonical SDP printer, ported from upstream `sdp_print.c`.

use std::fmt;

use bitflags::bitflags;

use crate::ast::*;
use crate::error::SdpError;
use crate::ops::sdp_attribute_mode;

bitflags! {
    /// Flags controlling SDP printing.
    ///
    /// The bits shared with upstream use the same numeric values. Upstream
    /// did not define `sdp_f_canonical` at the baseline commit; this Rust
    /// port exposes it as an explicit compatibility bit for callers that want
    /// to state the canonical-output requirement in their type-level flags.
    /// Output is deterministic and canonical either way.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SdpPrintFlags: u32 {
        /// Emit mandatory zero time fields even when absent.
        const STRICT = 1;
        /// Parser compatibility bit: accept any network type.
        const ANYNET = 2;
        /// Compatibility bit for upstream output-buffer reallocation. Rust
        /// strings grow automatically, so this is a no-op.
        const REALLOC = 4;
        /// Include predefined/static RTP maps in `a=rtpmap` lines.
        const ALL_RTPMAPS = 8;
        /// Preserve an existing output prefix in
        /// [`SdpPrinter::print_into`]. Without this flag the destination is
        /// cleared first.
        const PRINT_PREFIX = 16;
        /// Parser compatibility bit for 0.0.0.0 mode handling.
        const MODE_0000 = 32;
        /// Parser compatibility bit disabling sanity checks.
        const INSANE = 64;
        /// Parser compatibility bit allowing missing connections.
        const C_MISSING = 128;
        /// Parser compatibility bit for configuration files.
        const CONFIG = 256;
        /// Do not synthesize directionality mode attributes and do not remove
        /// mode attributes already present in attribute lists.
        const MODE_MANUAL = 512;
        /// Always emit media-level directionality attributes, even when they
        /// match the session-level mode.
        const MODE_ALWAYS = 1024;
        /// Request canonical output. This is a Rust extension because the
        /// upstream baseline has no `sdp_f_canonical` constant.
        const CANONICAL = 2048;
    }
}

/// Stateful convenience wrapper around the canonical SDP renderer.
#[derive(Debug, Clone, Default)]
pub struct SdpPrinter {
    flags: SdpPrintFlags,
    message: String,
    error: Option<SdpError>,
}

impl SdpPrinter {
    /// Construct a printer using the supplied flags.
    pub fn new(flags: SdpPrintFlags) -> Self {
        Self {
            flags,
            message: String::new(),
            error: None,
        }
    }

    /// Print a session into this printer's internal buffer.
    pub fn print(&mut self, session: &SdpSession) -> Result<&str, SdpError> {
        match render_sdp(session, self.flags) {
            Ok(message) => {
                self.message = message;
                self.error = None;
                Ok(&self.message)
            }
            Err(error) => {
                self.message.clear();
                self.error = Some(error.clone());
                Err(error)
            }
        }
    }

    /// Render a session without constructing a stateful printer.
    pub fn render(session: &SdpSession, flags: SdpPrintFlags) -> Result<String, SdpError> {
        render_sdp(session, flags)
    }

    /// Render into a caller-provided string. With
    /// [`SdpPrintFlags::PRINT_PREFIX`], existing contents are treated as a
    /// prefix; otherwise the destination is cleared first.
    pub fn print_into(
        &self,
        session: &SdpSession,
        destination: &mut String,
    ) -> Result<(), SdpError> {
        let rendered = render_sdp(session, self.flags)?;
        if !self.flags.contains(SdpPrintFlags::PRINT_PREFIX) {
            destination.clear();
        }
        destination.push_str(&rendered);
        Ok(())
    }

    /// Borrow the last successfully rendered message.
    pub fn message(&self) -> Option<&str> {
        if self.error.is_none() && !self.message.is_empty() {
            Some(&self.message)
        } else {
            None
        }
    }

    /// Size in bytes of the last successfully rendered message.
    pub fn message_size(&self) -> usize {
        self.message().map_or(0, str::len)
    }

    /// Last printing error, if any.
    pub fn printing_error(&self) -> Option<&SdpError> {
        self.error.as_ref()
    }

    /// Flags used by this printer.
    pub fn flags(&self) -> SdpPrintFlags {
        self.flags
    }
}

/// Print a session description using the supplied flags.
pub fn print_sdp(session: &SdpSession, flags: SdpPrintFlags) -> Result<String, SdpError> {
    render_sdp(session, flags)
}

impl fmt::Display for SdpSession {
    /// Format the session using canonical CRLF-terminated SDP syntax.
    ///
    /// `Display` cannot report semantic validation errors separately from
    /// formatter failures. Use [`print_sdp`] or [`SdpPrinter`] when handling
    /// manually constructed sessions that may be malformed.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let output = render_sdp(self, SdpPrintFlags::CANONICAL).unwrap_or_default();
        formatter.write_str(&output)
    }
}

fn render_sdp(session: &SdpSession, flags: SdpPrintFlags) -> Result<String, SdpError> {
    let mut output = String::new();
    push_line(&mut output, format_args!("v={}", session.version));

    if let Some(origin) = session.origin.as_ref() {
        render_origin(&mut output, origin)?;
    }
    if let Some(subject) = session.subject.as_ref() {
        push_line(&mut output, format_args!("s={subject}"));
    }
    if let Some(information) = session.information.as_ref() {
        push_line(&mut output, format_args!("i={information}"));
    }
    if let Some(uri) = session.uri.as_ref() {
        push_line(&mut output, format_args!("u={uri}"));
    }
    for email in &session.emails {
        push_line(&mut output, format_args!("e={email}"));
    }
    for phone in &session.phones {
        push_line(&mut output, format_args!("p={phone}"));
    }
    if let Some(connection) = session.connection.as_ref() {
        output.push_str("c=");
        render_connection(&mut output, connection)?;
    }
    render_bandwidths(&mut output, &session.bandwidths);

    if session.times.is_empty() {
        if flags.contains(SdpPrintFlags::STRICT) {
            push_line(&mut output, format_args!("t=0 0"));
        }
    } else {
        for time in &session.times {
            push_line(&mut output, format_args!("t={} {}", time.start, time.stop));
            for repeat in &time.repeats {
                render_repeat(&mut output, repeat);
            }
            if let Some(zone) = time.zone.as_ref() {
                render_zone(&mut output, zone);
            }
        }
    }

    if let Some(key) = session.key.as_ref() {
        render_key(&mut output, key);
    }
    if let Some(charset) = session.charset.as_ref() {
        push_line(&mut output, format_args!("a=charset:{charset}"));
    }
    render_attributes(&mut output, &session.attributes, true);

    let session_mode = if flags.contains(SdpPrintFlags::MODE_MANUAL) {
        SdpMode::SENDRECV
    } else {
        sdp_attribute_mode(&session.attributes, SdpMode::SENDRECV)
    };
    for media in &session.media {
        render_media(&mut output, media, session_mode, flags)?;
    }

    Ok(output)
}

fn push_line(output: &mut String, arguments: fmt::Arguments<'_>) {
    output.write_fmt_arguments(arguments);
    output.push_str("\r\n");
}

trait WriteFmtArguments {
    fn write_fmt_arguments(&mut self, arguments: fmt::Arguments<'_>);
}

impl WriteFmtArguments for String {
    fn write_fmt_arguments(&mut self, arguments: fmt::Arguments<'_>) {
        use std::fmt::Write as _;
        self.write_fmt(arguments)
            .expect("writing formatted output to a String cannot fail");
    }
}

fn render_origin(output: &mut String, origin: &SdpOrigin) -> Result<(), SdpError> {
    if origin.address.address.is_empty() || origin.address.ttl != 0 || origin.address.groups > 1 {
        return Err(SdpError::print("o= address malformed"));
    }
    output.write_fmt_arguments(format_args!(
        "o={} {} {} ",
        origin.username, origin.id, origin.version
    ));
    render_connection(output, &origin.address)
}

fn render_connection(output: &mut String, connection: &SdpConnection) -> Result<(), SdpError> {
    if connection.address.is_empty() {
        return Err(SdpError::print("missing address"));
    }

    match connection.addr_type {
        SdpAddrType::Ip4 => {
            output.push_str("IN IP4 ");
        }
        SdpAddrType::Ip6 => {
            output.push_str("IN IP6 ");
        }
        SdpAddrType::Unknown => {
            if connection.net_type == SdpNetType::Internet {
                output.push_str("IN ");
            }
        }
    }

    output.push_str(&connection.address);
    if connection.addr_type == SdpAddrType::Ip6 {
        if connection.multicast || connection.groups > 1 {
            output.write_fmt_arguments(format_args!("/{}", connection.groups));
        }
    } else if connection.multicast || connection.ttl != 0 {
        output.write_fmt_arguments(format_args!("/{}", connection.ttl));
        if connection.groups > 1 {
            output.write_fmt_arguments(format_args!("/{}", connection.groups));
        }
    }
    output.push_str("\r\n");
    Ok(())
}

fn render_bandwidths(output: &mut String, bandwidths: &[SdpBandwidth]) {
    for bandwidth in bandwidths {
        let name = match bandwidth.modifier {
            SdpBandwidthType::Ct => "CT",
            SdpBandwidthType::As => "AS",
            SdpBandwidthType::Tias => "TIAS",
            SdpBandwidthType::Rs => "RS",
            SdpBandwidthType::Rr => "RR",
            SdpBandwidthType::Unknown => bandwidth.modifier_name.as_str(),
        };
        push_line(output, format_args!("b={name}:{}", bandwidth.value));
    }
}

fn render_repeat(output: &mut String, repeat: &SdpRepeat) {
    output.push_str("r=");
    push_typed_time(output, repeat.interval);
    output.push(' ');
    push_typed_time(output, repeat.duration);
    for offset in &repeat.offsets {
        output.push(' ');
        push_typed_time(output, *offset);
    }
    output.push_str("\r\n");
}

fn render_zone(output: &mut String, zone: &SdpZone) {
    output.push('z');
    output.push('=');
    for (index, adjustment) in zone.adjustments.iter().enumerate() {
        if index > 0 {
            output.push(' ');
        }
        output.write_fmt_arguments(format_args!("{} ", adjustment.at));
        if adjustment.offset < 0 {
            output.push('-');
            push_typed_time(output, adjustment.offset.unsigned_abs());
        } else {
            push_typed_time(output, adjustment.offset as u64);
        }
    }
    output.push_str("\r\n");
}

fn push_typed_time(output: &mut String, time: u64) {
    if !time.is_multiple_of(60) || time == 0 {
        output.write_fmt_arguments(format_args!("{time}"));
        return;
    }

    let minutes = time / 60;
    if !minutes.is_multiple_of(60) {
        output.write_fmt_arguments(format_args!("{minutes}m"));
        return;
    }

    let hours = minutes / 60;
    if !hours.is_multiple_of(24) {
        output.write_fmt_arguments(format_args!("{hours}h"));
        return;
    }

    output.write_fmt_arguments(format_args!("{}d", hours / 24));
}

fn render_key(output: &mut String, key: &SdpKey) {
    let method = match key.method {
        SdpKeyMethod::Clear => "clear",
        SdpKeyMethod::Base64 => "base64",
        SdpKeyMethod::Uri => "uri",
        SdpKeyMethod::Prompt => "prompt",
        SdpKeyMethod::Unknown => key.method_name.as_str(),
    };
    output.push_str("k=");
    output.push_str(method);
    if let Some(material) = key.material.as_ref() {
        output.push(':');
        output.push_str(material);
    }
    output.push_str("\r\n");
}

fn render_attributes(output: &mut String, attributes: &[SdpAttribute], include_modes: bool) {
    for attribute in attributes {
        if !include_modes && SdpMode::from_attribute_name(&attribute.name).is_some() {
            continue;
        }
        output.push_str("a=");
        output.push_str(&attribute.name);
        if let Some(value) = attribute.value.as_ref() {
            output.push(':');
            output.push_str(value);
        }
        output.push_str("\r\n");
    }
}

fn render_media(
    output: &mut String,
    media: &SdpMedia,
    session_mode: SdpMode,
    flags: SdpPrintFlags,
) -> Result<(), SdpError> {
    let media_name = match media.media_type {
        SdpMediaType::Audio => "audio",
        SdpMediaType::Video => "video",
        SdpMediaType::Application => "application",
        SdpMediaType::Data => "data",
        SdpMediaType::Control => "control",
        SdpMediaType::Message => "message",
        SdpMediaType::Image => "image",
        SdpMediaType::Text => "text",
        _ => media.type_name.as_str(),
    };

    let proto_name = match media.proto {
        SdpProto::Tcp => "tcp",
        SdpProto::Udp => "udp",
        SdpProto::Rtp => "RTP/AVP",
        SdpProto::Srtp if media.proto_name.eq_ignore_ascii_case("UDP/TLS/RTP/SAVP") => {
            "UDP/TLS/RTP/SAVP"
        }
        SdpProto::Srtp => "RTP/SAVP",
        SdpProto::Udptl => "udptl",
        SdpProto::Msrp => "TCP/MSRP",
        SdpProto::Msrps => "TCP/TLS/MSRP",
        SdpProto::Tls => "tls",
        _ => media.proto_name.as_str(),
    };

    output.write_fmt_arguments(format_args!("m={media_name} {}", media.port));
    if media.number_of_ports > 1 {
        output.write_fmt_arguments(format_args!("/{}", media.number_of_ports));
    }
    output.write_fmt_arguments(format_args!(" {proto_name}"));

    if !media.rtpmaps.is_empty() {
        for rtpmap in &media.rtpmaps {
            if rtpmap.any {
                output.push_str(" *");
            } else {
                output.write_fmt_arguments(format_args!(" {}", rtpmap.pt));
            }
        }
    } else if !media.formats.is_empty() {
        for format in &media.formats {
            output.push(' ');
            output.push_str(format);
        }
    } else if media.media_type == SdpMediaType::Image {
        output.push_str(" t38");
    } else {
        output.push_str(" 19");
    }
    output.push_str("\r\n");

    if let Some(information) = media.information.as_ref() {
        push_line(output, format_args!("i={information}"));
    }
    for connection in &media.connections {
        output.push_str("c=");
        render_connection(output, connection)?;
    }
    render_bandwidths(output, &media.bandwidths);
    if let Some(key) = media.key.as_ref() {
        render_key(output, key);
    }

    for rtpmap in &media.rtpmaps {
        if !rtpmap.encoding.is_empty()
            && (!rtpmap.predef || flags.contains(SdpPrintFlags::ALL_RTPMAPS))
        {
            output.write_fmt_arguments(format_args!(
                "a=rtpmap:{} {}/{}",
                rtpmap.pt, rtpmap.encoding, rtpmap.rate
            ));
            if let Some(params) = rtpmap.params.as_ref() {
                output.push('/');
                output.push_str(params);
            }
            output.push_str("\r\n");
        }
        if let Some(fmtp) = rtpmap.fmtp.as_ref() {
            push_line(output, format_args!("a=fmtp:{} {}", rtpmap.pt, fmtp));
        }
    }

    if !flags.contains(SdpPrintFlags::MODE_MANUAL)
        && !media.rejected
        && (media.mode != session_mode || flags.contains(SdpPrintFlags::MODE_ALWAYS))
    {
        if let Some(mode) = media.mode.as_attribute_name() {
            push_line(output, format_args!("a={mode}"));
        }
    }

    render_attributes(
        output,
        &media.attributes,
        flags.contains(SdpPrintFlags::MODE_MANUAL),
    );
    Ok(())
}
