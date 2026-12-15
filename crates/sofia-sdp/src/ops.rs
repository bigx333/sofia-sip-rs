//! Comparison, lookup, and matching helpers ported from upstream `sdp.c`.

use crate::ast::*;
use crate::parser::{media_proto_from_name, media_type_from_name, media_uses_rtp_proto};

fn cmp_ordering<T: Ord>(a: &T, b: &T) -> i32 {
    match a.cmp(b) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

fn cmp_str(a: &str, b: &str) -> i32 {
    cmp_ordering(&a, &b)
}

fn cmp_optional_str(a: Option<&str>, b: Option<&str>) -> i32 {
    cmp_str(a.unwrap_or(""), b.unwrap_or(""))
}

fn cmp_ascii_case(a: &str, b: &str) -> i32 {
    for (left, right) in a.bytes().zip(b.bytes()) {
        let left = left.to_ascii_lowercase();
        let right = right.to_ascii_lowercase();
        if left != right {
            return if left < right { -1 } else { 1 };
        }
    }
    cmp_ordering(&a.len(), &b.len())
}

fn cmp_optional_ascii_case(a: Option<&str>, b: Option<&str>) -> i32 {
    cmp_ascii_case(a.unwrap_or(""), b.unwrap_or(""))
}

fn cmp_option<T>(a: Option<&T>, b: Option<&T>, cmp: impl Fn(&T, &T) -> i32) -> i32 {
    match (a, b) {
        (None, None) => 0,
        (None, Some(_)) => -1,
        (Some(_), None) => 1,
        (Some(a), Some(b)) => cmp(a, b),
    }
}

fn cmp_slice<T>(a: &[T], b: &[T], cmp: impl Fn(&T, &T) -> i32) -> i32 {
    for (left, right) in a.iter().zip(b.iter()) {
        let result = cmp(left, right);
        if result != 0 {
            return result;
        }
    }
    cmp_ordering(&a.len(), &b.len())
}

fn cmp_str_slice(a: &[String], b: &[String]) -> i32 {
    cmp_slice(a, b, |left, right| cmp_str(left, right))
}

/// Compare two string lists element by element, as upstream `sdp_list_cmp`
/// does for its linked string-list representation.
pub fn sdp_list_cmp(a: &[String], b: &[String]) -> i32 {
    cmp_str_slice(a, b)
}

/// Compare two session descriptions in upstream field order.
pub fn sdp_session_cmp(a: &SdpSession, b: &SdpSession) -> i32 {
    for result in [
        cmp_ordering(&a.version, &b.version),
        cmp_option(a.origin.as_ref(), b.origin.as_ref(), sdp_origin_cmp),
        cmp_optional_str(a.subject.as_deref(), b.subject.as_deref()),
        cmp_optional_str(a.information.as_deref(), b.information.as_deref()),
        cmp_optional_str(a.uri.as_deref(), b.uri.as_deref()),
        cmp_str_slice(&a.emails, &b.emails),
        cmp_str_slice(&a.phones, &b.phones),
        cmp_option(
            a.connection.as_ref(),
            b.connection.as_ref(),
            sdp_connection_cmp,
        ),
        cmp_slice(&a.bandwidths, &b.bandwidths, sdp_bandwidth_cmp),
        cmp_slice(&a.times, &b.times, sdp_time_cmp),
        cmp_option(a.key.as_ref(), b.key.as_ref(), sdp_key_cmp),
        cmp_slice(&a.attributes, &b.attributes, sdp_attribute_cmp),
        cmp_slice(&a.media, &b.media, sdp_media_cmp),
    ] {
        if result != 0 {
            return result;
        }
    }
    0
}

/// Compare two origin fields.
pub fn sdp_origin_cmp(a: &SdpOrigin, b: &SdpOrigin) -> i32 {
    for result in [
        cmp_ordering(&a.version, &b.version),
        cmp_ordering(&a.id, &b.id),
        cmp_ascii_case(&a.username, &b.username),
        cmp_ascii_case(&a.address.address, &b.address.address),
    ] {
        if result != 0 {
            return result;
        }
    }
    0
}

/// Compare two connection fields.
pub fn sdp_connection_cmp(a: &SdpConnection, b: &SdpConnection) -> i32 {
    for result in [
        cmp_ordering(&a.net_type, &b.net_type),
        cmp_ordering(&a.addr_type, &b.addr_type),
        cmp_ordering(&a.ttl, &b.ttl),
        cmp_ordering(&a.groups, &b.groups),
        cmp_str(&a.address, &b.address),
    ] {
        if result != 0 {
            return result;
        }
    }
    0
}

/// Compare two bandwidth fields.
pub fn sdp_bandwidth_cmp(a: &SdpBandwidth, b: &SdpBandwidth) -> i32 {
    let result = cmp_ordering(&a.modifier, &b.modifier);
    if result != 0 {
        return result;
    }
    if a.modifier == SdpBandwidthType::Unknown {
        let result = cmp_str(&a.modifier_name, &b.modifier_name);
        if result != 0 {
            return result;
        }
    }
    cmp_ordering(&a.value, &b.value)
}

/// Compare two time fields.
pub fn sdp_time_cmp(a: &SdpTime, b: &SdpTime) -> i32 {
    for result in [
        cmp_ordering(&a.start, &b.start),
        cmp_ordering(&a.stop, &b.stop),
        cmp_option(a.zone.as_ref(), b.zone.as_ref(), sdp_zone_cmp),
        cmp_slice(&a.repeats, &b.repeats, sdp_repeat_cmp),
    ] {
        if result != 0 {
            return result;
        }
    }
    0
}

/// Compare two repeat fields.
pub fn sdp_repeat_cmp(a: &SdpRepeat, b: &SdpRepeat) -> i32 {
    for result in [
        cmp_ordering(&a.interval, &b.interval),
        cmp_ordering(&a.duration, &b.duration),
        cmp_ordering(&a.offsets, &b.offsets),
    ] {
        if result != 0 {
            return result;
        }
    }
    0
}

/// Compare two zone fields.
pub fn sdp_zone_cmp(a: &SdpZone, b: &SdpZone) -> i32 {
    cmp_slice(&a.adjustments, &b.adjustments, |left, right| {
        for result in [
            cmp_ordering(&left.at, &right.at),
            cmp_ordering(&left.offset, &right.offset),
        ] {
            if result != 0 {
                return result;
            }
        }
        0
    })
}

/// Compare two key fields.
pub fn sdp_key_cmp(a: &SdpKey, b: &SdpKey) -> i32 {
    let result = cmp_ordering(&a.method, &b.method);
    if result != 0 {
        return result;
    }
    if a.method == SdpKeyMethod::Unknown {
        let result = cmp_str(&a.method_name, &b.method_name);
        if result != 0 {
            return result;
        }
    }
    cmp_optional_str(a.material.as_deref(), b.material.as_deref())
}

/// Compare two attributes.
pub fn sdp_attribute_cmp(a: &SdpAttribute, b: &SdpAttribute) -> i32 {
    let result = cmp_str(&a.name, &b.name);
    if result != 0 {
        return result;
    }
    cmp_optional_str(a.value.as_deref(), b.value.as_deref())
}

/// Compare two RTP maps. Encoding comparison deliberately follows upstream
/// `sdp_rtpmap_cmp()` and is case-sensitive here; use [`sdp_rtpmap_match`]
/// for the case-insensitive codec matching operation.
pub fn sdp_rtpmap_cmp(a: &SdpRtpmap, b: &SdpRtpmap) -> i32 {
    for result in [
        cmp_ordering(&a.pt, &b.pt),
        cmp_str(&a.encoding, &b.encoding),
        cmp_ordering(&a.rate, &b.rate),
        cmp_optional_ascii_case(
            Some(a.params.as_deref().unwrap_or("1")),
            Some(b.params.as_deref().unwrap_or("1")),
        ),
        cmp_optional_ascii_case(a.fmtp.as_deref(), b.fmtp.as_deref()),
    ] {
        if result != 0 {
            return result;
        }
    }
    0
}

/// Compare two media descriptions.
pub fn sdp_media_cmp(a: &SdpMedia, b: &SdpMedia) -> i32 {
    let mut result = cmp_ordering(&a.media_type, &b.media_type);
    if result != 0 {
        return result;
    }
    if a.media_type == SdpMediaType::Unknown {
        result = cmp_str(&a.type_name, &b.type_name);
        if result != 0 {
            return result;
        }
    }

    result = cmp_ordering(&a.port, &b.port);
    if result != 0 {
        return result;
    }
    if a.port == 0 {
        // Upstream ignores transport and format details once media has been
        // rejected by a zero port.
        return 0;
    }

    for result in [
        cmp_ordering(&a.number_of_ports, &b.number_of_ports),
        cmp_ordering(&a.proto, &b.proto),
    ] {
        if result != 0 {
            return result;
        }
    }
    if a.proto == SdpProto::Unknown {
        result = cmp_str(&a.proto_name, &b.proto_name);
        if result != 0 {
            return result;
        }
    }

    for result in [
        cmp_ordering(&a.mode, &b.mode),
        cmp_slice(&a.rtpmaps, &b.rtpmaps, sdp_rtpmap_cmp),
        cmp_str_slice(&a.formats, &b.formats),
        cmp_optional_str(a.information.as_deref(), b.information.as_deref()),
        cmp_slice(&a.connections, &b.connections, sdp_connection_cmp),
        cmp_slice(&a.bandwidths, &b.bandwidths, sdp_bandwidth_cmp),
        cmp_option(a.key.as_ref(), b.key.as_ref(), sdp_key_cmp),
        cmp_slice(&a.attributes, &b.attributes, sdp_attribute_cmp),
    ] {
        if result != 0 {
            return result;
        }
    }
    0
}

/// Return the effective connection list for a media description: media-level
/// connections when present, otherwise the session-level connection.
pub fn sdp_media_connections<'a>(
    session: &'a SdpSession,
    media: &'a SdpMedia,
) -> &'a [SdpConnection] {
    if !media.connections.is_empty() {
        &media.connections
    } else {
        session.connection.as_slice()
    }
}

/// Find a named attribute using ASCII case-insensitive matching.
pub fn sdp_attribute_find<'a>(
    attributes: &'a [SdpAttribute],
    name: &str,
) -> Option<&'a SdpAttribute> {
    attributes
        .iter()
        .find(|attribute| attribute.name.eq_ignore_ascii_case(name))
}

/// Find a named attribute in a primary list and then a secondary list.
pub fn sdp_attribute_find2<'a>(
    first: &'a [SdpAttribute],
    second: &'a [SdpAttribute],
    name: &str,
) -> Option<&'a SdpAttribute> {
    sdp_attribute_find(first, name).or_else(|| sdp_attribute_find(second, name))
}

/// Get the first directionality mode represented in an attribute list.
pub fn sdp_attribute_mode(attributes: &[SdpAttribute], default: SdpMode) -> SdpMode {
    for attribute in attributes {
        if let Some(mode) = SdpMode::from_attribute_name(&attribute.name) {
            return mode;
        }
    }
    default
}

/// Convert a directionality mode into its corresponding flag attribute.
pub fn sdp_attribute_by_mode(mode: SdpMode) -> Option<SdpAttribute> {
    mode.as_attribute_name().map(SdpAttribute::flag)
}

/// Find a mapped attribute of form `name:pt value`.
///
/// Returns the attribute and the part of its value after the payload type
/// and separating whitespace.
pub fn sdp_attribute_mapped_find<'a>(
    attributes: &'a [SdpAttribute],
    name: &str,
    pt: i32,
) -> Option<(&'a SdpAttribute, &'a str)> {
    if !(0..=127).contains(&pt) {
        return None;
    }
    let pt_text = pt.to_string();

    for attribute in attributes
        .iter()
        .filter(|attribute| attribute.name.eq_ignore_ascii_case(name))
    {
        let Some(value) = attribute.value.as_deref() else {
            continue;
        };
        if !value.starts_with(&pt_text) {
            continue;
        }
        let after_pt = &value[pt_text.len()..];
        let whitespace = after_pt
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        if whitespace == 0 {
            continue;
        }
        let result = &after_pt[whitespace..];
        if !result.is_empty() {
            return Some((attribute, result));
        }
    }
    None
}

/// Append an attribute to an attribute list.
pub fn sdp_attribute_append(list: &mut Vec<SdpAttribute>, attribute: SdpAttribute) {
    list.push(attribute);
}

/// Replace the first same-named attribute, or append when no such attribute
/// exists. The first return value is `true` when an attribute was replaced;
/// the second is the replaced attribute.
pub fn sdp_attribute_replace(
    list: &mut Vec<SdpAttribute>,
    attribute: SdpAttribute,
) -> (bool, Option<SdpAttribute>) {
    if let Some(index) = list
        .iter()
        .position(|existing| existing.name.eq_ignore_ascii_case(&attribute.name))
    {
        (true, Some(std::mem::replace(&mut list[index], attribute)))
    } else {
        list.push(attribute);
        (false, None)
    }
}

/// Remove the first same-named attribute from a list.
pub fn sdp_attribute_remove(list: &mut Vec<SdpAttribute>, name: &str) -> Option<SdpAttribute> {
    let index = list
        .iter()
        .position(|attribute| attribute.name.eq_ignore_ascii_case(name))?;
    Some(list.remove(index))
}

/// Set a media type from its wire spelling, canonicalizing well-known names.
pub fn sdp_media_type(media: &mut SdpMedia, name: &str) {
    let (media_type, type_name) = media_type_from_name(name);
    media.media_type = media_type;
    media.type_name = type_name;
}

/// Set a media transport protocol from its wire spelling, canonicalizing
/// well-known names.
pub fn sdp_media_transport(media: &mut SdpMedia, name: &str) {
    let (proto, proto_name) = media_proto_from_name(name);
    media.proto = proto;
    media.proto_name = proto_name;
}

/// Return true if the media type and protocol match the query. `Any` on
/// either side is a wildcard, matching upstream `sdp_media_match()`.
pub fn sdp_media_match(
    media: &SdpMedia,
    media_type: SdpMediaType,
    type_name: Option<&str>,
    proto: SdpProto,
    proto_name: Option<&str>,
) -> bool {
    if media_type == SdpMediaType::Any || media.media_type == SdpMediaType::Any {
        return true;
    }

    let type_name = type_name.unwrap_or("");
    if media_type != media.media_type
        || (media_type == SdpMediaType::Unknown && !media.type_name.eq_ignore_ascii_case(type_name))
    {
        return false;
    }

    if proto == SdpProto::Any || media.proto == SdpProto::Any {
        return true;
    }

    let proto_name = proto_name.unwrap_or("");
    proto == media.proto
        && (proto != SdpProto::Unknown || media.proto_name.eq_ignore_ascii_case(proto_name))
}

/// Return true when two media descriptions have matching media types and
/// transport protocols.
pub fn sdp_media_match_with(a: &SdpMedia, b: &SdpMedia) -> bool {
    if a.media_type == SdpMediaType::Any || b.media_type == SdpMediaType::Any {
        return true;
    }
    if a.media_type != b.media_type
        || (a.media_type == SdpMediaType::Unknown
            && !a.type_name.eq_ignore_ascii_case(&b.type_name))
    {
        return false;
    }

    if a.proto == SdpProto::Any || b.proto == SdpProto::Any {
        return true;
    }
    a.proto == b.proto
        && (a.proto != SdpProto::Unknown || a.proto_name.eq_ignore_ascii_case(&b.proto_name))
}

/// Count media descriptions matching a media type/protocol query.
pub fn sdp_media_count(
    session: &SdpSession,
    media_type: SdpMediaType,
    type_name: Option<&str>,
    proto: SdpProto,
    proto_name: Option<&str>,
) -> usize {
    session
        .media
        .iter()
        .filter(|media| sdp_media_match(media, media_type, type_name, proto, proto_name))
        .count()
}

/// Count media descriptions with the same media type and protocol as
/// `reference`.
pub fn sdp_media_count_with(session: &SdpSession, reference: &SdpMedia) -> usize {
    session
        .media
        .iter()
        .filter(|media| sdp_media_match_with(media, reference))
        .count()
}

/// Return true if media uses one of the RTP transport protocols recognized
/// by upstream `sdp_media_has_rtp()`.
pub fn sdp_media_has_rtp(media: &SdpMedia) -> bool {
    media_uses_rtp_proto(media.proto)
}

/// Return true if media uses RTP, including an unknown transport name with
/// an `RTP/` prefix. This mirrors upstream `sdp_media_uses_rtp()`, including
/// its omission of [`SdpProto::ExtendedRtp`].
pub fn sdp_media_uses_rtp(media: &SdpMedia) -> bool {
    matches!(
        media.proto,
        SdpProto::Rtp | SdpProto::Srtp | SdpProto::ExtendedSrtp
    ) || (media.proto == SdpProto::Unknown
        && media
            .proto_name
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("RTP/")))
}

fn rtpmap_params_match(a: Option<&str>, b: Option<&str>) -> bool {
    a.unwrap_or("1").eq_ignore_ascii_case(b.unwrap_or("1"))
}

/// Check whether encoding name, clock rate, and encoding parameters match.
/// The payload type and fmtp contents are deliberately not compared,
/// matching upstream `sdp_rtpmap_match()`.
pub fn sdp_rtpmap_match(a: &SdpRtpmap, b: &SdpRtpmap) -> bool {
    a.rate == b.rate
        && a.encoding.eq_ignore_ascii_case(&b.encoding)
        && rtpmap_params_match(a.params.as_deref(), b.params.as_deref())
}

/// Search a list for the best matching RTP map, reproducing upstream
/// `sdp_rtpmap_find_matching()`. Parameterless candidates are retained as a
/// fallback while the search continues for the same payload type; the last
/// such fallback wins if no exact or more specific match ends the search.
pub fn sdp_rtpmap_find_matching<'a>(
    list: &'a [SdpRtpmap],
    rtpmap: &SdpRtpmap,
) -> Option<&'a SdpRtpmap> {
    let mut fallback = None;

    for candidate in list {
        if candidate.rate != rtpmap.rate
            || !candidate.encoding.eq_ignore_ascii_case(&rtpmap.encoding)
        {
            continue;
        }

        if candidate.params.is_none() && rtpmap.params.is_none() {
            fallback = Some(candidate);
            if candidate.pt != rtpmap.pt {
                continue;
            }
            return Some(candidate);
        }

        if rtpmap_params_match(candidate.params.as_deref(), rtpmap.params.as_deref()) {
            return fallback.or(Some(candidate));
        }
    }

    fallback
}
