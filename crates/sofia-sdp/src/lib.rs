//! SDP parsing, generation, comparison, and matching.
//!
//! This crate is a safe Rust port of `libsofia-sip-ua/sdp` from
//! `freeswitch/sofia-sip` at upstream commit
//! `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`. It implements RFC 4566 session
//! descriptions with Sofia-compatible permissive parsing modes, static RTP
//! payload assignments, canonical CRLF output, and the comparison/matching
//! helpers used by the rest of the Sofia stack.

#![forbid(unsafe_code)]

mod ast;
mod error;
mod ops;
mod parser;
mod printer;

pub use ast::{
    SdpAddrType, SdpAttribute, SdpBandwidth, SdpBandwidthType, SdpConnection, SdpKey, SdpKeyMethod,
    SdpMedia, SdpMediaType, SdpMode, SdpNetType, SdpOrigin, SdpProto, SdpRepeat, SdpRtpmap,
    SdpSession, SdpTime, SdpZone, SdpZoneAdjustment, SDP_CURRENT_VERSION, SDP_MIME_TYPE,
};
pub use error::SdpError;
pub use ops::{
    sdp_attribute_append, sdp_attribute_by_mode, sdp_attribute_cmp, sdp_attribute_find,
    sdp_attribute_find2, sdp_attribute_mapped_find, sdp_attribute_mode, sdp_attribute_remove,
    sdp_attribute_replace, sdp_bandwidth_cmp, sdp_connection_cmp, sdp_key_cmp, sdp_list_cmp,
    sdp_media_cmp, sdp_media_connections, sdp_media_count, sdp_media_count_with, sdp_media_has_rtp,
    sdp_media_match, sdp_media_match_with, sdp_media_transport, sdp_media_type, sdp_media_uses_rtp,
    sdp_origin_cmp, sdp_repeat_cmp, sdp_rtpmap_cmp, sdp_rtpmap_find_matching, sdp_rtpmap_match,
    sdp_session_cmp, sdp_time_cmp, sdp_zone_cmp,
};
pub use parser::{parse_sdp, sdp_sanity_check, static_rtpmap, SdpParseFlags, SdpParser};
pub use printer::{print_sdp, SdpPrintFlags, SdpPrinter};
