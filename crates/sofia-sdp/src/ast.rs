//! Structured representation of an RFC 4566 session description.

use bitflags::bitflags;

/// MIME type used for SDP payloads.
pub const SDP_MIME_TYPE: &str = "application/sdp";

/// Version of SDP described by RFC 4566.
pub const SDP_CURRENT_VERSION: u64 = 0;

/// Network type in a connection (`c=`) or origin address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SdpNetType {
    /// Unknown or unclassified network type.
    #[default]
    Unknown,
    /// Internet (`IN`).
    Internet,
}

/// Address type in a connection (`c=`) or origin address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SdpAddrType {
    /// Unknown or unclassified address type.
    #[default]
    Unknown,
    /// IPv4 (`IP4`).
    Ip4,
    /// IPv6 (`IP6`).
    Ip6,
}

/// Bandwidth modifier in a `b=` line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SdpBandwidthType {
    /// Unknown or extension modifier. The original spelling is retained in
    /// [`SdpBandwidth::modifier_name`].
    #[default]
    Unknown,
    /// Conference total (`CT`).
    Ct,
    /// Application-specific maximum (`AS`).
    As,
    /// Transport-independent application-specific maximum (`TIAS`).
    Tias,
    /// RTCP sender bandwidth (`RS`, RFC 3556).
    Rs,
    /// RTCP receiver bandwidth (`RR`, RFC 3556).
    Rr,
}

/// Encryption-key distribution method in a `k=` line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SdpKeyMethod {
    /// Unknown or extension method. The original spelling is retained in
    /// [`SdpKey::method_name`].
    #[default]
    Unknown,
    /// Key is included untransformed (`clear:`).
    Clear,
    /// Key is encoded with base64 (`base64:`).
    Base64,
    /// URI used to obtain the key (`uri:`).
    Uri,
    /// No key is included; the user should be prompted (`prompt`).
    Prompt,
}

/// Media type in an `m=` line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SdpMediaType {
    /// Unknown media type. The original spelling is retained in
    /// [`SdpMedia::type_name`].
    #[default]
    Unknown = 0,
    /// Wildcard media type (`*`).
    Any,
    /// Audio media.
    Audio,
    /// Video media.
    Video,
    /// Application media.
    Application,
    /// Bulk data transfer.
    Data,
    /// Conference control.
    Control,
    /// Message sessions.
    Message,
    /// Image sessions, for example JPIP or T.38.
    Image,
    /// Redundancy.
    Red,
    /// Real-time text.
    Text,
}

/// Media transport protocol in an `m=` line.
///
/// The numeric discriminants mirror `sdp_proto_e` in the upstream C library.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum SdpProto {
    /// Unknown transport. The original spelling is retained in
    /// [`SdpMedia::proto_name`].
    #[default]
    Unknown = 0,
    /// TCP.
    Tcp = 6,
    /// Plain UDP.
    Udp = 17,
    /// `RTP/AVP`.
    Rtp = 256,
    /// `RTP/SAVP`.
    Srtp = 257,
    /// `udptl`.
    Udptl = 258,
    /// `TCP/MSRP`.
    Msrp = 259,
    /// `TCP/TLS/MSRP`.
    Msrps = 260,
    /// Extended SRTP profiles such as `RTP/SAVPF`.
    ExtendedSrtp = 261,
    /// Extended RTP profiles such as `RTP/AVPF`.
    ExtendedRtp = 262,
    /// TLS over TCP.
    Tls = 511,
    /// Wildcard transport (`*`).
    Any = 512,
}

bitflags! {
    /// Directionality mode negotiated by `sendonly`, `recvonly`,
    /// `sendrecv`, and `inactive` attributes.
    ///
    /// The bit values intentionally mirror the upstream `sdp_mode_t` type:
    /// send-receive is the union of the send-only and receive-only bits,
    /// while inactive is the empty set.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct SdpMode: u8 {
        /// Neither sending nor receiving.
        const INACTIVE = 0;
        /// Sending only.
        const SENDONLY = 0b01;
        /// Receiving only.
        const RECVONLY = 0b10;
        /// Sending and receiving.
        const SENDRECV = Self::SENDONLY.bits() | Self::RECVONLY.bits();
    }
}

impl SdpMode {
    /// Return the canonical SDP attribute name for this mode, if it is one
    /// of the four modes representable in SDP.
    pub fn as_attribute_name(self) -> Option<&'static str> {
        match self {
            Self::INACTIVE => Some("inactive"),
            Self::SENDONLY => Some("sendonly"),
            Self::RECVONLY => Some("recvonly"),
            Self::SENDRECV => Some("sendrecv"),
            _ => None,
        }
    }

    /// Parse a mode attribute name using ASCII-insensitive comparison.
    pub fn from_attribute_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("inactive") {
            Some(Self::INACTIVE)
        } else if name.eq_ignore_ascii_case("sendonly") {
            Some(Self::SENDONLY)
        } else if name.eq_ignore_ascii_case("recvonly") {
            Some(Self::RECVONLY)
        } else if name.eq_ignore_ascii_case("sendrecv") {
            Some(Self::SENDRECV)
        } else {
            None
        }
    }
}

/// Session description (`sdp_session_t` in upstream C).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SdpSession {
    /// SDP version. RFC 4566 defines version 0.
    pub version: u64,
    /// Owner/creator and session identifier (`o=`).
    pub origin: Option<SdpOrigin>,
    /// Session name (`s=`).
    pub subject: Option<String>,
    /// Session information (`i=`).
    pub information: Option<String>,
    /// URI of the description (`u=`).
    pub uri: Option<String>,
    /// Email contact entries (`e=`).
    pub emails: Vec<String>,
    /// Phone contact entries (`p=`).
    pub phones: Vec<String>,
    /// Session-level connection address (`c=`).
    ///
    /// RFC 4566 permits at most one session-level connection field. Media
    /// descriptions may each carry a list of connection fields instead.
    pub connection: Option<SdpConnection>,
    /// Session-level bandwidth fields (`b=`).
    pub bandwidths: Vec<SdpBandwidth>,
    /// Time descriptions (`t=`, including their `r=` and `z=` fields).
    pub times: Vec<SdpTime>,
    /// Session-level encryption key (`k=`).
    pub key: Option<SdpKey>,
    /// Session-level attributes (`a=`). The charset attribute is represented
    /// separately in [`Self::charset`], matching upstream behavior.
    pub attributes: Vec<SdpAttribute>,
    /// Character set declared by `a=charset`, if present.
    pub charset: Option<String>,
    /// Media descriptions (`m=` blocks).
    pub media: Vec<SdpMedia>,
}

/// Session origin (`o=`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpOrigin {
    /// Username of the originator.
    pub username: String,
    /// Session identifier.
    pub id: u64,
    /// Version of this session description.
    pub version: u64,
    /// Address of the originator.
    pub address: SdpConnection,
}

/// Connection address (`c=` or the address portion of `o=`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SdpConnection {
    /// Network type.
    pub net_type: SdpNetType,
    /// Address type.
    pub addr_type: SdpAddrType,
    /// Host, unicast address, multicast address, or opaque non-IP network
    /// address accepted with [`crate::SdpParseFlags::ANYNET`].
    pub address: String,
    /// Multicast time-to-live.
    pub ttl: u8,
    /// Whether this address was explicitly marked as multicast by a TTL
    /// component.
    pub multicast: bool,
    /// Number of contiguous multicast group addresses. This is normally 1.
    pub groups: u64,
}

/// Bandwidth field (`b=`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpBandwidth {
    /// Interpretation of the bandwidth value.
    pub modifier: SdpBandwidthType,
    /// Canonical or original modifier spelling.
    pub modifier_name: String,
    /// Bandwidth value. RFC 4566 expresses `CT` and `AS` in kilobits per
    /// second; `TIAS`, `RS`, and `RR` are in bits per second.
    pub value: u64,
}

/// Active time description (`t=`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SdpTime {
    /// Start time in seconds since 1900.
    pub start: u64,
    /// Stop time in seconds since 1900.
    pub stop: u64,
    /// Repetition information from following `r=` lines.
    pub repeats: Vec<SdpRepeat>,
    /// Time-zone adjustment information from a following `z=` line.
    pub zone: Option<SdpZone>,
}

/// Repetition information (`r=`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SdpRepeat {
    /// Time between activations, in seconds.
    pub interval: u64,
    /// Duration of each activation, in seconds.
    pub duration: u64,
    /// Offsets from the start time, in seconds.
    pub offsets: Vec<u64>,
}

/// Time-zone adjustment list (`z=`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SdpZone {
    /// Adjustment entries in wire order.
    pub adjustments: Vec<SdpZoneAdjustment>,
}

/// One time-zone adjustment entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SdpZoneAdjustment {
    /// Time at which the adjustment occurs, in seconds since 1900.
    pub at: u64,
    /// Offset from the base time, in seconds.
    pub offset: i64,
}

/// Encryption key field (`k=`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpKey {
    /// Mechanism used to obtain the key.
    pub method: SdpKeyMethod,
    /// Canonical or original method spelling.
    pub method_name: String,
    /// Key material or URI. `prompt` normally has no material.
    pub material: Option<String>,
}

/// Session or media attribute (`a=`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpAttribute {
    /// Attribute name.
    pub name: String,
    /// Attribute value without the separating colon, if present.
    pub value: Option<String>,
}

impl SdpAttribute {
    /// Construct a flag attribute without a value.
    pub fn flag(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: None,
        }
    }

    /// Construct an attribute with a value.
    pub fn valued(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: Some(value.into()),
        }
    }
}

/// Media announcement (`m=` block).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpMedia {
    /// Media type.
    pub media_type: SdpMediaType,
    /// Canonical or original media type spelling.
    pub type_name: String,
    /// Transport port.
    pub port: u64,
    /// Number of contiguous ports, or 0/1 when not explicitly given.
    pub number_of_ports: u64,
    /// Transport protocol.
    pub proto: SdpProto,
    /// Canonical or original transport protocol spelling.
    pub proto_name: String,
    /// Format list for non-RTP transports.
    pub formats: Vec<String>,
    /// RTP payload mappings. RTP payload numbers in the `m=` line are
    /// represented here rather than in [`Self::formats`].
    pub rtpmaps: Vec<SdpRtpmap>,
    /// Media information (`i=` inside the media block).
    pub information: Option<String>,
    /// Media-level connection addresses (`c=`).
    pub connections: Vec<SdpConnection>,
    /// Media-level bandwidth fields (`b=`).
    pub bandwidths: Vec<SdpBandwidth>,
    /// Media-level encryption key (`k=`).
    pub key: Option<SdpKey>,
    /// Media-level attributes. Mode attributes are represented by
    /// [`Self::mode`] unless parsing uses
    /// [`crate::SdpParseFlags::MODE_MANUAL`].
    pub attributes: Vec<SdpAttribute>,
    /// Whether the media was rejected by a zero port.
    pub rejected: bool,
    /// Media directionality mode.
    pub mode: SdpMode,
}

impl Default for SdpMedia {
    fn default() -> Self {
        Self {
            media_type: SdpMediaType::Unknown,
            type_name: String::new(),
            port: 0,
            number_of_ports: 0,
            proto: SdpProto::Unknown,
            proto_name: String::new(),
            formats: Vec::new(),
            rtpmaps: Vec::new(),
            information: None,
            connections: Vec::new(),
            bandwidths: Vec::new(),
            key: None,
            attributes: Vec::new(),
            rejected: false,
            mode: SdpMode::SENDRECV,
        }
    }
}

/// Mapping from an RTP payload type number to a codec.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SdpRtpmap {
    /// Codec encoding name.
    pub encoding: String,
    /// Clock rate in hertz.
    pub rate: u64,
    /// Optional encoding parameters, commonly the channel count.
    pub params: Option<String>,
    /// Contents of a corresponding `a=fmtp` attribute.
    pub fmtp: Option<String>,
    /// Whether this entry was generated from a static payload assignment
    /// rather than an explicit `a=rtpmap` line.
    pub predef: bool,
    /// RTP payload type number.
    pub pt: u8,
    /// Wildcard payload entry (`*`) accepted in configuration parsing mode.
    pub any: bool,
}

impl SdpRtpmap {
    /// Construct a non-predefined RTP mapping.
    pub fn new(pt: u8, encoding: impl Into<String>, rate: u64) -> Self {
        Self {
            encoding: encoding.into(),
            rate,
            params: None,
            fmtp: None,
            predef: false,
            pt,
            any: false,
        }
    }
}
