//! Configuration types for the SDP offer/answer engine.

/// Address-family selection used when a local connection address must be
/// chosen for generated SDP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SoaAddressFamily {
    /// Use either address family, preferring an address family already used
    /// by the session when one is present.
    #[default]
    Any,
    /// Use IPv4 only.
    Ip4Only,
    /// Use IPv6 only.
    Ip6Only,
    /// Prefer IPv4, but permit IPv6.
    Ip4Ip6,
    /// Prefer IPv6, but permit IPv4.
    Ip6Ip4,
}

/// Codec-selection policy for RTP media.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SoaRtpSelect {
    /// Select the best common codec. Auxiliary codecs (for example
    /// `telephone-event` or `CN`) are retained separately.
    #[default]
    Single,
    /// Select all non-auxiliary codecs common to both endpoints. Auxiliary
    /// codecs are retained separately.
    Common,
    /// Keep all locally offered codecs, including codecs not present in the
    /// remote description.
    All,
}

/// Codec ordering policy for RTP media.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SoaRtpSort {
    /// Use local preference except when the remote end is receive-only, in
    /// which case remote preference is used. This mirrors upstream Sofia.
    #[default]
    Default,
    /// Order codecs by local preference.
    Local,
    /// Order codecs by remote preference.
    Remote,
}

/// SRTP policy knobs carried by the Sofia offer/answer configuration.
///
/// The static upstream engine stores these values for its caller but does
/// not itself transform RTP media lines; the same separation is retained in
/// this Rust port.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SoaSrtpConfig {
    /// Whether SRTP is enabled by the application.
    pub enable: bool,
    /// Whether SRTP confidentiality is required by the application.
    pub confidentiality: bool,
    /// Whether SRTP integrity protection is required by the application.
    pub integrity: bool,
}

/// Static offer/answer engine configuration.
///
/// `user_sdp` and `caps_sdp` are convenient textual templates applied by
/// [`crate::SoaSession::new`]. They can subsequently be replaced with
/// [`crate::SoaSession::set_user_sdp`] and
/// [`crate::SoaSession::set_capability_sdp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoaConfig {
    /// Application-selected local address. This may be a single IP address
    /// or a comma/space-separated preference list.
    pub local_address: Option<String>,
    /// Initial user SDP template.
    pub user_sdp: Option<String>,
    /// Initial capability SDP template. If absent, the initial user SDP is
    /// also used as the capability template, matching upstream parameter
    /// handling.
    pub caps_sdp: Option<String>,
    /// Local hold specification: `*` holds all media, `#` makes all media
    /// inactive, and a media name such as `audio` holds only that media.
    /// `audio=inactive` selects the inactive form for that media.
    pub hold: Option<String>,
    /// Address-family preference for generated connection lines.
    pub af: SoaAddressFamily,
    /// Application SRTP policy.
    pub srtp: SoaSrtpConfig,
    /// Whether user media lines have significant ordering across re-offers.
    pub ordered_user: bool,
    /// Whether previously rejected media slots can be reused by ordered
    /// user media.
    pub reuse_rejected: bool,
    /// Whether negotiated codec lists are filtered using
    /// [`Self::rtp_select`]. This switch is a small Rust API convenience;
    /// upstream always applies the selection policy. The default is `true`,
    /// which preserves upstream behavior.
    pub select_codecs: bool,
    /// Codec-selection policy.
    pub rtp_select: SoaRtpSelect,
    /// Codec-ordering policy.
    pub rtp_sort: SoaRtpSort,
    /// Whether media without a common RTP codec may still be accepted.
    pub rtp_mismatch: bool,
    /// Auxiliary audio codec names, commonly `"cn telephone-event"`.
    /// Matching is case-insensitive and uses codec-name boundaries.
    pub tag_audio_aux: Option<String>,
}

impl Default for SoaConfig {
    fn default() -> Self {
        Self {
            local_address: None,
            user_sdp: None,
            caps_sdp: None,
            hold: None,
            af: SoaAddressFamily::Any,
            srtp: SoaSrtpConfig::default(),
            ordered_user: false,
            reuse_rejected: false,
            select_codecs: true,
            rtp_select: SoaRtpSelect::Single,
            rtp_sort: SoaRtpSort::Default,
            rtp_mismatch: false,
            tag_audio_aux: None,
        }
    }
}

impl SoaConfig {
    /// Configuration equivalent to upstream Sofia's defaults.
    pub fn upstream() -> Self {
        Self::default()
    }
}
