//! Feature and capability metadata for the Rust port of Sofia SIP.
//!
//! This crate is the Rust counterpart of upstream
//! `libsofia-sip-ua/features/features.c` and
//! `libsofia-sip-ua/features/sofia-sip/sofia_features.h.in` at commit
//! [`UPSTREAM_COMMIT`]. It exposes the package version, the upstream baseline,
//! and the compile-time capabilities selected through Cargo features.
//!
//! # Cargo features
//!
//! The `ipv6`, `tls`, `stun`, `http`, `nth`, `ws`, and `wss` features are
//! enabled by default. The `dtls`, `sctp`, `tls_sctp`, `sigcomp`, `turn`,
//! `upnp`, and `smime` features are available but disabled by default, matching
//! the upstream feature module's unsupported or unconfigured capabilities.
//!
//! Upstream did not export `sofia_sip_has_*` variables for the HTTP, NTH, or
//! WebSocket capabilities. They are included here because the upstream
//! configure script and transport layer have those capabilities, and because
//! the Rust port makes every compile-time capability explicit as a Cargo
//! feature.

#![forbid(unsafe_code)]

use core::fmt;

/// Current Sofia SIP package name.
pub const SOFIA_SIP_NAME: &str = "sofia-sip";

/// Sofia SIP version at the upstream baseline commit.
pub const SOFIA_SIP_VERSION: &str = "1.13.20";

/// Current Sofia SIP package name and version.
pub const SOFIA_SIP_NAME_VERSION: &str = "sofia-sip-1.13.20";

/// Upstream `freeswitch/sofia-sip` commit used as the porting baseline.
pub const UPSTREAM_COMMIT: &str = "22a2c2a3cb7221324ac9faa91bbd885bdb86495c";

/// Number of capability flags tracked by this crate.
pub const FEATURE_COUNT: usize = 14;

const IPV6_DESCRIPTION: &str = "IPv6";
const TLS_DESCRIPTION: &str = "rustls";
const DTLS_DESCRIPTION: &str = "DTLS";
const SCTP_DESCRIPTION: &str = "SCTP";
const TLS_SCTP_DESCRIPTION: &str = "TLS over SCTP";
const SIGCOMP_DESCRIPTION: &str = "SigComp";
const STUN_DESCRIPTION: &str = "sofia-sip-stun";
const TURN_DESCRIPTION: &str = "TURN";
const UPNP_DESCRIPTION: &str = "UPnP";
const SMIME_DESCRIPTION: &str = "S/MIME";
const NTH_DESCRIPTION: &str = "sofia-sip-nth";
const HTTP_DESCRIPTION: &str = "sofia-sip-http";
const WS_DESCRIPTION: &str = "WebSocket";
const WSS_DESCRIPTION: &str = "secure WebSocket";

macro_rules! feature_metadata {
    ($feature:literal, $sofia_const:ident, $enabled_const:ident, $sofia_fn:ident, $enabled_fn:ident, $description:expr) => {
        #[doc = "Implementation details exposed when this Cargo feature is enabled."]
        pub const $sofia_const: Option<&'static str> = if cfg!(feature = $feature) {
            Some($description)
        } else {
            None
        };

        #[doc = "Whether this Cargo feature is enabled."]
        pub const $enabled_const: bool = cfg!(feature = $feature);

        #[doc = "Returns implementation details, or `None` when this Cargo feature is disabled."]
        #[must_use]
        pub const fn $sofia_fn() -> Option<&'static str> {
            $sofia_const
        }

        #[doc = "Returns whether this Cargo feature is enabled."]
        #[must_use]
        pub const fn $enabled_fn() -> bool {
            $enabled_const
        }
    };
}

feature_metadata!(
    "ipv6",
    SOFIA_SIP_HAS_IPV6,
    HAS_IPV6,
    sofia_sip_has_ipv6,
    has_ipv6,
    IPV6_DESCRIPTION
);
feature_metadata!(
    "tls",
    SOFIA_SIP_HAS_TLS,
    HAS_TLS,
    sofia_sip_has_tls,
    has_tls,
    TLS_DESCRIPTION
);
feature_metadata!(
    "dtls",
    SOFIA_SIP_HAS_DTLS,
    HAS_DTLS,
    sofia_sip_has_dtls,
    has_dtls,
    DTLS_DESCRIPTION
);
feature_metadata!(
    "sctp",
    SOFIA_SIP_HAS_SCTP,
    HAS_SCTP,
    sofia_sip_has_sctp,
    has_sctp,
    SCTP_DESCRIPTION
);
feature_metadata!(
    "tls_sctp",
    SOFIA_SIP_HAS_TLS_SCTP,
    HAS_TLS_SCTP,
    sofia_sip_has_tls_sctp,
    has_tls_sctp,
    TLS_SCTP_DESCRIPTION
);
feature_metadata!(
    "sigcomp",
    SOFIA_SIP_HAS_SIGCOMP,
    HAS_SIGCOMP,
    sofia_sip_has_sigcomp,
    has_sigcomp,
    SIGCOMP_DESCRIPTION
);
feature_metadata!(
    "stun",
    SOFIA_SIP_HAS_STUN,
    HAS_STUN,
    sofia_sip_has_stun,
    has_stun,
    STUN_DESCRIPTION
);
feature_metadata!(
    "turn",
    SOFIA_SIP_HAS_TURN,
    HAS_TURN,
    sofia_sip_has_turn,
    has_turn,
    TURN_DESCRIPTION
);
feature_metadata!(
    "upnp",
    SOFIA_SIP_HAS_UPNP,
    HAS_UPNP,
    sofia_sip_has_upnp,
    has_upnp,
    UPNP_DESCRIPTION
);
feature_metadata!(
    "smime",
    SOFIA_SIP_HAS_SMIME,
    HAS_SMIME,
    sofia_sip_has_smime,
    has_smime,
    SMIME_DESCRIPTION
);
feature_metadata!(
    "nth",
    SOFIA_SIP_HAS_NTH,
    HAS_NTH,
    sofia_sip_has_nth,
    has_nth,
    NTH_DESCRIPTION
);
feature_metadata!(
    "http",
    SOFIA_SIP_HAS_HTTP,
    HAS_HTTP,
    sofia_sip_has_http,
    has_http,
    HTTP_DESCRIPTION
);
feature_metadata!(
    "ws",
    SOFIA_SIP_HAS_WS,
    HAS_WS,
    sofia_sip_has_ws,
    has_ws,
    WS_DESCRIPTION
);
feature_metadata!(
    "wss",
    SOFIA_SIP_HAS_WSS,
    HAS_WSS,
    sofia_sip_has_wss,
    has_wss,
    WSS_DESCRIPTION
);

/// A capability tracked by Sofia SIP feature metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feature {
    /// IPv6 transport support.
    Ipv6,
    /// TLS transport support.
    Tls,
    /// Datagram TLS transport support.
    Dtls,
    /// SCTP transport support.
    Sctp,
    /// TLS over SCTP transport support.
    TlsSctp,
    /// SigComp signaling compression support.
    Sigcomp,
    /// STUN NAT traversal support.
    Stun,
    /// TURN NAT traversal support.
    Turn,
    /// UPnP NAT traversal support.
    Upnp,
    /// S/MIME message security support.
    Smime,
    /// HTTP transaction handling support.
    Nth,
    /// HTTP message parser support.
    Http,
    /// WebSocket transport support.
    Ws,
    /// Secure WebSocket transport support.
    Wss,
}

impl Feature {
    /// All tracked capabilities in stable, canonical order.
    pub const ALL: [Self; FEATURE_COUNT] = [
        Self::Ipv6,
        Self::Tls,
        Self::Dtls,
        Self::Sctp,
        Self::TlsSctp,
        Self::Sigcomp,
        Self::Stun,
        Self::Turn,
        Self::Upnp,
        Self::Smime,
        Self::Nth,
        Self::Http,
        Self::Ws,
        Self::Wss,
    ];

    /// Returns the Cargo feature flag name for this capability.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ipv6 => "ipv6",
            Self::Tls => "tls",
            Self::Dtls => "dtls",
            Self::Sctp => "sctp",
            Self::TlsSctp => "tls_sctp",
            Self::Sigcomp => "sigcomp",
            Self::Stun => "stun",
            Self::Turn => "turn",
            Self::Upnp => "upnp",
            Self::Smime => "smime",
            Self::Nth => "nth",
            Self::Http => "http",
            Self::Ws => "ws",
            Self::Wss => "wss",
        }
    }

    /// Returns a human-readable implementation description.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Ipv6 => IPV6_DESCRIPTION,
            Self::Tls => TLS_DESCRIPTION,
            Self::Dtls => DTLS_DESCRIPTION,
            Self::Sctp => SCTP_DESCRIPTION,
            Self::TlsSctp => TLS_SCTP_DESCRIPTION,
            Self::Sigcomp => SIGCOMP_DESCRIPTION,
            Self::Stun => STUN_DESCRIPTION,
            Self::Turn => TURN_DESCRIPTION,
            Self::Upnp => UPNP_DESCRIPTION,
            Self::Smime => SMIME_DESCRIPTION,
            Self::Nth => NTH_DESCRIPTION,
            Self::Http => HTTP_DESCRIPTION,
            Self::Ws => WS_DESCRIPTION,
            Self::Wss => WSS_DESCRIPTION,
        }
    }

    /// Returns implementation details when this capability is enabled.
    #[must_use]
    pub const fn implementation(self) -> Option<&'static str> {
        match self {
            Self::Ipv6 => SOFIA_SIP_HAS_IPV6,
            Self::Tls => SOFIA_SIP_HAS_TLS,
            Self::Dtls => SOFIA_SIP_HAS_DTLS,
            Self::Sctp => SOFIA_SIP_HAS_SCTP,
            Self::TlsSctp => SOFIA_SIP_HAS_TLS_SCTP,
            Self::Sigcomp => SOFIA_SIP_HAS_SIGCOMP,
            Self::Stun => SOFIA_SIP_HAS_STUN,
            Self::Turn => SOFIA_SIP_HAS_TURN,
            Self::Upnp => SOFIA_SIP_HAS_UPNP,
            Self::Smime => SOFIA_SIP_HAS_SMIME,
            Self::Nth => SOFIA_SIP_HAS_NTH,
            Self::Http => SOFIA_SIP_HAS_HTTP,
            Self::Ws => SOFIA_SIP_HAS_WS,
            Self::Wss => SOFIA_SIP_HAS_WSS,
        }
    }

    /// Returns whether this capability is enabled in the current build.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.implementation().is_some()
    }
}

/// Runtime snapshot of compile-time Sofia SIP capabilities.
///
/// ```
/// let features = sofia_features::Features::current();
/// assert_eq!(features.ipv6, sofia_features::has_ipv6());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Features {
    /// IPv6 transport support.
    pub ipv6: bool,
    /// TLS transport support.
    pub tls: bool,
    /// Datagram TLS transport support.
    pub dtls: bool,
    /// SCTP transport support.
    pub sctp: bool,
    /// TLS over SCTP transport support.
    pub tls_sctp: bool,
    /// SigComp signaling compression support.
    pub sigcomp: bool,
    /// STUN NAT traversal support.
    pub stun: bool,
    /// TURN NAT traversal support.
    pub turn: bool,
    /// UPnP NAT traversal support.
    pub upnp: bool,
    /// S/MIME message security support.
    pub smime: bool,
    /// HTTP transaction handling support.
    pub nth: bool,
    /// HTTP message parser support.
    pub http: bool,
    /// WebSocket transport support.
    pub ws: bool,
    /// Secure WebSocket transport support.
    pub wss: bool,
}

impl Features {
    /// Sofia SIP package name.
    pub const NAME: &'static str = SOFIA_SIP_NAME;

    /// Sofia SIP version at the upstream baseline commit.
    pub const VERSION: &'static str = SOFIA_SIP_VERSION;

    /// Sofia SIP package name and version.
    pub const NAME_VERSION: &'static str = SOFIA_SIP_NAME_VERSION;

    /// Upstream commit used as the porting baseline.
    pub const UPSTREAM_COMMIT: &'static str = UPSTREAM_COMMIT;

    /// Captures the capabilities enabled in this build.
    #[must_use]
    pub const fn current() -> Self {
        Self {
            ipv6: has_ipv6(),
            tls: has_tls(),
            dtls: has_dtls(),
            sctp: has_sctp(),
            tls_sctp: has_tls_sctp(),
            sigcomp: has_sigcomp(),
            stun: has_stun(),
            turn: has_turn(),
            upnp: has_upnp(),
            smime: has_smime(),
            nth: has_nth(),
            http: has_http(),
            ws: has_ws(),
            wss: has_wss(),
        }
    }

    /// Returns whether a specific capability is enabled.
    #[must_use]
    pub const fn is_enabled(&self, feature: Feature) -> bool {
        match feature {
            Feature::Ipv6 => self.ipv6,
            Feature::Tls => self.tls,
            Feature::Dtls => self.dtls,
            Feature::Sctp => self.sctp,
            Feature::TlsSctp => self.tls_sctp,
            Feature::Sigcomp => self.sigcomp,
            Feature::Stun => self.stun,
            Feature::Turn => self.turn,
            Feature::Upnp => self.upnp,
            Feature::Smime => self.smime,
            Feature::Nth => self.nth,
            Feature::Http => self.http,
            Feature::Ws => self.ws,
            Feature::Wss => self.wss,
        }
    }

    /// Returns the number of enabled capabilities.
    #[must_use]
    pub const fn enabled_count(&self) -> usize {
        self.ipv6 as usize
            + self.tls as usize
            + self.dtls as usize
            + self.sctp as usize
            + self.tls_sctp as usize
            + self.sigcomp as usize
            + self.stun as usize
            + self.turn as usize
            + self.upnp as usize
            + self.smime as usize
            + self.nth as usize
            + self.http as usize
            + self.ws as usize
            + self.wss as usize
    }

    /// Returns the number of disabled capabilities.
    #[must_use]
    pub const fn disabled_count(&self) -> usize {
        FEATURE_COUNT - self.enabled_count()
    }

    /// Iterates over enabled capabilities in canonical order.
    pub fn enabled_features(&self) -> impl Iterator<Item = Feature> + '_ {
        Feature::ALL
            .into_iter()
            .filter(|feature| self.is_enabled(*feature))
    }

    /// Iterates over disabled capabilities in canonical order.
    pub fn disabled_features(&self) -> impl Iterator<Item = Feature> + '_ {
        Feature::ALL
            .into_iter()
            .filter(|feature| !self.is_enabled(*feature))
    }

    /// Iterates over enabled Cargo feature names in canonical order.
    pub fn enabled_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.enabled_features().map(Feature::name)
    }

    /// Iterates over disabled Cargo feature names in canonical order.
    pub fn disabled_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.disabled_features().map(Feature::name)
    }

    /// Returns a compact, single-line version and capability summary.
    #[must_use]
    pub fn summary(&self) -> String {
        let enabled = self.enabled_names().collect::<Vec<_>>().join(", ");
        let enabled = if enabled.is_empty() {
            "none".to_owned()
        } else {
            enabled
        };

        format!(
            "{} (upstream {}): enabled features ({}/{}): {}",
            SOFIA_SIP_NAME_VERSION,
            UPSTREAM_COMMIT,
            self.enabled_count(),
            FEATURE_COUNT,
            enabled
        )
    }
}

impl Default for Features {
    fn default() -> Self {
        Self::current()
    }
}

impl fmt::Display for Features {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.summary())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! assert_feature_metadata {
        ($feature_name:literal, $sofia_const:ident, $enabled_const:ident, $sofia_fn:ident, $enabled_fn:ident, $feature:ident) => {
            assert_eq!($enabled_const, cfg!(feature = $feature_name));
            assert_eq!($enabled_fn(), $enabled_const);
            assert_eq!($sofia_fn(), $sofia_const);
            assert_eq!($sofia_fn().is_some(), $enabled_const);
            if $enabled_const {
                assert_eq!($sofia_fn(), Some(Feature::$feature.description()));
            } else {
                assert_eq!($sofia_fn(), None);
            }
        };
    }

    #[test]
    fn version_constants_match_upstream_baseline() {
        assert_eq!(SOFIA_SIP_NAME, "sofia-sip");
        assert_eq!(SOFIA_SIP_VERSION, "1.13.20");
        assert_eq!(SOFIA_SIP_NAME_VERSION, "sofia-sip-1.13.20");
        assert_eq!(
            SOFIA_SIP_NAME_VERSION,
            format!("{SOFIA_SIP_NAME}-{SOFIA_SIP_VERSION}")
        );
        assert_eq!(UPSTREAM_COMMIT, "22a2c2a3cb7221324ac9faa91bbd885bdb86495c");
        assert_eq!(UPSTREAM_COMMIT.len(), 40);
        assert!(UPSTREAM_COMMIT
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
    }

    #[test]
    fn associated_version_metadata_matches_crate_constants() {
        assert_eq!(Features::NAME, SOFIA_SIP_NAME);
        assert_eq!(Features::VERSION, SOFIA_SIP_VERSION);
        assert_eq!(Features::NAME_VERSION, SOFIA_SIP_NAME_VERSION);
        assert_eq!(Features::UPSTREAM_COMMIT, UPSTREAM_COMMIT);
    }

    #[test]
    fn cargo_manifest_declares_all_capability_features() {
        let manifest_path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let manifest = std::fs::read_to_string(manifest_path).expect("read crate manifest");

        for feature in Feature::ALL {
            assert!(
                manifest.contains(&format!("{} = []", feature.name())),
                "missing Cargo feature `{}`",
                feature.name()
            );
        }

        assert!(manifest.contains(
            "default = [\"ipv6\", \"tls\", \"stun\", \"http\", \"nth\", \"ws\", \"wss\"]"
        ));
    }

    #[cfg(all(
        feature = "ipv6",
        feature = "tls",
        feature = "stun",
        feature = "http",
        feature = "nth",
        feature = "ws",
        feature = "wss",
        not(any(
            feature = "dtls",
            feature = "sctp",
            feature = "tls_sctp",
            feature = "sigcomp",
            feature = "turn",
            feature = "upnp",
            feature = "smime"
        ))
    ))]
    mod default_feature_set {
        use super::*;

        #[test]
        fn default_features_match_requested_baseline() {
            let features = Features::current();

            assert!(features.ipv6);
            assert!(features.tls);
            assert!(features.stun);
            assert!(features.http);
            assert!(features.nth);
            assert!(features.ws);
            assert!(features.wss);
            assert!(!features.dtls);
            assert!(!features.sctp);
            assert!(!features.tls_sctp);
            assert!(!features.sigcomp);
            assert!(!features.turn);
            assert!(!features.upnp);
            assert!(!features.smime);
            assert_eq!(features.enabled_count(), 7);
            assert_eq!(features.disabled_count(), 7);
            assert_eq!(
                features.enabled_names().collect::<Vec<_>>(),
                ["ipv6", "tls", "stun", "nth", "http", "ws", "wss"]
            );
        }

        #[test]
        fn default_summary_format_is_stable() {
            assert_eq!(
                Features::current().summary(),
                "sofia-sip-1.13.20 (upstream 22a2c2a3cb7221324ac9faa91bbd885bdb86495c): enabled features (7/14): ipv6, tls, stun, nth, http, ws, wss"
            );
        }
    }

    #[test]
    fn query_helpers_match_compile_time_flags() {
        assert_feature_metadata!(
            "ipv6",
            SOFIA_SIP_HAS_IPV6,
            HAS_IPV6,
            sofia_sip_has_ipv6,
            has_ipv6,
            Ipv6
        );
        assert_feature_metadata!(
            "tls",
            SOFIA_SIP_HAS_TLS,
            HAS_TLS,
            sofia_sip_has_tls,
            has_tls,
            Tls
        );
        assert_feature_metadata!(
            "dtls",
            SOFIA_SIP_HAS_DTLS,
            HAS_DTLS,
            sofia_sip_has_dtls,
            has_dtls,
            Dtls
        );
        assert_feature_metadata!(
            "sctp",
            SOFIA_SIP_HAS_SCTP,
            HAS_SCTP,
            sofia_sip_has_sctp,
            has_sctp,
            Sctp
        );
        assert_feature_metadata!(
            "tls_sctp",
            SOFIA_SIP_HAS_TLS_SCTP,
            HAS_TLS_SCTP,
            sofia_sip_has_tls_sctp,
            has_tls_sctp,
            TlsSctp
        );
        assert_feature_metadata!(
            "sigcomp",
            SOFIA_SIP_HAS_SIGCOMP,
            HAS_SIGCOMP,
            sofia_sip_has_sigcomp,
            has_sigcomp,
            Sigcomp
        );
        assert_feature_metadata!(
            "stun",
            SOFIA_SIP_HAS_STUN,
            HAS_STUN,
            sofia_sip_has_stun,
            has_stun,
            Stun
        );
        assert_feature_metadata!(
            "turn",
            SOFIA_SIP_HAS_TURN,
            HAS_TURN,
            sofia_sip_has_turn,
            has_turn,
            Turn
        );
        assert_feature_metadata!(
            "upnp",
            SOFIA_SIP_HAS_UPNP,
            HAS_UPNP,
            sofia_sip_has_upnp,
            has_upnp,
            Upnp
        );
        assert_feature_metadata!(
            "smime",
            SOFIA_SIP_HAS_SMIME,
            HAS_SMIME,
            sofia_sip_has_smime,
            has_smime,
            Smime
        );
        assert_feature_metadata!(
            "nth",
            SOFIA_SIP_HAS_NTH,
            HAS_NTH,
            sofia_sip_has_nth,
            has_nth,
            Nth
        );
        assert_feature_metadata!(
            "http",
            SOFIA_SIP_HAS_HTTP,
            HAS_HTTP,
            sofia_sip_has_http,
            has_http,
            Http
        );
        assert_feature_metadata!("ws", SOFIA_SIP_HAS_WS, HAS_WS, sofia_sip_has_ws, has_ws, Ws);
        assert_feature_metadata!(
            "wss",
            SOFIA_SIP_HAS_WSS,
            HAS_WSS,
            sofia_sip_has_wss,
            has_wss,
            Wss
        );
    }

    #[test]
    fn current_matches_query_helpers() {
        let features = Features::current();

        assert_eq!(features.ipv6, has_ipv6());
        assert_eq!(features.tls, has_tls());
        assert_eq!(features.dtls, has_dtls());
        assert_eq!(features.sctp, has_sctp());
        assert_eq!(features.tls_sctp, has_tls_sctp());
        assert_eq!(features.sigcomp, has_sigcomp());
        assert_eq!(features.stun, has_stun());
        assert_eq!(features.turn, has_turn());
        assert_eq!(features.upnp, has_upnp());
        assert_eq!(features.smime, has_smime());
        assert_eq!(features.nth, has_nth());
        assert_eq!(features.http, has_http());
        assert_eq!(features.ws, has_ws());
        assert_eq!(features.wss, has_wss());
        assert_eq!(Features::default(), features);
    }

    const COMPILE_TIME_FEATURES: Features = Features::current();
    const COMPILE_TIME_IPV6: bool = has_ipv6();
    const COMPILE_TIME_WSS: bool = has_wss();

    #[test]
    fn current_and_helpers_are_usable_at_compile_time() {
        assert_eq!(COMPILE_TIME_FEATURES.ipv6, COMPILE_TIME_IPV6);
        assert_eq!(COMPILE_TIME_FEATURES.wss, COMPILE_TIME_WSS);
        assert_eq!(COMPILE_TIME_FEATURES, Features::current());
    }

    #[test]
    fn feature_enum_metadata_is_stable() {
        assert_eq!(Feature::ALL.len(), FEATURE_COUNT);
        assert_eq!(
            Feature::ALL,
            [
                Feature::Ipv6,
                Feature::Tls,
                Feature::Dtls,
                Feature::Sctp,
                Feature::TlsSctp,
                Feature::Sigcomp,
                Feature::Stun,
                Feature::Turn,
                Feature::Upnp,
                Feature::Smime,
                Feature::Nth,
                Feature::Http,
                Feature::Ws,
                Feature::Wss,
            ]
        );
        assert_eq!(Feature::Ipv6.name(), "ipv6");
        assert_eq!(Feature::Tls.name(), "tls");
        assert_eq!(Feature::Dtls.name(), "dtls");
        assert_eq!(Feature::Sctp.name(), "sctp");
        assert_eq!(Feature::TlsSctp.name(), "tls_sctp");
        assert_eq!(Feature::Sigcomp.name(), "sigcomp");
        assert_eq!(Feature::Stun.name(), "stun");
        assert_eq!(Feature::Turn.name(), "turn");
        assert_eq!(Feature::Upnp.name(), "upnp");
        assert_eq!(Feature::Smime.name(), "smime");
        assert_eq!(Feature::Nth.name(), "nth");
        assert_eq!(Feature::Http.name(), "http");
        assert_eq!(Feature::Ws.name(), "ws");
        assert_eq!(Feature::Wss.name(), "wss");

        assert_eq!(Feature::Ipv6.description(), "IPv6");
        assert_eq!(Feature::Tls.description(), "rustls");
        assert_eq!(Feature::Dtls.description(), "DTLS");
        assert_eq!(Feature::Sctp.description(), "SCTP");
        assert_eq!(Feature::TlsSctp.description(), "TLS over SCTP");
        assert_eq!(Feature::Sigcomp.description(), "SigComp");
        assert_eq!(Feature::Stun.description(), "sofia-sip-stun");
        assert_eq!(Feature::Turn.description(), "TURN");
        assert_eq!(Feature::Upnp.description(), "UPnP");
        assert_eq!(Feature::Smime.description(), "S/MIME");
        assert_eq!(Feature::Nth.description(), "sofia-sip-nth");
        assert_eq!(Feature::Http.description(), "sofia-sip-http");
        assert_eq!(Feature::Ws.description(), "WebSocket");
        assert_eq!(Feature::Wss.description(), "secure WebSocket");
    }

    #[test]
    fn feature_lookup_matches_current_snapshot() {
        let features = Features::current();

        for feature in Feature::ALL {
            assert_eq!(features.is_enabled(feature), feature.is_enabled());
            assert_eq!(feature.implementation().is_some(), feature.is_enabled());
        }
    }

    #[test]
    fn enabled_and_disabled_iterators_are_consistent() {
        let features = Features::current();
        let enabled = features.enabled_features().collect::<Vec<_>>();
        let disabled = features.disabled_features().collect::<Vec<_>>();

        assert_eq!(enabled.len(), features.enabled_count());
        assert_eq!(disabled.len(), features.disabled_count());
        assert_eq!(enabled.len() + disabled.len(), FEATURE_COUNT);

        for feature in enabled {
            assert!(features.is_enabled(feature));
        }
        for feature in disabled {
            assert!(!features.is_enabled(feature));
        }

        assert_eq!(
            features.enabled_names().collect::<Vec<_>>(),
            features
                .enabled_features()
                .map(Feature::name)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            features.disabled_names().collect::<Vec<_>>(),
            features
                .disabled_features()
                .map(Feature::name)
                .collect::<Vec<_>>()
        );
    }

    fn all_disabled() -> Features {
        Features {
            ipv6: false,
            tls: false,
            dtls: false,
            sctp: false,
            tls_sctp: false,
            sigcomp: false,
            stun: false,
            turn: false,
            upnp: false,
            smime: false,
            nth: false,
            http: false,
            ws: false,
            wss: false,
        }
    }

    #[test]
    fn counts_and_none_formatting_are_correct() {
        let features = all_disabled();

        assert_eq!(features.enabled_count(), 0);
        assert_eq!(features.disabled_count(), FEATURE_COUNT);
        assert_eq!(features.enabled_features().count(), 0);
        assert!(features
            .summary()
            .ends_with("enabled features (0/14): none"));
    }

    #[test]
    fn summary_contains_version_commit_counts_and_enabled_names() {
        let features = Features::current();
        let summary = features.summary();

        assert!(summary
            .starts_with("sofia-sip-1.13.20 (upstream 22a2c2a3cb7221324ac9faa91bbd885bdb86495c"));
        assert!(summary.contains(&format!(
            "enabled features ({}/{})",
            features.enabled_count(),
            FEATURE_COUNT
        )));

        for name in features.enabled_names() {
            assert!(
                summary.contains(name),
                "summary `{summary}` missing `{name}`"
            );
        }
    }

    #[test]
    fn display_matches_summary() {
        let features = Features::current();

        assert_eq!(features.to_string(), features.summary());
    }
}
