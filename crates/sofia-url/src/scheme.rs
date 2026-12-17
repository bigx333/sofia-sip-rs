//! URL scheme identification and scheme-dependent defaults.

use std::fmt;

use compact_str::CompactString;
use sofia_bnf::span_unreserved;

/// Recognized URL scheme.
///
/// `Unknown` represents a URL without a scheme. A valid scheme not otherwise
/// recognized by Sofia-SIP is preserved in [`UrlScheme::Custom`]. The upstream
/// C enum has a single `url_unknown` value for both states; separating them
/// makes the Rust representation lossless while retaining the upstream parser
/// behavior.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum UrlScheme {
    /// No scheme was present.
    #[default]
    Unknown,
    /// Wildcard URL (`*`).
    Any,
    /// `sip:` (RFC 3261).
    Sip,
    /// `sips:` (RFC 3261).
    Sips,
    /// `urn:` (RFC 6061).
    Urn,
    /// `tel:` (RFC 3966).
    Tel,
    /// Obsolete `fax:` scheme (RFC 2806).
    Fax,
    /// Obsolete `modem:` scheme (RFC 2806).
    Modem,
    /// `http:`.
    Http,
    /// `https:`.
    Https,
    /// `ftp:`.
    Ftp,
    /// `file:`.
    File,
    /// `rtsp:`.
    Rtsp,
    /// `rtspu:`.
    Rtspu,
    /// `mailto:`.
    Mailto,
    /// `im:` (RFC 3860).
    Im,
    /// `pres:` (RFC 3859).
    Pres,
    /// `cid:` (RFC 2392).
    Cid,
    /// `msrp:`.
    Msrp,
    /// `msrps:`.
    Msrps,
    /// Wireless Village `wv:`.
    Wv,
    /// WebSocket `ws:`.
    Ws,
    /// Secure WebSocket `wss:`.
    Wss,
    /// Another syntactically valid scheme. The original spelling and case are
    /// retained.
    Custom(CompactString),
}

impl UrlScheme {
    /// Returns the canonical scheme string, or `None` for [`UrlScheme::Unknown`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Unknown => None,
            Self::Any => Some("*"),
            Self::Sip => Some("sip"),
            Self::Sips => Some("sips"),
            Self::Urn => Some("urn"),
            Self::Tel => Some("tel"),
            Self::Fax => Some("fax"),
            Self::Modem => Some("modem"),
            Self::Http => Some("http"),
            Self::Https => Some("https"),
            Self::Ftp => Some("ftp"),
            Self::File => Some("file"),
            Self::Rtsp => Some("rtsp"),
            Self::Rtspu => Some("rtspu"),
            Self::Mailto => Some("mailto"),
            Self::Im => Some("im"),
            Self::Pres => Some("pres"),
            Self::Cid => Some("cid"),
            Self::Msrp => Some("msrp"),
            Self::Msrps => Some("msrps"),
            Self::Wv => Some("wv"),
            Self::Ws => Some("ws"),
            Self::Wss => Some("wss"),
            Self::Custom(scheme) => Some(scheme),
        }
    }

    /// Classifies a canonized scheme string using Sofia-SIP's
    /// ASCII-case-insensitive scheme table.
    ///
    /// Returns `None` when the string is outside the upstream `unreserved`
    /// character span used by `url_get_type()`.
    #[must_use]
    pub fn classify(scheme: &str) -> Option<Self> {
        if scheme == "*" {
            return Some(Self::Any);
        }

        let known = if scheme.eq_ignore_ascii_case("sip") {
            Some(Self::Sip)
        } else if scheme.eq_ignore_ascii_case("sips") {
            Some(Self::Sips)
        } else if scheme.eq_ignore_ascii_case("urn") {
            Some(Self::Urn)
        } else if scheme.eq_ignore_ascii_case("tel") {
            Some(Self::Tel)
        } else if scheme.eq_ignore_ascii_case("fax") {
            Some(Self::Fax)
        } else if scheme.eq_ignore_ascii_case("modem") {
            Some(Self::Modem)
        } else if scheme.eq_ignore_ascii_case("http") {
            Some(Self::Http)
        } else if scheme.eq_ignore_ascii_case("https") {
            Some(Self::Https)
        } else if scheme.eq_ignore_ascii_case("ftp") {
            Some(Self::Ftp)
        } else if scheme.eq_ignore_ascii_case("file") {
            Some(Self::File)
        } else if scheme.eq_ignore_ascii_case("rtsp") {
            Some(Self::Rtsp)
        } else if scheme.eq_ignore_ascii_case("rtspu") {
            Some(Self::Rtspu)
        } else if scheme.eq_ignore_ascii_case("mailto") {
            Some(Self::Mailto)
        } else if scheme.eq_ignore_ascii_case("im") {
            Some(Self::Im)
        } else if scheme.eq_ignore_ascii_case("pres") {
            Some(Self::Pres)
        } else if scheme.eq_ignore_ascii_case("cid") {
            Some(Self::Cid)
        } else if scheme.eq_ignore_ascii_case("msrp") {
            Some(Self::Msrp)
        } else if scheme.eq_ignore_ascii_case("msrps") {
            Some(Self::Msrps)
        } else if scheme.eq_ignore_ascii_case("wv") {
            Some(Self::Wv)
        } else if scheme.eq_ignore_ascii_case("ws") {
            Some(Self::Ws)
        } else if scheme.eq_ignore_ascii_case("wss") {
            Some(Self::Wss)
        } else {
            None
        };

        if let Some(known) = known {
            return Some(known);
        }

        if !scheme.is_empty() && span_unreserved(scheme) == scheme.len() {
            Some(Self::Custom(CompactString::from(scheme)))
        } else {
            None
        }
    }

    /// Returns true for schemes upstream treats as opaque rather than
    /// authority-based.
    #[must_use]
    pub const fn is_opaque(&self) -> bool {
        matches!(self, Self::Tel | Self::Fax | Self::Modem | Self::Cid)
    }

    /// Returns true for SIP-family schemes (`sip` or `sips`).
    #[must_use]
    pub const fn is_sip(&self) -> bool {
        matches!(self, Self::Sip | Self::Sips)
    }

    /// Returns true when a custom scheme text falls outside the upstream
    /// `unreserved` character span. Upstream classifies such schemes as
    /// `url_invalid` (distinct from `url_unknown`): they parse as opaque
    /// URLs and rank below unknown schemes in comparisons.
    #[must_use]
    pub fn is_upstream_invalid(&self) -> bool {
        match self {
            Self::Custom(text) => span_unreserved(text.as_str()) != text.len(),
            _ => false,
        }
    }

    /// Numeric rank matching upstream `url_type_e` ordering for the schemes
    /// upstream defines. `Unknown` and valid custom schemes share upstream's
    /// `url_unknown` rank; custom schemes with characters outside the
    /// unreserved span take the lower `url_invalid` rank. WebSocket schemes
    /// are ordered after `wv` because they are extensions in this Rust port.
    #[must_use]
    pub fn rank(&self) -> i32 {
        match self {
            Self::Unknown => -1,
            Self::Custom(_) if self.is_upstream_invalid() => -2,
            Self::Custom(_) => -1,
            Self::Any => 0,
            Self::Sip => 1,
            Self::Sips => 2,
            Self::Urn => 3,
            Self::Tel => 4,
            Self::Fax => 5,
            Self::Modem => 6,
            Self::Http => 7,
            Self::Https => 8,
            Self::Ftp => 9,
            Self::File => 10,
            Self::Rtsp => 11,
            Self::Rtspu => 12,
            Self::Mailto => 13,
            Self::Im => 14,
            Self::Pres => 15,
            Self::Cid => 16,
            Self::Msrp => 17,
            Self::Msrps => 18,
            Self::Wv => 19,
            Self::Ws => 20,
            Self::Wss => 21,
        }
    }

    /// Default port string for the scheme, matching upstream
    /// `url_port_default()` and adding the standard WebSocket ports.
    #[must_use]
    pub const fn default_port(&self) -> &'static str {
        match self {
            Self::Sip => "5060",
            Self::Sips => "5061",
            Self::Http | Self::Ws => "80",
            Self::Https | Self::Wss => "443",
            Self::Ftp | Self::File => "21",
            Self::Rtsp | Self::Rtspu => "554",
            Self::Mailto => "25",
            Self::Any => "*",
            Self::Msrp | Self::Msrps => "9999",
            Self::Unknown
            | Self::Urn
            | Self::Tel
            | Self::Fax
            | Self::Modem
            | Self::Im
            | Self::Pres
            | Self::Cid
            | Self::Wv
            | Self::Custom(_) => "",
        }
    }

    /// Default transport name corresponding to upstream `url_tport_default()`.
    #[must_use]
    pub const fn default_transport(&self) -> &'static str {
        match self {
            Self::Sips | Self::Https | Self::Msrps | Self::Wss => "tls",
            Self::Http
            | Self::Ftp
            | Self::File
            | Self::Rtsp
            | Self::Mailto
            | Self::Msrp
            | Self::Ws => "tcp",
            Self::Rtspu => "udp",
            Self::Unknown
            | Self::Any
            | Self::Sip
            | Self::Urn
            | Self::Tel
            | Self::Fax
            | Self::Modem
            | Self::Im
            | Self::Pres
            | Self::Cid
            | Self::Wv
            | Self::Custom(_) => "*",
        }
    }
}

impl fmt::Display for UrlScheme {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str().unwrap_or(""))
    }
}

/// Gets the scheme string for a scheme, corresponding to upstream
/// `url_scheme()`. Returns `None` for [`UrlScheme::Unknown`].
#[must_use]
pub fn url_scheme(scheme: &UrlScheme) -> Option<&str> {
    scheme.as_str()
}

/// Returns the default port string for a scheme.
#[must_use]
pub const fn url_port_default(scheme: &UrlScheme) -> &'static str {
    scheme.default_port()
}

/// Returns the default transport name for a scheme.
#[must_use]
pub const fn url_tport_default(scheme: &UrlScheme) -> &'static str {
    scheme.default_transport()
}
