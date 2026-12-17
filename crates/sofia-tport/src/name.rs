//! Transport protocol and transport-name representation.
//!
//! [`TpName`] is the safe Rust counterpart to upstream Sofia-SIP's
//! `tp_name_t`. Its canonical text form is the upstream `TPN_FORMAT`:
//! `udp/127.0.0.1:5060;comp=sigcomp/client-a`. The parser also accepts the
//! convenient colon form `udp:127.0.0.1:5060`, a `tport:udp:...` spelling,
//! and SIP/HTTP/WebSocket URLs with `transport`, `maddr`, `comp`, and
//! `ident` parameters.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use sofia_url::{Url, UrlScheme};

use crate::error::{Result, TportError};

/// Transport protocols implemented by this crate.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransportProtocol {
    /// UDP datagram transport.
    Udp,
    /// TCP stream transport.
    Tcp,
    /// TLS over TCP stream transport.
    Tls,
    /// WebSocket transport.
    Ws,
    /// Secure WebSocket transport.
    Wss,
}

impl TransportProtocol {
    /// Returns the lowercase protocol token used by Sofia-SIP.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Ws => "ws",
            Self::Wss => "wss",
        }
    }

    /// Returns true when the transport preserves message boundaries only for
    /// datagrams. WebSocket frames are message-oriented even though their
    /// underlying connection is a stream.
    #[must_use]
    pub const fn is_datagram(self) -> bool {
        matches!(self, Self::Udp)
    }

    /// Returns true when the transport uses a reliable ordered connection.
    #[must_use]
    pub const fn is_reliable(self) -> bool {
        !self.is_datagram()
    }

    /// Returns true when bytes require stream framing. WebSocket performs its
    /// own message framing and therefore is not a byte-stream SIP transport.
    #[must_use]
    pub const fn is_stream(self) -> bool {
        matches!(self, Self::Tcp | Self::Tls)
    }

    /// Returns true when the transport carries TLS.
    #[must_use]
    pub const fn is_secure(self) -> bool {
        matches!(self, Self::Tls | Self::Wss)
    }

    /// Default SIP signaling port for this transport.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => 5060,
            Self::Tls => 5061,
            Self::Ws => 80,
            Self::Wss => 443,
        }
    }
}

impl fmt::Display for TransportProtocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for TransportProtocol {
    type Err = TportError;

    fn from_str(input: &str) -> Result<Self> {
        if input.eq_ignore_ascii_case("udp") {
            Ok(Self::Udp)
        } else if input.eq_ignore_ascii_case("tcp") {
            Ok(Self::Tcp)
        } else if input.eq_ignore_ascii_case("tls") {
            Ok(Self::Tls)
        } else if input.eq_ignore_ascii_case("ws") {
            Ok(Self::Ws)
        } else if input.eq_ignore_ascii_case("wss") {
            Ok(Self::Wss)
        } else {
            Err(TportError::UnsupportedProtocol(input.to_owned()))
        }
    }
}

/// Name of a transport or transport peer.
///
/// `port` is `None` for the upstream wildcard port (`*`). `host` retains
/// brackets around IPv6 references, matching Sofia-SIP's printable hostport
/// representation.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct TpName {
    /// Transport protocol.
    pub protocol: TransportProtocol,
    /// Host name, IP address, or wildcard `*`.
    pub host: String,
    /// Numeric port, or `None` for wildcard/default resolution.
    pub port: Option<u16>,
    /// Optional compression identifier (`;comp=`). SigComp itself is outside
    /// this crate's scope, but the name component is preserved for
    /// compatibility with upstream transport names.
    pub comp: Option<String>,
    /// Optional connectivity-domain identifier.
    pub ident: Option<String>,
}

impl TpName {
    /// Creates a transport name without compression or identifier components.
    #[must_use]
    pub fn new(protocol: TransportProtocol, host: impl Into<String>, port: Option<u16>) -> Self {
        Self {
            protocol,
            host: host.into(),
            port,
            comp: None,
            ident: None,
        }
    }

    /// Creates a wildcard listen name for `protocol`.
    #[must_use]
    pub fn wildcard(protocol: TransportProtocol) -> Self {
        Self::new(protocol, "*", None)
    }

    /// Parses a transport name or URL.
    ///
    /// A bare `host:port` defaults to UDP, matching SIP's default UDP
    /// transport behavior when no explicit transport parameter is present.
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(TportError::InvalidName("empty transport name".to_owned()));
        }

        if looks_like_url(input) {
            let url =
                Url::parse(input).map_err(|error| TportError::InvalidName(error.to_string()))?;
            return Self::from_url(&url);
        }

        if let Some(rest) = strip_ascii_case_insensitive_prefix(input, "tport:") {
            return parse_colon_protocol(rest);
        }

        if input.contains('/') {
            return parse_tpn(input);
        }

        if let Some((protocol, _)) = input.split_once(':') {
            if protocol.parse::<TransportProtocol>().is_ok() {
                return parse_colon_protocol(input);
            }
        }

        parse_tpn(input)
    }

    /// Creates a transport name from a parsed Sofia URL.
    ///
    /// This follows upstream `tport_name_by_url()`: `transport=` overrides
    /// the scheme-default transport, `maddr=` overrides the host, and absent
    /// ports use the scheme default.
    pub fn from_url(url: &Url) -> Result<Self> {
        let params = url.params.as_deref().unwrap_or("");
        let transport = url_param(params, "transport");
        let protocol = if let Some(transport) = transport {
            transport.parse()?
        } else {
            default_protocol_for_url(url)
        };

        let mut host = url.host.clone().ok_or(TportError::MissingHost)?.to_string();
        if let Some(maddr) = url_param(params, "maddr").filter(|value| !value.is_empty()) {
            host = maddr.to_owned();
        }
        if host.is_empty() {
            return Err(TportError::MissingHost);
        }

        let port = match url.port.as_deref() {
            Some("*") | Some("") => None,
            Some(port) => Some(parse_port(port)?),
            None => {
                let default = url.scheme.default_port();
                if default.is_empty() || default == "*" {
                    Some(protocol.default_port())
                } else {
                    Some(parse_port(default)?)
                }
            }
        };

        Ok(Self {
            protocol,
            host,
            port,
            comp: url_param(params, "comp").map(str::to_owned),
            ident: url_param(params, "ident").map(str::to_owned),
        })
    }

    /// Parses a URL string directly into a transport name.
    pub fn from_url_str(input: &str) -> Result<Self> {
        let url = Url::parse(input).map_err(|error| TportError::InvalidName(error.to_string()))?;
        Self::from_url(&url)
    }

    /// Returns the port or the protocol default when the port is wildcard.
    #[must_use]
    pub fn port_or_default(&self) -> u16 {
        self.port.unwrap_or_else(|| self.protocol.default_port())
    }

    /// Returns a copy with an identifier assigned.
    #[must_use]
    pub fn with_ident(mut self, ident: impl Into<String>) -> Self {
        self.ident = Some(ident.into());
        self
    }

    /// Returns a copy with a compression identifier assigned.
    #[must_use]
    pub fn with_comp(mut self, comp: impl Into<String>) -> Self {
        self.comp = Some(comp.into());
        self
    }

    /// Returns a copy with a concrete port assigned.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// Returns true when `host` is already a numeric IP address or IPv6
    /// reference, corresponding to upstream `tport_name_is_resolved()`.
    #[must_use]
    pub fn is_resolved(&self) -> bool {
        self.host_ip().is_some()
    }

    /// Parses the host component as an IP address, stripping IPv6 brackets.
    #[must_use]
    pub fn host_ip(&self) -> Option<IpAddr> {
        strip_ipv6_brackets(&self.host).parse().ok()
    }

    /// Converts a numeric host and concrete port into a socket address.
    pub fn socket_addr(&self) -> Result<SocketAddr> {
        let ip = self.host_ip().ok_or_else(|| {
            TportError::InvalidName(format!("`{}` is not a numeric IP address", self.host))
        })?;
        Ok(SocketAddr::new(ip, self.port_or_default()))
    }

    /// Returns the host text used for DNS resolution and socket APIs.
    ///
    /// IPv6 brackets are removed; the wildcard is preserved for bind-time
    /// handling by the caller.
    #[must_use]
    pub fn resolution_host(&self) -> &str {
        strip_ipv6_brackets(&self.host)
    }
}

impl fmt::Display for TpName {
    /// Formats using upstream `TPN_FORMAT`: `proto/host:port`, followed by
    /// optional `;comp=` and `/ident` components.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        write!(
            formatter,
            "{}/{}:{}",
            self.protocol.as_str(),
            host,
            self.port
                .map_or_else(|| "*".to_owned(), |port| port.to_string())
        )?;
        if let Some(comp) = &self.comp {
            write!(formatter, ";comp={comp}")?;
        }
        if let Some(ident) = &self.ident {
            write!(formatter, "/{ident}")?;
        }
        Ok(())
    }
}

impl FromStr for TpName {
    type Err = TportError;

    fn from_str(input: &str) -> Result<Self> {
        Self::parse(input)
    }
}

fn strip_ascii_case_insensitive_prefix<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    input
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .and_then(|_| input.get(prefix.len()..))
}

fn looks_like_url(input: &str) -> bool {
    input.contains("://")
        || strip_ascii_case_insensitive_prefix(input, "sip:").is_some()
        || strip_ascii_case_insensitive_prefix(input, "sips:").is_some()
}

fn parse_colon_protocol(input: &str) -> Result<TpName> {
    let (protocol, hostport) = input.split_once(':').ok_or_else(|| {
        TportError::InvalidName(format!("missing protocol separator in `{input}`"))
    })?;
    let protocol = protocol.parse()?;
    parse_tpn_parts(protocol, hostport)
}

fn parse_tpn(input: &str) -> Result<TpName> {
    if let Some((protocol, rest)) = input.split_once('/') {
        if !rest.starts_with('/') && protocol.parse::<TransportProtocol>().is_ok() {
            return parse_tpn_parts(protocol.parse()?, rest);
        }
    }
    parse_tpn_parts(TransportProtocol::Udp, input)
}

fn parse_tpn_parts(protocol: TransportProtocol, input: &str) -> Result<TpName> {
    let mut rest = input.trim();
    if rest.is_empty() {
        return Err(TportError::InvalidName("missing host".to_owned()));
    }

    let mut ident = None;
    if let Some((before, after)) = rest.rsplit_once('/') {
        if !after.is_empty() && !after.contains(';') {
            ident = Some(after.to_owned());
            rest = before;
        }
    }

    let (hostport, params) = rest.split_once(';').unwrap_or((rest, ""));
    let (host, port) = parse_host_port(hostport)?;
    let comp = url_param(params, "comp").map(str::to_owned);
    if ident.is_none() {
        ident = url_param(params, "ident").map(str::to_owned);
    }

    Ok(TpName {
        protocol,
        host,
        port,
        comp,
        ident,
    })
}

fn parse_host_port(input: &str) -> Result<(String, Option<u16>)> {
    let input = input.trim();
    if input.is_empty() {
        return Err(TportError::MissingHost);
    }

    if let Some(rest) = input.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| {
            TportError::InvalidName(format!("unterminated IPv6 reference in `{input}`"))
        })?;
        let host = format!("[{}]", &rest[..end]);
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Ok((host, None));
        }
        let port = after.strip_prefix(':').ok_or_else(|| {
            TportError::InvalidName(format!("unexpected text after IPv6 reference in `{input}`"))
        })?;
        return Ok((host, parse_optional_port(port)?));
    }

    if input.matches(':').count() > 1 {
        return Err(TportError::InvalidName(
            "IPv6 transport addresses must use brackets".to_owned(),
        ));
    }

    if let Some((host, port)) = input.rsplit_once(':') {
        if host.is_empty() {
            return Err(TportError::MissingHost);
        }
        return Ok((host.to_owned(), parse_optional_port(port)?));
    }

    Ok((input.to_owned(), None))
}

fn parse_optional_port(input: &str) -> Result<Option<u16>> {
    if input.is_empty() || input == "*" {
        Ok(None)
    } else {
        parse_port(input).map(Some)
    }
}

fn parse_port(input: &str) -> Result<u16> {
    input
        .parse::<u16>()
        .map_err(|_| TportError::InvalidName(format!("invalid port `{input}`")))
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

fn url_param<'a>(params: &'a str, wanted: &str) -> Option<&'a str> {
    params.split(';').find_map(|param| {
        let (name, value) = param.split_once('=').unwrap_or((param, ""));
        if name.trim().eq_ignore_ascii_case(wanted) {
            Some(value.trim())
        } else {
            None
        }
    })
}

fn default_protocol_for_url(url: &Url) -> TransportProtocol {
    match url.scheme {
        UrlScheme::Sips | UrlScheme::Https => TransportProtocol::Tls,
        UrlScheme::Ws => TransportProtocol::Ws,
        UrlScheme::Wss => TransportProtocol::Wss,
        UrlScheme::Http => TransportProtocol::Tcp,
        _ => TransportProtocol::Udp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_tpn_round_trip() {
        let name = TpName::new(TransportProtocol::Tcp, "127.0.0.1", Some(5060))
            .with_comp("sigcomp")
            .with_ident("client");
        assert_eq!(name.to_string(), "tcp/127.0.0.1:5060;comp=sigcomp/client");
        let parsed: TpName = "tcp/127.0.0.1:5060;comp=sigcomp/client".parse().unwrap();
        assert_eq!(parsed, name);
    }

    #[test]
    fn colon_and_ipv6_forms_parse() {
        let parsed: TpName = "tls:[::1]:5061".parse().unwrap();
        assert_eq!(parsed.protocol, TransportProtocol::Tls);
        assert_eq!(parsed.host, "[::1]");
        assert_eq!(parsed.port, Some(5061));
        assert_eq!(parsed.socket_addr().unwrap().ip().to_string(), "::1");
    }

    #[test]
    fn url_transport_and_maddr_are_applied() {
        let parsed = TpName::parse(
            "sip:alice@example.com:5070;transport=tcp;maddr=192.0.2.10;comp=sigcomp;ident=edge",
        )
        .unwrap();
        assert_eq!(parsed.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.host, "192.0.2.10");
        assert_eq!(parsed.port, Some(5070));
        assert_eq!(parsed.comp.as_deref(), Some("sigcomp"));
        assert_eq!(parsed.ident.as_deref(), Some("edge"));
    }

    #[test]
    fn ws_url_uses_ws_transport() {
        let parsed = TpName::parse("wss://example.com/ws").unwrap();
        assert_eq!(parsed.protocol, TransportProtocol::Wss);
        assert_eq!(parsed.port, Some(443));
    }
}
