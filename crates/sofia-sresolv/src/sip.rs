//! RFC 3263 SIP server resolution.
//!
//! The implementation follows the NAPTR → SRV → A/AAAA chain used by
//! upstream `sres_sip.c`, but exposes owned, typed Rust values. It does not
//! depend on the parallel `sofia-url` port: callers can either pass a URI-ish
//! string or an already parsed [`SipTarget`].

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use sofia_su::string::{su_casematch, su_casenmatch};
use tracing::{debug, trace};

use crate::cache::{sort_naptr_records, weighted_srv_order};
use crate::domain::{canonicalize_domain, strip_final_dot, validate_domain};
use crate::error::SresError;
use crate::resolver::SresResolver;
use crate::wire::{RData, RecordType};

/// SIP URI scheme relevant to server resolution.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum SipScheme {
    /// `sip:` URIs. UDP, TCP, and TLS can be considered according to RFC 3263.
    Sip,
    /// `sips:` URIs. Only TLS is acceptable.
    Sips,
}

impl SipScheme {
    /// Returns the URI scheme text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sip => "sip",
            Self::Sips => "sips",
        }
    }

    /// Returns the scheme's default port.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Sip => 5060,
            Self::Sips => 5061,
        }
    }
}

/// SIP transport protocol.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum SipTransport {
    /// UDP, normally port 5060.
    Udp,
    /// TCP, normally port 5060.
    Tcp,
    /// TLS over TCP, normally port 5061.
    Tls,
}

impl SipTransport {
    /// Transport name used in SIP `transport` parameters.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
        }
    }

    /// Default port for this transport.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => 5060,
            Self::Tls => 5061,
        }
    }

    /// DNS SRV prefix used for this transport.
    pub const fn srv_prefix(self) -> &'static str {
        match self {
            Self::Udp => "_sip._udp.",
            Self::Tcp => "_sip._tcp.",
            Self::Tls => "_sips._tcp.",
        }
    }

    /// NAPTR service field used for this transport.
    pub const fn naptr_service(self) -> &'static str {
        match self {
            Self::Udp => "SIP+D2U",
            Self::Tcp => "SIP+D2T",
            Self::Tls => "SIPS+D2T",
        }
    }
}

/// Already parsed SIP-resolution input.
///
/// Downstream crates that parse SIP URIs can pass this struct directly and do
/// not need this crate to duplicate URI parsing. `host` may be a DNS host
/// name, an IPv4 literal, or an IPv6 literal (with or without brackets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipTarget {
    /// URI scheme.
    pub scheme: SipScheme,
    /// Target host or `maddr` host selected by the URI parser.
    pub host: String,
    /// Explicit URI port. Its presence disables NAPTR and SRV lookup as
    /// required by RFC 3263.
    pub port: Option<u16>,
    /// Explicit `transport` parameter, if present. As in upstream, TCP in a
    /// SIPS target is resolved as its secure form (TLS); UDP remains
    /// incompatible with SIPS.
    pub transport: Option<SipTransport>,
}

impl SipTarget {
    /// Creates a target with no explicit port or transport.
    pub fn new(scheme: SipScheme, host: impl Into<String>) -> Self {
        Self {
            scheme,
            host: host.into(),
            port: None,
            transport: None,
        }
    }

    /// Sets an explicit port.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// Sets an explicit transport.
    pub fn with_transport(mut self, transport: SipTransport) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Parses a SIP/SIPS URI string.
    ///
    /// This is intentionally a small RFC 3263 input parser, not a complete SIP
    /// URI implementation. It understands userinfo, bracketed IPv6 literals,
    /// `transport`, and `maddr` parameters. Full URI parsing remains the
    /// responsibility of `sofia-url`/downstream crates. As in upstream
    /// `check_sres_sip.c`, a bare host without a `sip:` or `sips:` scheme is
    /// rejected; use [`SipTarget::new`] when the caller has already selected a
    /// scheme programmatically.
    pub fn parse(input: &str) -> Result<Self, SresError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(SresError::InvalidUri("empty target".to_owned()));
        }

        let (scheme, rest) = if input
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sip:"))
        {
            (SipScheme::Sip, &input[4..])
        } else if input
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sips:"))
        {
            (SipScheme::Sips, &input[5..])
        } else {
            return Err(SresError::InvalidUri(format!(
                "missing or unsupported SIP URI scheme in {input:?}"
            )));
        };

        // Userinfo is lexically part of the authority component and may
        // itself contain ';' or '?' in SIP URIs. Remove it before looking
        // for parameter or header delimiters; otherwise a user name such as
        // "user;password" would be mistaken for the host.
        let authority = rest
            .split_once('@')
            .map(|(_, after_userinfo)| after_userinfo)
            .unwrap_or(rest);
        let without_headers = authority.split('?').next().unwrap_or(authority);
        let mut sections = without_headers.split(';');
        let hostpart = sections.next().unwrap_or("").trim();
        let (mut host, port) = parse_hostport(hostpart)?;
        let mut transport = None;

        for parameter in sections {
            let parameter = parameter.trim();
            if parameter.is_empty() {
                continue;
            }
            let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
            if name.eq_ignore_ascii_case("transport") {
                transport = Some(parse_transport(value)?);
            } else if name.eq_ignore_ascii_case("maddr") && !value.trim().is_empty() {
                host = strip_ip_brackets(value.trim()).to_owned();
            }
        }

        if host.is_empty() {
            return Err(SresError::InvalidUri("missing host".to_owned()));
        }
        Ok(Self {
            scheme,
            host,
            port,
            transport,
        })
    }
}

impl FromStr for SipTarget {
    type Err = SresError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}

impl TryFrom<&str> for SipTarget {
    type Error = SresError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

fn strip_ip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

fn parse_transport(value: &str) -> Result<SipTransport, SresError> {
    let value = value.trim();
    if su_casematch(Some(value), Some("udp")) {
        Ok(SipTransport::Udp)
    } else if su_casematch(Some(value), Some("tcp")) {
        Ok(SipTransport::Tcp)
    } else if su_casematch(Some(value), Some("tls")) {
        Ok(SipTransport::Tls)
    } else {
        Err(SresError::InvalidTransport(value.to_owned()))
    }
}

fn parse_hostport(input: &str) -> Result<(String, Option<u16>), SresError> {
    if input.is_empty() {
        return Err(SresError::InvalidUri("missing host".to_owned()));
    }

    if let Some(rest) = input.strip_prefix('[') {
        let Some(closing) = rest.find(']') else {
            return Err(SresError::InvalidUri(
                "unterminated IPv6 reference".to_owned(),
            ));
        };
        let host = &rest[..closing];
        let after = &rest[closing + 1..];
        if after.is_empty() {
            return Ok((host.to_owned(), None));
        }
        let Some(port_text) = after.strip_prefix(':') else {
            return Err(SresError::InvalidUri(format!(
                "unexpected text after IPv6 reference: {after:?}"
            )));
        };
        return parse_port(port_text).map(|port| (host.to_owned(), port));
    }

    match input.matches(':').count() {
        0 => Ok((input.to_owned(), None)),
        1 => {
            let (host, port_text) = input.split_once(':').unwrap();
            parse_port(port_text).map(|port| (host.to_owned(), port))
        }
        _ => Err(SresError::InvalidUri(
            "IPv6 literals in SIP URIs must use brackets".to_owned(),
        )),
    }
}

fn parse_port(input: &str) -> Result<Option<u16>, SresError> {
    if input.is_empty() {
        // Sofia accepts a trailing colon as an absent port.
        return Ok(None);
    }
    let port = input
        .parse::<u16>()
        .map_err(|_| SresError::InvalidUri(format!("invalid port {input:?}")))?;
    if port == 0 {
        return Err(SresError::InvalidUri("port zero is invalid".to_owned()));
    }
    Ok(Some(port))
}

fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    strip_ip_brackets(host).parse::<IpAddr>().ok()
}

/// Options controlling SIP resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipResolutionOptions {
    /// Supported transports in preference order. If empty, SIP defaults to
    /// UDP, TCP, TLS and SIPS to TLS. NAPTR processing can select any of
    /// these; direct host fallback remains restricted to the scheme's normal
    /// transports unless a transport was explicit in the target.
    pub transports: Vec<SipTransport>,
    /// Whether NAPTR lookup is enabled.
    pub naptr: bool,
    /// Whether direct SRV lookup is enabled when NAPTR is absent.
    pub srv: bool,
}

impl Default for SipResolutionOptions {
    fn default() -> Self {
        Self {
            transports: Vec::new(),
            naptr: true,
            srv: true,
        }
    }
}

impl SipResolutionOptions {
    /// Sets supported transports in preference order.
    pub fn transports(mut self, transports: impl Into<Vec<SipTransport>>) -> Self {
        self.transports = transports.into();
        self
    }

    /// Enables or disables NAPTR lookup.
    pub fn naptr(mut self, enabled: bool) -> Self {
        self.naptr = enabled;
        self
    }

    /// Enables or disables SRV fallback.
    pub fn srv(mut self, enabled: bool) -> Self {
        self.srv = enabled;
        self
    }
}

/// How one resolved target was discovered.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum SipResolutionSource {
    /// The input host was already a numeric IP literal.
    Numeric,
    /// Direct A/AAAA resolution.
    Address,
    /// SRV resolution.
    Srv,
    /// NAPTR-guided resolution.
    Naptr,
}

/// One concrete SIP server transport endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipResolvedTarget {
    /// Concrete IP address and port.
    pub address: SocketAddr,
    /// Transport to use.
    pub transport: SipTransport,
    /// Canonical DNS owner name (or the numeric host for numeric targets)
    /// when known, without a final dot.
    pub canonical_name: Option<String>,
    /// How this endpoint was discovered.
    pub source: SipResolutionSource,
    /// SRV priority when this endpoint came from SRV.
    pub priority: Option<u16>,
    /// SRV weight when this endpoint came from SRV.
    pub weight: Option<u16>,
}

impl SipResolvedTarget {
    fn numeric(address: IpAddr, port: u16, transport: SipTransport, host: &str) -> Self {
        Self {
            address: SocketAddr::new(address, port),
            transport,
            canonical_name: Some(strip_ip_brackets(host).to_owned()),
            source: SipResolutionSource::Numeric,
            priority: None,
            weight: None,
        }
    }

    fn address(
        address: IpAddr,
        port: u16,
        transport: SipTransport,
        canonical_name: Option<String>,
        source: SipResolutionSource,
        priority: Option<u16>,
        weight: Option<u16>,
    ) -> Self {
        Self {
            address: SocketAddr::new(address, port),
            transport,
            canonical_name,
            source,
            priority,
            weight,
        }
    }
}

/// RFC 3263 SIP resolver facade over [`SresResolver`].
#[derive(Clone, Debug)]
pub struct SresSipResolver {
    resolver: SresResolver,
}

impl SresSipResolver {
    /// Creates a SIP resolver using an existing DNS resolver.
    pub fn new(resolver: SresResolver) -> Self {
        Self { resolver }
    }

    /// Returns the underlying DNS resolver.
    pub fn resolver(&self) -> &SresResolver {
        &self.resolver
    }

    /// Parses and resolves a SIP/SIPS URI string with default options.
    pub async fn resolve_uri(&self, uri: &str) -> Result<Vec<SipResolvedTarget>, SresError> {
        let target = SipTarget::parse(uri)?;
        self.resolve_target(&target).await
    }

    /// Resolves an already parsed target with default options.
    pub async fn resolve_target(
        &self,
        target: &SipTarget,
    ) -> Result<Vec<SipResolvedTarget>, SresError> {
        self.resolve_target_with_options(target, &SipResolutionOptions::default())
            .await
    }

    /// Resolves an already parsed target using explicit transport and lookup
    /// preferences.
    pub async fn resolve_target_with_options(
        &self,
        target: &SipTarget,
        options: &SipResolutionOptions,
    ) -> Result<Vec<SipResolvedTarget>, SresError> {
        validate_target(target)?;
        let candidates = candidate_transports(target, options);
        if candidates.is_empty() {
            return Err(SresError::NoTransport(target.host.clone()));
        }

        if let Some(address) = parse_ip_literal(&target.host) {
            debug!(host = %target.host, "using numeric SIP target without DNS");
            let port = target
                .port
                .or_else(|| effective_transport(target).map(SipTransport::default_port))
                .unwrap_or_else(|| target.scheme.default_port());
            let transports = direct_transports(target, options);
            if transports.is_empty() {
                return Err(SresError::NoTransport(target.host.clone()));
            }
            return Ok(transports
                .into_iter()
                .map(|transport| SipResolvedTarget::numeric(address, port, transport, &target.host))
                .collect());
        }

        if let Some(port) = target.port {
            debug!(host = %target.host, port, "explicit SIP port bypasses NAPTR and SRV");
            return self
                .resolve_fixed_port(&target.host, port, &direct_transports(target, options))
                .await;
        }

        if options.naptr {
            match self.resolve_naptr(target, &candidates).await? {
                NaptrOutcome::NoRelevantRecords => {}
                NaptrOutcome::Results(results) => return Ok(results),
                NaptrOutcome::NoData => {
                    return Err(SresError::NoData {
                        name: target.host.clone(),
                        record_type: "NAPTR/SRV/A",
                    });
                }
            }
        }

        if options.srv {
            if let Some(results) = self.resolve_srv_fallback(target, &candidates).await? {
                return Ok(results);
            }
        }

        self.resolve_direct_fallback(target, options).await
    }

    async fn resolve_fixed_port(
        &self,
        host: &str,
        port: u16,
        transports: &[SipTransport],
    ) -> Result<Vec<SipResolvedTarget>, SresError> {
        if transports.is_empty() {
            return Err(SresError::NoTransport(host.to_owned()));
        }
        let addresses = self.resolve_ip_addresses(host).await?;
        let mut results = Vec::new();
        for (address, canonical_name) in addresses {
            for transport in transports {
                push_unique(
                    &mut results,
                    SipResolvedTarget::address(
                        address,
                        port,
                        *transport,
                        Some(canonical_name.clone()),
                        SipResolutionSource::Address,
                        None,
                        None,
                    ),
                );
            }
        }
        if results.is_empty() {
            Err(SresError::NoData {
                name: host.to_owned(),
                record_type: "A/AAAA",
            })
        } else {
            Ok(results)
        }
    }

    async fn resolve_direct_fallback(
        &self,
        target: &SipTarget,
        options: &SipResolutionOptions,
    ) -> Result<Vec<SipResolvedTarget>, SresError> {
        let transports = direct_transports(target, options);
        if transports.is_empty() {
            return Err(SresError::NoTransport(target.host.clone()));
        }
        let addresses = match self.resolve_ip_addresses(&target.host).await {
            Ok(addresses) => addresses,
            Err(error) => return Err(error),
        };
        let mut results = Vec::new();
        for (address, canonical_name) in addresses {
            for transport in &transports {
                push_unique(
                    &mut results,
                    SipResolvedTarget::address(
                        address,
                        transport.default_port(),
                        *transport,
                        Some(canonical_name.clone()),
                        SipResolutionSource::Address,
                        None,
                        None,
                    ),
                );
            }
        }
        if results.is_empty() {
            Err(SresError::NoData {
                name: target.host.clone(),
                record_type: "A/AAAA",
            })
        } else {
            Ok(results)
        }
    }

    async fn resolve_ip_addresses(&self, host: &str) -> Result<Vec<(IpAddr, String)>, SresError> {
        let mut addresses = Vec::new();
        let mut first_error = None;
        let mut family_errors = 0;
        let families = if self.resolver.config().inet6 {
            [RecordType::Aaaa, RecordType::A].as_slice()
        } else {
            [RecordType::A].as_slice()
        };

        for qtype in families {
            match self.resolver.resolve(host, *qtype).await {
                Ok(records) => {
                    for record in records {
                        let (address, canonical) = match &record.data {
                            RData::A(address) => (IpAddr::V4(*address), record.name.clone()),
                            RData::Aaaa(address) => (IpAddr::V6(*address), record.name.clone()),
                            _ => continue,
                        };
                        let canonical = strip_final_dot(&canonical).to_owned();
                        if !addresses
                            .iter()
                            .any(|(existing, _): &(IpAddr, String)| *existing == address)
                        {
                            addresses.push((address, canonical));
                        }
                    }
                }
                Err(error) => {
                    family_errors += 1;
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }

        if addresses.is_empty() && family_errors == families.len() {
            Err(first_error.unwrap_or_else(|| SresError::NoData {
                name: host.to_owned(),
                record_type: "A/AAAA",
            }))
        } else {
            Ok(addresses)
        }
    }

    async fn resolve_naptr(
        &self,
        target: &SipTarget,
        candidates: &[SipTransport],
    ) -> Result<NaptrOutcome, SresError> {
        let mut records = match self.resolver.resolve(&target.host, RecordType::Naptr).await {
            Ok(records) => records
                .into_iter()
                .filter(|record| matches!(record.data, RData::Naptr { .. }))
                .collect::<Vec<_>>(),
            Err(error) if error.is_no_such_name() || error.is_no_data() => {
                return Ok(NaptrOutcome::NoRelevantRecords);
            }
            Err(error) => return Err(error),
        };
        sort_naptr_records(&mut records);

        let mut saw_sip_service = false;
        let mut selected_order = None::<u16>;
        let mut choices = Vec::new();

        for record in records {
            let RData::Naptr {
                order,
                flags,
                services,
                replacement,
                ..
            } = &record.data
            else {
                continue;
            };

            let sips_service = su_casenmatch(Some(services), Some("SIPS+"), 5);
            let sip_service = sips_service || su_casenmatch(Some(services), Some("SIP+"), 4);
            if !sip_service {
                continue;
            }
            // RFC 3263 requires SIPS clients to discard non-SIPS services.
            // They therefore neither match nor suppress the later SRV/A/AAAA
            // fallback. SIP clients retain SIPS services when TLS is enabled.
            if target.scheme == SipScheme::Sips && !sips_service {
                continue;
            }
            saw_sip_service = true;

            let Some(transport) = transport_for_naptr_service(services) else {
                continue;
            };
            if !candidates.contains(&transport) {
                continue;
            }

            if !flags.eq_ignore_ascii_case("s") && !flags.eq_ignore_ascii_case("a") {
                // Unsupported or non-terminal NAPTR rules are not applicable
                // to RFC 3263 processing. They must not lock in their order
                // and hide a usable rule at a later order.
                continue;
            }

            if let Some(selected) = selected_order {
                if selected != *order {
                    break;
                }
            } else {
                selected_order = Some(*order);
            }

            choices.push(NaptrChoice {
                flags: flags.clone(),
                replacement: replacement.clone(),
                transport,
            });
        }

        if !saw_sip_service {
            return Ok(NaptrOutcome::NoRelevantRecords);
        }
        if selected_order.is_none() {
            return Err(SresError::NoTransport(target.host.clone()));
        }
        if choices.is_empty() {
            return Ok(NaptrOutcome::NoData);
        }

        let mut results = Vec::new();
        for choice in choices {
            trace!(?choice, "processing NAPTR choice");
            if choice.flags.eq_ignore_ascii_case("s") {
                match self
                    .resolve_srv_name(
                        &choice.replacement,
                        choice.transport,
                        SipResolutionSource::Naptr,
                    )
                    .await
                {
                    Ok(srv_results) => results.extend(srv_results),
                    Err(error) if error.is_no_such_name() || error.is_no_data() => continue,
                    Err(error) => return Err(error),
                }
            } else {
                let addresses = match self.resolve_ip_addresses(&choice.replacement).await {
                    Ok(addresses) => addresses,
                    Err(error) if error.is_no_such_name() || error.is_no_data() => continue,
                    Err(error) => return Err(error),
                };
                for (address, canonical_name) in addresses {
                    push_unique(
                        &mut results,
                        SipResolvedTarget::address(
                            address,
                            choice.transport.default_port(),
                            choice.transport,
                            Some(canonical_name),
                            SipResolutionSource::Naptr,
                            None,
                            None,
                        ),
                    );
                }
            }
        }

        if results.is_empty() {
            Ok(NaptrOutcome::NoData)
        } else {
            Ok(NaptrOutcome::Results(results))
        }
    }

    async fn resolve_srv_fallback(
        &self,
        target: &SipTarget,
        candidates: &[SipTransport],
    ) -> Result<Option<Vec<SipResolvedTarget>>, SresError> {
        let mut results = Vec::new();
        let mut saw_srv = false;
        let mut first_error = None;
        let host = canonicalize_domain(&target.host)?;

        for transport in candidates {
            let srv_name = format!("{}{}", transport.srv_prefix(), host);
            match self
                .resolve_srv_name(&srv_name, *transport, SipResolutionSource::Srv)
                .await
            {
                Ok(mut transport_results) => {
                    // A positive SRV answer with only unresolvable targets
                    // still suppresses direct A/AAAA fallback, mirroring
                    // upstream's `srs_try_a = 0` behavior.
                    saw_srv = true;
                    results.append(&mut transport_results);
                }
                Err(error) if error.is_no_such_name() || error.is_no_data() => {}
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }

        if !results.is_empty() || saw_srv {
            if results.is_empty() {
                return Err(SresError::NoData {
                    name: target.host.clone(),
                    record_type: "SRV target A/AAAA",
                });
            }
            return Ok(Some(results));
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(None)
    }

    async fn resolve_srv_name(
        &self,
        srv_name: &str,
        transport: SipTransport,
        source: SipResolutionSource,
    ) -> Result<Vec<SipResolvedTarget>, SresError> {
        let records = match self.resolver.resolve(srv_name, RecordType::Srv).await {
            Ok(records) => records,
            Err(error) => return Err(error),
        };
        let ordered = weighted_srv_order(&records);
        let mut results = Vec::new();

        for record in ordered {
            let RData::Srv {
                priority,
                weight,
                port,
                target,
            } = &record.data
            else {
                continue;
            };
            if target == "." {
                // RFC 2782: a dot target means the service is decidedly not
                // available at this domain.
                continue;
            }
            let addresses = match self.resolve_ip_addresses(target).await {
                Ok(addresses) => addresses,
                Err(error) if error.is_no_such_name() || error.is_no_data() => continue,
                Err(error) => return Err(error),
            };
            for (address, canonical_name) in addresses {
                push_unique(
                    &mut results,
                    SipResolvedTarget::address(
                        address,
                        *port,
                        transport,
                        Some(canonical_name),
                        source,
                        Some(*priority),
                        Some(*weight),
                    ),
                );
            }
        }
        Ok(results)
    }
}

#[derive(Debug)]
enum NaptrOutcome {
    NoRelevantRecords,
    NoData,
    Results(Vec<SipResolvedTarget>),
}

#[derive(Debug)]
struct NaptrChoice {
    flags: String,
    replacement: String,
    transport: SipTransport,
}

fn transport_for_naptr_service(services: &str) -> Option<SipTransport> {
    if su_casematch(Some(services), Some(SipTransport::Udp.naptr_service())) {
        Some(SipTransport::Udp)
    } else if su_casematch(Some(services), Some(SipTransport::Tcp.naptr_service())) {
        Some(SipTransport::Tcp)
    } else if su_casematch(Some(services), Some(SipTransport::Tls.naptr_service())) {
        Some(SipTransport::Tls)
    } else {
        None
    }
}

fn validate_target(target: &SipTarget) -> Result<(), SresError> {
    if target.host.is_empty() {
        return Err(SresError::InvalidUri("missing host".to_owned()));
    }
    if target.port == Some(0) {
        return Err(SresError::InvalidUri("port zero is invalid".to_owned()));
    }
    if parse_ip_literal(&target.host).is_none() {
        validate_domain(strip_ip_brackets(&target.host))
            .map_err(|_| SresError::InvalidUri(format!("invalid host {:?}", target.host)))?;
    }
    Ok(())
}

fn effective_transport(target: &SipTarget) -> Option<SipTransport> {
    target.transport.map(|transport| {
        if target.scheme == SipScheme::Sips && transport == SipTransport::Tcp {
            // Upstream `sres_sip.c` treats `<sips:host;transport=tcp>` as the
            // secure form of TCP, that is TLS. UDP remains incompatible with
            // SIPS and is filtered by the caller.
            SipTransport::Tls
        } else {
            transport
        }
    })
}

fn candidate_transports(target: &SipTarget, options: &SipResolutionOptions) -> Vec<SipTransport> {
    let supported = if options.transports.is_empty() {
        match target.scheme {
            SipScheme::Sip => vec![SipTransport::Udp, SipTransport::Tcp, SipTransport::Tls],
            SipScheme::Sips => vec![SipTransport::Tls],
        }
    } else {
        options.transports.clone()
    };

    let mut candidates = Vec::new();
    for transport in supported {
        if target.scheme == SipScheme::Sips && transport != SipTransport::Tls {
            continue;
        }
        if let Some(explicit) = effective_transport(target) {
            if transport != explicit {
                continue;
            }
        }
        if !candidates.contains(&transport) {
            candidates.push(transport);
        }
    }
    candidates
}

fn direct_transports(target: &SipTarget, options: &SipResolutionOptions) -> Vec<SipTransport> {
    if let Some(transport) = effective_transport(target) {
        return vec![transport];
    }
    let scheme_defaults = match target.scheme {
        SipScheme::Sip => vec![SipTransport::Udp, SipTransport::Tcp],
        SipScheme::Sips => vec![SipTransport::Tls],
    };
    if options.transports.is_empty() {
        return scheme_defaults;
    }
    let mut ordered = Vec::new();
    for preferred in &options.transports {
        if scheme_defaults.contains(preferred) && !ordered.contains(preferred) {
            ordered.push(*preferred);
        }
    }
    ordered
}

fn push_unique(results: &mut Vec<SipResolvedTarget>, result: SipResolvedTarget) {
    if !results.iter().any(|existing| {
        existing.address == result.address && existing.transport == result.transport
    }) {
        results.push(result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sip_uri_host_port_transport_and_maddr() {
        let target = SipTarget::parse(
            "sip:user;password?x@example.com:5070;lr=1;transport=tcp;maddr=proxy.example.com?x=y",
        )
        .unwrap();
        assert_eq!(target.scheme, SipScheme::Sip);
        assert_eq!(target.host, "proxy.example.com");
        assert_eq!(target.port, Some(5070));
        assert_eq!(target.transport, Some(SipTransport::Tcp));

        let hostport = SipTarget::parse("sip:example.com:5060").unwrap();
        assert_eq!(hostport.host, "example.com");
        assert_eq!(hostport.port, Some(5060));

        let uppercase = SipTarget::parse("SIPS:example.com;transport=TCP").unwrap();
        assert_eq!(uppercase.scheme, SipScheme::Sips);
        assert_eq!(uppercase.transport, Some(SipTransport::Tcp));
    }

    #[test]
    fn parses_bracketed_ipv6_and_empty_port_like_upstream() {
        let target = SipTarget::parse("sip:[2001:db8::1]:").unwrap();
        assert_eq!(target.host, "2001:db8::1");
        assert_eq!(target.port, None);

        let target = SipTarget::parse("sip:example.com;maddr=[2001:db8::2]").unwrap();
        assert_eq!(target.host, "2001:db8::2");
    }

    #[test]
    fn rejects_bad_scheme_transport_port_and_unbracketed_ipv6() {
        assert!(SipTarget::parse("http:example.com").is_err());
        assert!(SipTarget::parse("sip:example.com;transport=sctp").is_err());
        assert!(SipTarget::parse("sip:example.com:0").is_err());
        assert!(SipTarget::parse("sip:2001:db8::1").is_err());

        let manual_zero = SipTarget::new(SipScheme::Sip, "example.com").with_port(0);
        assert!(matches!(
            validate_target(&manual_zero),
            Err(SresError::InvalidUri(_))
        ));
    }

    #[test]
    fn candidate_transport_rules_follow_scheme_and_hints() {
        let target = SipTarget::new(SipScheme::Sip, "example.com");
        assert_eq!(
            candidate_transports(&target, &SipResolutionOptions::default()),
            vec![SipTransport::Udp, SipTransport::Tcp, SipTransport::Tls]
        );
        let target = SipTarget::new(SipScheme::Sips, "example.com");
        assert_eq!(
            candidate_transports(&target, &SipResolutionOptions::default()),
            vec![SipTransport::Tls]
        );
        let secure_tcp = target.with_transport(SipTransport::Tcp);
        assert_eq!(effective_transport(&secure_tcp), Some(SipTransport::Tls));

        let options =
            SipResolutionOptions::default().transports(vec![SipTransport::Tls, SipTransport::Tcp]);
        let target = SipTarget::new(SipScheme::Sip, "example.com");
        assert_eq!(
            candidate_transports(&target, &options),
            vec![SipTransport::Tls, SipTransport::Tcp]
        );
    }

    #[test]
    fn direct_transport_defaults_are_scheme_transports_in_preference_order() {
        let options = SipResolutionOptions::default().transports(vec![
            SipTransport::Tls,
            SipTransport::Tcp,
            SipTransport::Udp,
        ]);
        let target = SipTarget::new(SipScheme::Sip, "example.com");
        assert_eq!(
            direct_transports(&target, &options),
            vec![SipTransport::Tcp, SipTransport::Udp]
        );
    }
}
