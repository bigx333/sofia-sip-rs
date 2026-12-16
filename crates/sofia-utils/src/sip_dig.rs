//! Core logic for the RFC 3263 `sip-dig` resolver command.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};

use clap::{Arg, ArgAction, Command};
use sofia_sip_ua::sresolv::{
    RData, RecordType, SipResolutionOptions, SipResolutionSource, SipResolvedTarget, SipScheme,
    SipTarget, SipTransport, SresConfig, SresError, SresResolver, SresSipResolver,
};
use sofia_sip_ua::url::{url_sanitize, Url, UrlScheme};
use thiserror::Error;

use crate::cli_common::parse_host_port;

/// Address-family selection corresponding to upstream `-4` and `-6`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressFamily {
    /// Resolve both IPv6 and IPv4 addresses. As in upstream, IPv6 is the
    /// preferred family when neither flag is given.
    Both,
    /// Resolve only IPv4 addresses.
    Ipv4Only,
    /// Resolve only IPv6 addresses.
    Ipv6Only,
}

impl AddressFamily {
    fn allows(self, address: IpAddr) -> bool {
        match self {
            Self::Both => true,
            Self::Ipv4Only => address.is_ipv4(),
            Self::Ipv6Only => address.is_ipv6(),
        }
    }
}

/// Parsed `sip-dig` command-line options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipDigOptions {
    /// Explicit transports in command-line preference order. Empty means use
    /// RFC 3263/scheme defaults.
    pub transports: Vec<SipTransport>,
    /// Treat input URIs as SIPS URIs.
    pub force_sips: bool,
    /// Use NAPTR lookup. Default true.
    pub naptr: bool,
    /// Use SRV lookup. Default true.
    pub srv: bool,
    /// Print matching NAPTR records before endpoint results.
    pub print_records: bool,
    /// Address-family filter.
    pub family: AddressFamily,
    /// Optional recursive DNS server.
    pub dns: Option<SocketAddr>,
    /// SIP or SIPS URIs to resolve.
    pub uris: Vec<String>,
}

impl Default for SipDigOptions {
    fn default() -> Self {
        Self {
            transports: Vec::new(),
            force_sips: false,
            naptr: true,
            srv: true,
            print_records: false,
            family: AddressFamily::Both,
            dns: None,
            uris: Vec::new(),
        }
    }
}

/// Complete output from the testable command implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipDigOutput {
    /// Text written to standard output.
    pub stdout: String,
    /// Text written to standard error.
    pub stderr: String,
    /// Process exit status used by the binary wrapper.
    pub exit_code: i32,
}

/// Errors while configuring or running `sip-dig`.
#[derive(Debug, Error)]
pub enum SipDigError {
    /// A command-line value was invalid.
    #[error("{0}")]
    InvalidInput(String),
    /// Resolver initialization failed.
    #[error(transparent)]
    Resolver(#[from] SresError),
}

fn parse_transport_name(input: &str) -> Result<SipTransport, String> {
    match input.to_ascii_lowercase().as_str() {
        "udp" => Ok(SipTransport::Udp),
        "tcp" => Ok(SipTransport::Tcp),
        "tls" => Ok(SipTransport::Tls),
        "sctp" | "tls-sctp" | "tls-udp" | "tls-tcp" => {
            Err(format!("unsupported transport specifier \"{input}\""))
        }
        _ => Err(format!("unknown transport \"{input}\"")),
    }
}

/// Builds the clap command. Builder API is used because upstream preference
/// order depends on the relative positions of `--udp`, `--tcp`, and `--tls`.
#[must_use]
pub fn sip_dig_command() -> Command {
    Command::new("sip-dig")
        .about("Resolve SIP URIs using RFC 3263 DNS procedures")
        .arg(
            Arg::new("udp")
                .long("udp")
                .help("Use UDP")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("tcp")
                .long("tcp")
                .help("Use TCP")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("tls")
                .long("tls")
                .help("Use TLS")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("protocol")
                .short('p')
                .long("transport")
                .value_name("transport")
                .help("Use an explicit transport (udp, tcp, or tls)")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("sips")
                .long("sips")
                .help("Resolve input URIs as SIPS URIs")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("naptr")
                .short('n')
                .long("naptr")
                .help("Use NAPTR lookup but not SRV fallback")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("srv")
                .short('s')
                .long("srv")
                .help("Use SRV lookup but not NAPTR")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("print")
                .long("print")
                .help("Print matching NAPTR records")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("ipv4")
                .short('4')
                .help("Resolve IPv4 addresses")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("ipv6")
                .short('6')
                .help("Resolve IPv6 addresses")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("dns")
                .long("dns")
                .value_name("server[:port]")
                .help("Use a custom recursive DNS server"),
        )
        .arg(
            Arg::new("uris")
                .value_name("uri")
                .help("SIP or SIPS URI to resolve")
                .required(true)
                .num_args(1..),
        )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CliOptionEvent {
    Transport(SipTransport),
    Naptr,
    Srv,
    Ipv4,
    Ipv6,
}

fn scan_cli_option_events(
    arguments: &[std::ffi::OsString],
) -> Result<Vec<CliOptionEvent>, String> {
    let mut events = Vec::new();
    let mut positional_only = false;
    let mut index = 1;
    while index < arguments.len() {
        let argument = arguments[index].to_string_lossy();
        if positional_only {
            index += 1;
            continue;
        }
        if argument == "--" {
            positional_only = true;
            index += 1;
            continue;
        }

        if let Some(long) = argument.strip_prefix("--") {
            let (name, inline_value) = long
                .split_once('=')
                .map_or((long, None), |(name, value)| (name, Some(value)));
            match name {
                "udp" => events.push(CliOptionEvent::Transport(SipTransport::Udp)),
                "tcp" => events.push(CliOptionEvent::Transport(SipTransport::Tcp)),
                "tls" => events.push(CliOptionEvent::Transport(SipTransport::Tls)),
                "naptr" => events.push(CliOptionEvent::Naptr),
                "srv" => events.push(CliOptionEvent::Srv),
                "transport" => {
                    let value = if let Some(value) = inline_value {
                        value.to_owned()
                    } else {
                        index += 1;
                        if index >= arguments.len() {
                            break;
                        }
                        arguments[index].to_string_lossy().into_owned()
                    };
                    events.push(CliOptionEvent::Transport(parse_transport_name(&value)?));
                }
                "dns" if inline_value.is_none() => {
                    // Skip the separate nameserver value so a leading dash in
                    // it is never mistaken for another option.
                    index += 1;
                }
                _ => {}
            }
            index += 1;
            continue;
        }

        if argument.starts_with('-') && argument.len() > 1 {
            let cluster = &argument[1..];
            let mut offset = 0;
            for character in cluster.chars() {
                match character {
                    'n' => events.push(CliOptionEvent::Naptr),
                    's' => events.push(CliOptionEvent::Srv),
                    '4' => events.push(CliOptionEvent::Ipv4),
                    '6' => events.push(CliOptionEvent::Ipv6),
                    'p' => {
                        let remainder = &cluster[offset + character.len_utf8()..];
                        let value = if remainder.is_empty() {
                            index += 1;
                            if index >= arguments.len() {
                                break;
                            }
                            arguments[index].to_string_lossy().into_owned()
                        } else {
                            remainder
                                .strip_prefix('=')
                                .unwrap_or(remainder)
                                .to_owned()
                        };
                        events.push(CliOptionEvent::Transport(parse_transport_name(&value)?));
                        break;
                    }
                    _ => {}
                }
                offset += character.len_utf8();
            }
        }
        index += 1;
    }
    Ok(events)
}

/// Parses command-line arguments into [`SipDigOptions`].
pub fn parse_args<I, T>(arguments: I) -> Result<SipDigOptions, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let arguments: Vec<std::ffi::OsString> = arguments.into_iter().map(Into::into).collect();
    let matches = sip_dig_command().try_get_matches_from(arguments.clone())?;
    let validation =
        |message: String| clap::Error::raw(clap::error::ErrorKind::ValueValidation, message);

    let events = scan_cli_option_events(&arguments).map_err(validation)?;
    let mut ordered_transports = Vec::new();
    for event in &events {
        if let CliOptionEvent::Transport(transport) = event {
            if !ordered_transports.contains(transport) {
                ordered_transports.push(*transport);
            }
        }
    }

    let naptr_index = events
        .iter()
        .rposition(|event| matches!(event, CliOptionEvent::Naptr));
    let srv_index = events
        .iter()
        .rposition(|event| matches!(event, CliOptionEvent::Srv));
    let (naptr, srv) = match (naptr_index, srv_index) {
        (Some(naptr), Some(srv)) if naptr > srv => (true, false),
        (Some(_), Some(_)) => (false, true),
        (Some(_), None) => (true, false),
        (None, Some(_)) => (false, true),
        (None, None) => (true, true),
    };

    let ipv4_index = events
        .iter()
        .rposition(|event| matches!(event, CliOptionEvent::Ipv4));
    let ipv6_index = events
        .iter()
        .rposition(|event| matches!(event, CliOptionEvent::Ipv6));
    let family = match (ipv4_index, ipv6_index) {
        (Some(ipv4), Some(ipv6)) if ipv4 > ipv6 => AddressFamily::Ipv4Only,
        (Some(_), Some(_)) => AddressFamily::Ipv6Only,
        (Some(_), None) => AddressFamily::Ipv4Only,
        (None, Some(_)) => AddressFamily::Ipv6Only,
        (None, None) => AddressFamily::Both,
    };

    let dns = matches
        .get_one::<String>("dns")
        .map(|input| parse_nameserver(input))
        .transpose()
        .map_err(|error| validation(error.to_string()))?;

    let uris = matches
        .get_many::<String>("uris")
        .expect("required positional")
        .cloned()
        .collect();

    Ok(SipDigOptions {
        transports: ordered_transports,
        force_sips: matches.get_flag("sips"),
        naptr,
        srv,
        print_records: matches.get_flag("print"),
        family,
        dns,
        uris,
    })
}

/// Parses a custom nameserver as an IP endpoint, defaulting to port 53.
pub fn parse_nameserver(input: &str) -> Result<SocketAddr, SipDigError> {
    let (host, port) = parse_host_port(input, 53).map_err(SipDigError::InvalidInput)?;
    let ip = host.parse::<IpAddr>().map_err(|_| {
        SipDigError::InvalidInput(format!("DNS server must be an IP address, not `{host}`"))
    })?;
    Ok(SocketAddr::new(ip, port))
}

fn strip_ip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

fn sip_scheme(scheme: &UrlScheme) -> Option<SipScheme> {
    match scheme {
        UrlScheme::Sip => Some(SipScheme::Sip),
        UrlScheme::Sips => Some(SipScheme::Sips),
        _ => None,
    }
}

/// Converts a parsed SIP/SIPS URL into the target representation consumed by
/// `SresSipResolver`.
pub fn target_from_url(url: &Url) -> Result<SipTarget, SipDigError> {
    let scheme = sip_scheme(&url.scheme)
        .ok_or_else(|| SipDigError::InvalidInput(format!("{url}: not a SIP or SIPS URI")))?;
    let host = url
        .host
        .as_deref()
        .ok_or_else(|| SipDigError::InvalidInput(format!("{url}: URI has no host")))?;

    let mut transport = None;
    let mut resolved_host = strip_ip_brackets(host).to_owned();
    if let Some(params) = url.params.as_deref() {
        for parameter in params.split(';') {
            let lowercase = parameter.to_ascii_lowercase();
            if let Some(value) = lowercase.strip_prefix("transport=") {
                transport = Some(parse_transport_name(value).map_err(SipDigError::InvalidInput)?);
            } else if let Some(value) = lowercase.strip_prefix("maddr=") {
                resolved_host = value.to_owned();
            }
        }
    }

    let port = url
        .port
        .as_deref()
        .filter(|port| !port.is_empty())
        .map(|port| {
            port.parse::<u16>()
                .map_err(|_| SipDigError::InvalidInput(format!("{url}: invalid port")))
        })
        .transpose()?;

    Ok(SipTarget {
        scheme,
        host: resolved_host,
        port,
        transport,
    })
}

/// Parses text using `sofia-url`, applying upstream `url_sanitize()` behavior
/// so a bare host such as `example.com` is treated as a SIP URI.
pub fn target_from_text(input: &str, force_sips: bool) -> Result<SipTarget, SipDigError> {
    let mut url = Url::parse(input)
        .map_err(|error| SipDigError::InvalidInput(format!("{input}: invalid uri ({error})")))?;
    if url.scheme == UrlScheme::Unknown {
        url_sanitize(&mut url).map_err(|error| {
            SipDigError::InvalidInput(format!("{input}: invalid uri ({error})"))
        })?;
    }
    if force_sips {
        url.set_scheme(UrlScheme::Sips);
    }
    target_from_url(&url)
}

/// Builds the resolver configuration for command-line execution.
pub fn resolver_config(options: &SipDigOptions) -> Result<SresConfig, SipDigError> {
    let mut config = match SresConfig::system() {
        Ok(config) => config,
        Err(error) if options.dns.is_some() => {
            tracing::debug!(%error, "falling back to explicit DNS server without system resolver config");
            SresConfig::default()
        }
        Err(error) => return Err(error.into()),
    };
    if let Some(nameserver) = options.dns {
        config.nameservers = vec![nameserver];
    }
    if options.family == AddressFamily::Ipv4Only {
        config.inet6 = false;
    }
    Ok(config)
}

fn resolution_options(options: &SipDigOptions) -> SipResolutionOptions {
    let mut resolution = SipResolutionOptions::default()
        .naptr(options.naptr)
        .srv(options.srv);
    if !options.transports.is_empty() {
        resolution = resolution.transports(options.transports.clone());
    }
    resolution
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

fn service_is_sip_naptr(service: &str) -> bool {
    starts_with_ignore_ascii_case(service, "SIP+")
        || starts_with_ignore_ascii_case(service, "SIPS+")
}

fn naptr_service_matches_scheme(scheme: SipScheme, service: &str) -> bool {
    match scheme {
        SipScheme::Sip => service_is_sip_naptr(service),
        SipScheme::Sips => starts_with_ignore_ascii_case(service, "SIPS+"),
    }
}

async fn has_scheme_relevant_naptr(
    resolver: &SresSipResolver,
    target: &SipTarget,
) -> Result<bool, SresError> {
    let records = match resolver
        .resolver()
        .resolve(&target.host, RecordType::Naptr)
        .await
    {
        Ok(records) => records,
        Err(error) if error.is_no_such_name() || error.is_no_data() => return Ok(false),
        Err(error) => return Err(error),
    };
    Ok(records.iter().any(|record| match &record.data {
        RData::Naptr { services, .. } => naptr_service_matches_scheme(target.scheme, services),
        _ => false,
    }))
}

async fn resolve_ip_addresses(
    resolver: &SresSipResolver,
    host: &str,
) -> Result<Vec<(IpAddr, String)>, SresError> {
    let mut addresses = Vec::<(IpAddr, String)>::new();
    let mut first_error = None;
    let mut family_errors = 0;
    let families = if resolver.resolver().config().inet6 {
        [RecordType::Aaaa, RecordType::A].as_slice()
    } else {
        [RecordType::A].as_slice()
    };

    for qtype in families {
        match resolver.resolver().resolve(host, *qtype).await {
            Ok(records) => {
                for record in records {
                    let (address, canonical) = match &record.data {
                        RData::A(address) => (IpAddr::V4(*address), record.name.clone()),
                        RData::Aaaa(address) => (IpAddr::V6(*address), record.name.clone()),
                        _ => continue,
                    };
                    let canonical = canonical.trim_end_matches('.').to_owned();
                    if !addresses.iter().any(|(existing, _)| *existing == address) {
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

async fn resolve_tls_direct_fallback(
    resolver: &SresSipResolver,
    target: &SipTarget,
) -> Result<Vec<SipResolvedTarget>, SresError> {
    let port = target
        .port
        .unwrap_or_else(|| SipTransport::Tls.default_port());
    if let Ok(address) = target.host.parse::<IpAddr>() {
        return Ok(vec![SipResolvedTarget {
            address: SocketAddr::new(address, port),
            transport: SipTransport::Tls,
            canonical_name: Some(strip_ip_brackets(&target.host).to_owned()),
            source: SipResolutionSource::Numeric,
            priority: None,
            weight: None,
        }]);
    }

    let addresses = resolve_ip_addresses(resolver, &target.host).await?;
    let results = addresses
        .into_iter()
        .map(|(address, canonical)| SipResolvedTarget {
            address: SocketAddr::new(address, port),
            transport: SipTransport::Tls,
            canonical_name: Some(canonical),
            source: SipResolutionSource::Address,
            priority: None,
            weight: None,
        })
        .collect::<Vec<_>>();
    if results.is_empty() {
        Err(SresError::NoData {
            name: target.host.clone(),
            record_type: "A/AAAA",
        })
    } else {
        Ok(results)
    }
}

async fn resolve_endpoints(
    resolver: &SresSipResolver,
    target: &SipTarget,
    options: &SipDigOptions,
    resolution: &SipResolutionOptions,
) -> Result<Vec<SipResolvedTarget>, SresError> {
    let result = resolver
        .resolve_target_with_options(target, resolution)
        .await;
    let Err(SresError::NoTransport(_)) = &result else {
        return result;
    };

    // `sofia-sresolv` intentionally models upstream's UDP/TCP-only direct
    // fallback. When the user selected exactly TLS, honor that preference for
    // the RFC 3263 direct fallback here instead of reporting a nonexistent
    // transport. Do not bypass a scheme-relevant NAPTR answer: such an answer
    // is authoritative for the available SIP services.
    let tls_only = options.transports.len() == 1 && options.transports[0] == SipTransport::Tls;
    if !tls_only || target.transport.is_some() {
        return result;
    }
    let direct_allowed = target.port.is_some()
        || target.host.parse::<IpAddr>().is_ok()
        || !resolution.naptr
        || !has_scheme_relevant_naptr(resolver, target).await?;
    if direct_allowed {
        resolve_tls_direct_fallback(resolver, target).await
    } else {
        result
    }
}

fn endpoint_weight_data(
    results: &[SipResolvedTarget],
) -> (HashMap<usize, u32>, HashMap<usize, f64>) {
    let mut preferences = HashMap::new();
    let mut weights = HashMap::new();
    // Upstream increments the displayed preference independently for each
    // SRV priority group it processes. Since transports are queried in
    // separate groups, identical priority numbers on different transports
    // still receive sequential preferences rather than merging into one rank.
    let mut priority_ranks = HashMap::<(SipTransport, u16), u32>::new();
    let mut next_priority_rank = 1u32;
    for result in results {
        if let Some(priority) = result.priority {
            priority_ranks
                .entry((result.transport, priority))
                .or_insert_with(|| {
                    let rank = next_priority_rank;
                    next_priority_rank = next_priority_rank.saturating_add(1);
                    rank
                });
        }
    }

    type SrvTargetKey = (SipTransport, u16, u16, Option<String>, u16);
    let mut srv_weights = HashMap::<SrvTargetKey, u16>::new();
    let mut srv_address_counts = HashMap::<SrvTargetKey, usize>::new();
    let mut srv_transports = Vec::new();
    for result in results {
        if let (Some(priority), Some(weight)) = (result.priority, result.weight) {
            let key = (
                result.transport,
                priority,
                weight,
                result.canonical_name.clone(),
                result.address.port(),
            );
            // Multiple A/AAAA results for one SRV target are alternative
            // addresses for the same weighted server, not independent SRV
            // records contributing weight to the priority group.
            srv_weights.entry(key.clone()).or_insert(weight);
            *srv_address_counts.entry(key).or_insert(0) += 1;
            if !srv_transports.contains(&result.transport) {
                srv_transports.push(result.transport);
            }
        }
    }
    let mut srv_weight_totals = HashMap::<(SipTransport, u16), u64>::new();
    let mut srv_group_target_counts = HashMap::<(SipTransport, u16), usize>::new();
    for ((transport, priority, _, _, _), weight) in &srv_weights {
        *srv_weight_totals
            .entry((*transport, *priority))
            .or_insert(0) += u64::from(*weight);
        *srv_group_target_counts
            .entry((*transport, *priority))
            .or_insert(0) += 1;
    }
    let srv_transport_count = srv_transports.len().max(1) as f64;

    let direct_count = results
        .iter()
        .filter(|result| result.priority.is_none() && result.source != SipResolutionSource::Numeric)
        .count();

    for (index, result) in results.iter().enumerate() {
        let preference = if result.source == SipResolutionSource::Numeric {
            u32::try_from(index + 1).unwrap_or(u32::MAX)
        } else if let Some(priority) = result.priority {
            priority_ranks
                .get(&(result.transport, priority))
                .copied()
                .unwrap_or(1)
        } else {
            1
        };
        preferences.insert(index, preference);

        let weight = if result.source == SipResolutionSource::Numeric {
            1.0
        } else if let (Some(priority), Some(weight)) = (result.priority, result.weight) {
            let total = srv_weight_totals
                .get(&(result.transport, priority))
                .copied()
                .unwrap_or(0);
            let addresses = srv_address_counts
                .get(&(
                    result.transport,
                    priority,
                    weight,
                    result.canonical_name.clone(),
                    result.address.port(),
                ))
                .copied()
                .unwrap_or(1)
                .max(1);
            if total == 0 {
                let target_count = srv_group_target_counts
                    .get(&(result.transport, priority))
                    .copied()
                    .unwrap_or(1)
                    .max(1);
                1.0 / target_count as f64 / addresses as f64 / srv_transport_count
            } else {
                f64::from(weight) / total as f64 / addresses as f64 / srv_transport_count
            }
        } else {
            1.0 / direct_count.max(1) as f64
        };
        weights.insert(index, weight);
    }

    (preferences, weights)
}

/// Formats resolved endpoints using upstream's indented
/// `preference weight transport port address` rows.
#[must_use]
pub fn format_targets(results: &[SipResolvedTarget]) -> String {
    let (preferences, weights) = endpoint_weight_data(results);
    let mut output = String::new();
    for (index, result) in results.iter().enumerate() {
        let _ = writeln!(
            output,
            "\t{} {:.3} {} {} {}",
            preferences.get(&index).copied().unwrap_or(1),
            weights.get(&index).copied().unwrap_or(1.0),
            result.transport.as_str(),
            result.address.port(),
            result.address.ip()
        );
    }
    output
}

fn terminal_safe(input: &str) -> String {
    let mut output = String::new();
    for character in input.chars() {
        if character.is_control() {
            let _ = write!(output, "\\u{{{:x}}}", character as u32);
        } else {
            output.push(character);
        }
    }
    output
}

fn format_naptr_records(records: &[sofia_sip_ua::sresolv::ResourceRecord]) -> String {
    let mut output = String::new();
    for record in records {
        let RData::Naptr {
            order,
            preference,
            flags,
            services,
            regexp,
            replacement,
        } = &record.data
        else {
            continue;
        };
        let _ = writeln!(output, "{}", terminal_safe(&record.name));
        let _ = writeln!(
            output,
            "\t{} IN NAPTR {} {} \"{}\" \"{}\" \"{}\" {}",
            record.ttl,
            order,
            preference,
            terminal_safe(flags),
            terminal_safe(services),
            terminal_safe(regexp),
            terminal_safe(replacement)
        );
    }
    output
}

async fn print_naptr_records(resolver: &SresSipResolver, target: &SipTarget, output: &mut String) {
    if let Ok(records) = resolver
        .resolver()
        .resolve(&target.host, RecordType::Naptr)
        .await
    {
        output.push_str(&format_naptr_records(&records));
    }
}

/// Resolves all URIs using an already constructed SIP resolver. Keeping the
/// resolver injectable makes the network behavior loopback-testable without
/// changing the production command-line path.
pub async fn execute_with_resolver(
    options: &SipDigOptions,
    resolver: &SresSipResolver,
) -> SipDigOutput {
    let multiple = options.uris.len() > 1;
    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut exit_code = 0;
    let base_resolution = resolution_options(options);

    for input in &options.uris {
        if multiple {
            let _ = writeln!(stdout, "{input}");
        }

        let target = match target_from_text(input, options.force_sips) {
            Ok(target) => target,
            Err(error) => {
                let _ = writeln!(stderr, "{input}: invalid uri");
                tracing::debug!(%error, uri = %input, "invalid sip-dig URI");
                exit_code = 1;
                continue;
            }
        };

        let numeric_host = target.host.parse::<IpAddr>().is_ok();
        if options.print_records
            && options.naptr
            && target.port.is_none()
            && target.transport.is_none()
            && !numeric_host
        {
            print_naptr_records(resolver, &target, &mut stdout).await;
        }

        let resolution = if target.transport.is_some() {
            // RFC 3263 skips NAPTR when the URI explicitly selects a
            // transport; start at the transport-specific SRV lookup instead.
            base_resolution.clone().naptr(false)
        } else {
            base_resolution.clone()
        };
        match resolve_endpoints(resolver, &target, options, &resolution).await {
            Ok(results) => {
                let results = results
                    .into_iter()
                    .filter(|result| options.family.allows(result.address.ip()))
                    .collect::<Vec<_>>();
                if results.is_empty() {
                    let _ = writeln!(stderr, "{input}: not found");
                    exit_code = 1;
                } else {
                    stdout.push_str(&format_targets(&results));
                }
            }
            Err(error) => {
                let _ = writeln!(stderr, "{input}: not found");
                tracing::debug!(%error, uri = %input, "SIP resolution failed");
                exit_code = 1;
            }
        }
    }

    SipDigOutput {
        stdout,
        stderr,
        exit_code,
    }
}

/// Executes `sip-dig` using the system resolver or the optional `--dns`
/// recursive server.
pub async fn execute(options: &SipDigOptions) -> Result<SipDigOutput, SipDigError> {
    let config = resolver_config(options)?;
    let resolver = SresResolver::new(config)?;
    let sip_resolver = SresSipResolver::new(resolver);
    Ok(execute_with_resolver(options, &sip_resolver).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse<const N: usize>(arguments: [&str; N]) -> SipDigOptions {
        parse_args(arguments).unwrap()
    }

    #[test]
    fn parses_transports_in_command_line_order() {
        let options = parse(["sip-dig", "--tls", "--tcp", "--udp", "sip:example.com"]);
        assert_eq!(
            options.transports,
            vec![SipTransport::Tls, SipTransport::Tcp, SipTransport::Udp]
        );
    }

    #[test]
    fn combined_short_flags_and_transport_values_keep_command_order() {
        let combined = parse(["sip-dig", "-n6", "sip:example.com"]);
        assert!(combined.naptr);
        assert!(!combined.srv);
        assert_eq!(combined.family, AddressFamily::Ipv6Only);

        let transport_first = parse([
            "sip-dig",
            "--transport=tcp",
            "--udp",
            "sip:example.com",
        ]);
        assert_eq!(
            transport_first.transports,
            vec![SipTransport::Tcp, SipTransport::Udp]
        );
        let udp_first = parse([
            "sip-dig",
            "--udp",
            "--transport=tcp",
            "sip:example.com",
        ]);
        assert_eq!(
            udp_first.transports,
            vec![SipTransport::Udp, SipTransport::Tcp]
        );
        let clustered = parse(["sip-dig", "-ptls", "--udp", "sip:example.com"]);
        assert_eq!(
            clustered.transports,
            vec![SipTransport::Tls, SipTransport::Udp]
        );
    }

    #[test]
    fn naptr_and_srv_flags_select_exclusive_lookup_modes() {
        let naptr = parse(["sip-dig", "--naptr", "sip:example.com"]);
        assert!(naptr.naptr);
        assert!(!naptr.srv);
        let srv = parse(["sip-dig", "--srv", "sip:example.com"]);
        assert!(!srv.naptr);
        assert!(srv.srv);
        let short_naptr = parse(["sip-dig", "-n", "sip:example.com"]);
        assert!(short_naptr.naptr);
        assert!(!short_naptr.srv);
    }

    #[test]
    fn later_address_family_flag_wins() {
        assert_eq!(
            parse(["sip-dig", "-4", "-6", "sip:example.com"]).family,
            AddressFamily::Ipv6Only
        );
        assert_eq!(
            parse(["sip-dig", "-6", "-4", "sip:example.com"]).family,
            AddressFamily::Ipv4Only
        );
    }

    #[test]
    fn custom_nameserver_defaults_to_port_53() {
        assert_eq!(
            parse_nameserver("127.0.0.1").unwrap(),
            "127.0.0.1:53".parse().unwrap()
        );
        assert_eq!(
            parse_nameserver("[::1]:5353").unwrap(),
            "[::1]:5353".parse().unwrap()
        );
        assert!(parse_nameserver("localhost").is_err());
    }

    #[test]
    fn target_uses_transport_and_maddr_parameters() {
        let target = target_from_text(
            "sip:alice@example.com;transport=tcp;maddr=proxy.example.com",
            false,
        )
        .unwrap();
        assert_eq!(target.scheme, SipScheme::Sip);
        assert_eq!(target.host, "proxy.example.com");
        assert_eq!(target.transport, Some(SipTransport::Tcp));
    }

    #[test]
    fn bare_host_is_sanitized_as_sip_uri() {
        let target = target_from_text("example.com", false).unwrap();
        assert_eq!(target.scheme, SipScheme::Sip);
        assert_eq!(target.host, "example.com");
    }

    #[test]
    fn force_sips_changes_scheme() {
        let target = target_from_text("sip:example.com", true).unwrap();
        assert_eq!(target.scheme, SipScheme::Sips);
    }

    fn srv_result_for(
        ip: &str,
        target: &str,
        transport: SipTransport,
        priority: u16,
    ) -> SipResolvedTarget {
        SipResolvedTarget {
            address: format!("{ip}:5070").parse().unwrap(),
            transport,
            canonical_name: Some(target.to_owned()),
            source: SipResolutionSource::Srv,
            priority: Some(priority),
            weight: Some(100),
        }
    }

    fn srv_result(ip: &str, target: &str, weight: u16) -> SipResolvedTarget {
        let mut result = srv_result_for(ip, target, SipTransport::Udp, 10);
        result.weight = Some(weight);
        result
    }

    #[test]
    fn multihomed_srv_target_contributes_weight_once() {
        let results = vec![
            srv_result("127.0.0.1", "a.example.com", 100),
            srv_result("127.0.0.2", "a.example.com", 100),
            srv_result("127.0.0.3", "b.example.com", 100),
        ];
        assert_eq!(
            format_targets(&results),
            "\t1 0.250 udp 5070 127.0.0.1\n\
             \t1 0.250 udp 5070 127.0.0.2\n\
             \t1 0.500 udp 5070 127.0.0.3\n"
        );
    }

    #[test]
    fn zero_weight_srv_targets_share_the_priority_group_equally() {
        let results = vec![
            srv_result("127.0.0.1", "a.example.com", 0),
            srv_result("127.0.0.2", "b.example.com", 0),
        ];
        assert_eq!(
            format_targets(&results),
            "\t1 0.500 udp 5070 127.0.0.1\n\
             \t1 0.500 udp 5070 127.0.0.2\n"
        );
    }

    #[test]
    fn same_srv_priority_on_separate_transports_gets_sequential_ranks() {
        let results = vec![
            srv_result_for(
                "127.0.0.1",
                "udp-primary.example.com",
                SipTransport::Udp,
                10,
            ),
            srv_result_for("127.0.0.2", "udp-backup.example.com", SipTransport::Udp, 20),
            srv_result_for(
                "127.0.0.3",
                "tcp-primary.example.com",
                SipTransport::Tcp,
                10,
            ),
        ];
        let output = format_targets(&results);
        assert_eq!(
            output,
            "\t1 0.500 udp 5070 127.0.0.1\n\
             \t2 0.500 udp 5070 127.0.0.2\n\
             \t3 0.500 tcp 5070 127.0.0.3\n"
        );
    }

    #[test]
    fn naptr_printing_escapes_terminal_control_characters() {
        let records = vec![sofia_sip_ua::sresolv::ResourceRecord::new(
            "example.com.",
            60,
            RData::Naptr {
                order: 100,
                preference: 10,
                flags: "s".to_owned(),
                services: "SIP+D2U".to_owned(),
                regexp: "\u{1b}[2J".to_owned(),
                replacement: "_sip._udp.example.com.".to_owned(),
            },
        )];
        let output = format_naptr_records(&records);
        assert!(!output.contains('\u{1b}'), "{output:?}");
        assert!(output.contains("\\u{1b}[2J"), "{output}");
    }

    #[test]
    fn numeric_results_match_upstream_weight_and_preferences() {
        let results = vec![
            SipResolvedTarget {
                address: "127.0.0.1:5060".parse().unwrap(),
                transport: SipTransport::Udp,
                canonical_name: Some("127.0.0.1".to_owned()),
                source: SipResolutionSource::Numeric,
                priority: None,
                weight: None,
            },
            SipResolvedTarget {
                address: "127.0.0.1:5060".parse().unwrap(),
                transport: SipTransport::Tcp,
                canonical_name: Some("127.0.0.1".to_owned()),
                source: SipResolutionSource::Numeric,
                priority: None,
                weight: None,
            },
        ];
        assert_eq!(
            format_targets(&results),
            "\t1 1.000 udp 5060 127.0.0.1\n\t2 1.000 tcp 5060 127.0.0.1\n"
        );
    }
}
