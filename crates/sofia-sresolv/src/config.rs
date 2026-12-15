//! Resolver configuration and `/etc/hosts` parsing.
//!
//! The parser implements Sofia's `resolv.conf` subset: `nameserver`,
//! `domain`, `search`, `port`, and BIND-style `options` including `ndots`,
//! `timeout`, `attempts`, `rotate`, `check-names`, `ip6-dotint`, and the
//! Sofia-specific `edns0` switch.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use crate::domain::{canonicalize_domain, validate_domain};
use crate::error::SresError;

/// Sofia's maximum number of configured nameservers.
pub const MAX_NAMESERVERS: usize = 6;
/// Sofia's maximum number of search domains.
pub const MAX_SEARCH_DOMAINS: usize = 6;
/// Sofia's default initial retry timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(1);
/// Sofia's default maximum retry count.
pub const DEFAULT_ATTEMPTS: usize = 6;

fn normalize_hosts_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Parsed contents of a hosts file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hosts {
    by_name: HashMap<String, Vec<IpAddr>>,
}

impl Hosts {
    /// Parses hosts-file text. Blank lines, comments, malformed lines, and
    /// names without addresses are ignored, matching the forgiving behavior
    /// of system hosts-file parsers.
    pub fn parse(input: &str) -> Self {
        let mut hosts = Self::default();
        for line in input.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut fields = line.split_whitespace();
            let Some(address_text) = fields.next() else {
                continue;
            };
            let Ok(address) = address_text.parse::<IpAddr>() else {
                continue;
            };
            for name in fields {
                hosts.insert(address, name);
            }
        }
        hosts
    }

    /// Reads and parses a hosts file. A missing file produces an empty hosts
    /// database; other I/O errors are returned as configuration errors.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, SresError> {
        match fs::read_to_string(path.as_ref()) {
            Ok(contents) => Ok(Self::parse(&contents)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(SresError::Config(format!(
                "cannot read {}: {error}",
                path.as_ref().display()
            ))),
        }
    }

    /// Adds one address/name association. Duplicate associations are ignored
    /// while preserving hosts-file ordering for multiple addresses.
    pub fn insert(&mut self, address: IpAddr, name: &str) {
        let normalized = normalize_hosts_name(name);
        if normalized.is_empty() {
            return;
        }
        let addresses = self.by_name.entry(normalized).or_default();
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }

    /// Looks up all addresses assigned to a host name. Lookups are
    /// case-insensitive and accept either a final-dot or no-final-dot form.
    pub fn lookup(&self, name: &str) -> Option<&[IpAddr]> {
        self.by_name
            .get(&normalize_hosts_name(name))
            .map(Vec::as_slice)
    }

    /// Returns all addresses of the requested family assigned to a host name.
    pub fn lookup_family(&self, name: &str, ipv6: bool) -> Vec<IpAddr> {
        self.lookup(name)
            .unwrap_or(&[])
            .iter()
            .copied()
            .filter(|address| address.is_ipv6() == ipv6)
            .collect()
    }

    /// Number of distinct host names in the database.
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// Returns true when the database has no entries.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

/// Resolver configuration parsed from `resolv.conf` or constructed
/// programmatically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SresConfig {
    /// DNS servers, including their destination ports.
    pub nameservers: Vec<SocketAddr>,
    /// Search domains in resolver order. Names are canonicalized lowercase
    /// with a trailing dot.
    pub search_domains: Vec<String>,
    /// Number of dots at which an unqualified name is first tried as absolute.
    pub ndots: usize,
    /// Initial per-query timeout. Retries use exponential backoff.
    pub timeout: Duration,
    /// Maximum number of attempts per nameserver.
    pub attempts: usize,
    /// Whether nameserver selection rotates between queries.
    pub rotate: bool,
    /// Parsed strict input-name checking preference. Sofia retains this
    /// option for configuration compatibility; this implementation always
    /// applies the documented ASCII input validation.
    pub check_names: bool,
    /// Whether IPv6 lookups are enabled.
    pub inet6: bool,
    /// Use Sofia/BIND compatibility suffix `ip6.int` for reverse IPv6 lookups.
    pub ip6_dotint: bool,
    /// Whether EDNS0 use is enabled. EDNS0 is currently not needed by the SIP
    /// resolution path, but the option is preserved for configuration parity.
    pub edns0: bool,
    /// Local host-file entries consulted before DNS.
    pub hosts: Hosts,
}

impl Default for SresConfig {
    fn default() -> Self {
        Self {
            nameservers: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)],
            search_domains: Vec::new(),
            ndots: 1,
            timeout: DEFAULT_TIMEOUT,
            attempts: DEFAULT_ATTEMPTS,
            rotate: false,
            check_names: true,
            inet6: true,
            ip6_dotint: false,
            edns0: true,
            hosts: Hosts::default(),
        }
    }
}

impl SresConfig {
    /// Starts a programmatic configuration builder.
    pub fn builder() -> SresConfigBuilder {
        SresConfigBuilder::new()
    }

    /// Parses `resolv.conf` text without consulting process environment
    /// variables. This pure form is used by tests.
    pub fn parse_resolv_conf(input: &str) -> Result<Self, SresError> {
        Self::parse_resolv_conf_with_env(input, None, None, None)
    }

    /// Reads and parses `path`. As in upstream Sofia, a missing or unreadable
    /// file is not fatal: the default local nameserver is used.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, SresError> {
        let contents = fs::read_to_string(path.as_ref()).unwrap_or_default();
        Self::parse_resolv_conf_with_env(
            &contents,
            std::env::var("LOCALDOMAIN").ok().as_deref(),
            std::env::var("RES_OPTIONS").ok().as_deref(),
            std::env::var("SRES_OPTIONS").ok().as_deref(),
        )
    }

    /// Loads the system `/etc/resolv.conf` and `/etc/hosts` configuration.
    pub fn system() -> Result<Self, SresError> {
        let mut config = Self::from_file("/etc/resolv.conf")?;
        config.hosts = Hosts::from_file("/etc/hosts")?;
        Ok(config)
    }

    /// Parses `resolv.conf` text with explicit environment overrides. This is
    /// public primarily to make precedence behavior deterministic in tests.
    pub fn parse_resolv_conf_with_env(
        input: &str,
        localdomain: Option<&str>,
        res_options: Option<&str>,
        sres_options: Option<&str>,
    ) -> Result<Self, SresError> {
        let mut config = Self {
            nameservers: Vec::new(),
            ..Self::default()
        };
        let mut nameserver_ips = Vec::new();
        let mut port = 53_u16;
        let mut domain = None::<String>;
        let mut search = None::<String>;

        for line in input.lines() {
            let line = line
                .split(['#', ';'])
                .next()
                .unwrap_or("")
                .trim_end_matches([' ', '\t', '\r']);
            let line = line.trim_start_matches([' ', '\t']);
            if line.is_empty() {
                continue;
            }
            let mut parts = line.splitn(2, char::is_whitespace);
            let keyword = parts.next().unwrap_or("");
            let value = parts.next().map(str::trim).unwrap_or("");
            if keyword.eq_ignore_ascii_case("nameserver") {
                if nameserver_ips.len() < MAX_NAMESERVERS {
                    if let Some(address) = parse_nameserver_address(value) {
                        nameserver_ips.push(address);
                    }
                }
            } else if keyword.eq_ignore_ascii_case("domain") {
                if localdomain.is_none() && !value.is_empty() {
                    search = None;
                    domain = Some(value.to_owned());
                }
            } else if keyword.eq_ignore_ascii_case("search") {
                if localdomain.is_none() && !value.is_empty() {
                    domain = None;
                    search = Some(value.to_owned());
                }
            } else if keyword.eq_ignore_ascii_case("port") {
                if let Ok(parsed) = value.parse::<u16>() {
                    port = parsed;
                }
            } else if keyword.eq_ignore_ascii_case("options") {
                parse_options(&mut config, value);
            }
        }

        let search_source = localdomain.map(str::to_owned).or_else(|| search.or(domain));
        if let Some(search_source) = search_source {
            for candidate in search_source.split_whitespace().take(MAX_SEARCH_DOMAINS) {
                if validate_domain(candidate).is_ok() {
                    config.search_domains.push(canonicalize_domain(candidate)?);
                }
            }
        }

        if let Some(options) = res_options {
            parse_options(&mut config, options);
        }
        if let Some(options) = sres_options {
            parse_options(&mut config, options);
        }

        if nameserver_ips.is_empty() {
            nameserver_ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        config.nameservers = nameserver_ips
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect();
        config.attempts = config.attempts.max(1);
        Ok(config)
    }
}

fn parse_nameserver_address(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    if let Ok(address) = value.parse::<IpAddr>() {
        return Some(address);
    }
    if value.starts_with('[') && value.ends_with(']') {
        return value[1..value.len() - 1].parse::<IpAddr>().ok();
    }
    None
}

fn parse_u16_option(value: &str) -> Option<u16> {
    value.parse::<u16>().ok()
}

fn parse_options(config: &mut SresConfig, value: &str) {
    for token in value.split_whitespace() {
        let (name, argument) = token.split_once(':').unwrap_or((token, ""));
        match name.to_ascii_lowercase().as_str() {
            "debug" | "inet6" => {
                if name.eq_ignore_ascii_case("inet6") {
                    config.inet6 = true;
                }
            }
            "no-debug" => {}
            "no-inet6" => config.inet6 = false,
            "ndots" => {
                if let Some(parsed) = parse_u16_option(argument) {
                    config.ndots = usize::from(parsed);
                }
            }
            "timeout" => {
                if let Some(parsed) = parse_u16_option(argument) {
                    config.timeout = Duration::from_secs(u64::from(parsed.max(1)));
                }
            }
            "attempts" => {
                if let Some(parsed) = parse_u16_option(argument) {
                    config.attempts = usize::from(parsed.max(1));
                }
            }
            "rotate" => config.rotate = true,
            "no-rotate" => config.rotate = false,
            "check-names" => config.check_names = true,
            "no-check-names" => config.check_names = false,
            "ip6-dotint" => config.ip6_dotint = true,
            "no-ip6-dotint" => config.ip6_dotint = false,
            "ip6-bytestring" => {}
            "no-ip6-bytestring" => {}
            "edns0" => config.edns0 = true,
            "no-edns0" => config.edns0 = false,
            _ => {}
        }
    }
}

/// Programmatic resolver-configuration builder.
#[derive(Clone, Debug)]
pub struct SresConfigBuilder {
    config: SresConfig,
}

impl Default for SresConfigBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl SresConfigBuilder {
    /// Creates a builder with Sofia defaults but no implicit nameserver.
    pub fn new() -> Self {
        Self {
            config: SresConfig {
                nameservers: Vec::new(),
                ..SresConfig::default()
            },
        }
    }

    /// Adds a DNS server socket address.
    pub fn nameserver(mut self, nameserver: SocketAddr) -> Self {
        if self.config.nameservers.len() < MAX_NAMESERVERS {
            self.config.nameservers.push(nameserver);
        }
        self
    }

    /// Replaces all DNS server socket addresses.
    pub fn nameservers(mut self, nameservers: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.config.nameservers = nameservers.into_iter().take(MAX_NAMESERVERS).collect();
        self
    }

    /// Adds a search domain.
    pub fn search_domain(mut self, domain: impl AsRef<str>) -> Result<Self, SresError> {
        if self.config.search_domains.len() < MAX_SEARCH_DOMAINS {
            self.config
                .search_domains
                .push(canonicalize_domain(domain.as_ref())?);
        }
        Ok(self)
    }

    /// Sets the initial timeout.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.config.timeout = timeout;
        self
    }

    /// Sets the maximum number of attempts per nameserver.
    pub fn attempts(mut self, attempts: usize) -> Self {
        self.config.attempts = attempts.max(1);
        self
    }

    /// Sets `ndots` search behavior.
    pub fn ndots(mut self, ndots: usize) -> Self {
        self.config.ndots = ndots;
        self
    }

    /// Enables or disables nameserver rotation.
    pub fn rotate(mut self, rotate: bool) -> Self {
        self.config.rotate = rotate;
        self
    }

    /// Enables or disables IPv6 lookups.
    pub fn inet6(mut self, inet6: bool) -> Self {
        self.config.inet6 = inet6;
        self
    }

    /// Enables or disables strict input-name checking.
    pub fn check_names(mut self, check_names: bool) -> Self {
        self.config.check_names = check_names;
        self
    }

    /// Selects the legacy `ip6.int` reverse-lookup suffix.
    pub fn ip6_dotint(mut self, ip6_dotint: bool) -> Self {
        self.config.ip6_dotint = ip6_dotint;
        self
    }

    /// Enables or disables EDNS0 configuration state.
    pub fn edns0(mut self, edns0: bool) -> Self {
        self.config.edns0 = edns0;
        self
    }

    /// Adds one hosts-file-style static name/address association.
    pub fn hosts_entry(mut self, address: IpAddr, name: &str) -> Self {
        self.config.hosts.insert(address, name);
        self
    }

    /// Replaces the hosts database.
    pub fn hosts(mut self, hosts: Hosts) -> Self {
        self.config.hosts = hosts;
        self
    }

    /// Builds the configuration. If no nameserver was explicitly supplied,
    /// Sofia's default local nameserver is restored.
    pub fn build(mut self) -> SresConfig {
        if self.config.nameservers.is_empty() {
            self.config
                .nameservers
                .push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53));
        }
        self.config
    }

    /// Returns the in-progress configuration for inspection.
    pub fn as_config(&self) -> &SresConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn resolv_conf_parser_matches_upstream_directives() {
        let config = SresConfig::parse_resolv_conf(
            "# comment\n\
             nameserver 192.0.2.53 ; inline\n\
             nameserver 2001:db8::53\n\
             nameserver bad-address\n\
             domain ignored.example\n\
             search example.com example.net\n\
             port 5353\n\
             options ndots:2 timeout:3 attempts:2 rotate no-check-names ip6-dotint no-edns0\n",
        )
        .unwrap();

        assert_eq!(
            config.nameservers,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 5353),
                SocketAddr::new(
                    IpAddr::V6("2001:db8::53".parse::<Ipv6Addr>().unwrap()),
                    5353
                ),
            ]
        );
        assert_eq!(
            config.search_domains,
            vec!["example.com.".to_owned(), "example.net.".to_owned()]
        );
        assert_eq!(config.ndots, 2);
        assert_eq!(config.timeout, Duration::from_secs(3));
        assert_eq!(config.attempts, 2);
        assert!(config.rotate);
        assert!(!config.check_names);
        assert!(config.ip6_dotint);
        assert!(!config.edns0);
    }

    #[test]
    fn localdomain_and_environment_options_override_file_settings() {
        let config = SresConfig::parse_resolv_conf_with_env(
            "search file.example\noptions timeout:8 attempts:5\n",
            Some("env.example"),
            Some("timeout:3"),
            Some("attempts:2 no-rotate"),
        )
        .unwrap();
        assert_eq!(config.search_domains, vec!["env.example.".to_owned()]);
        assert_eq!(config.timeout, Duration::from_secs(3));
        assert_eq!(config.attempts, 2);
    }

    #[test]
    fn invalid_nameservers_are_ignored_and_loopback_is_default() {
        let config = SresConfig::parse_resolv_conf("nameserver 1.1.1.1.1\n").unwrap();
        assert_eq!(
            config.nameservers,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)]
        );
    }

    #[test]
    fn hosts_parser_supports_aliases_comments_and_ipv6() {
        let hosts = Hosts::parse(
            "# comment\n\
             192.0.2.10 host.example.com alias.example.com # trailing\n\
             2001:db8::10 host.example.com\n\
             invalid-line\n",
        );
        assert_eq!(
            hosts.lookup("HOST.example.com."),
            Some(
                &[
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    IpAddr::V6("2001:db8::10".parse().unwrap()),
                ][..]
            )
        );
        assert_eq!(
            hosts.lookup("alias.example.com"),
            Some(&[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))][..])
        );
        assert_eq!(hosts.len(), 2);
    }

    #[test]
    fn builder_creates_programmatic_test_configuration() {
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 15353);
        let config = SresConfig::builder()
            .nameserver(server)
            .search_domain("Example.COM")
            .unwrap()
            .timeout(Duration::from_millis(25))
            .attempts(2)
            .ndots(2)
            .rotate(true)
            .hosts_entry(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)), "local.example")
            .build();

        assert_eq!(config.nameservers, vec![server]);
        assert_eq!(config.search_domains, vec!["example.com.".to_owned()]);
        assert_eq!(config.timeout, Duration::from_millis(25));
        assert_eq!(config.attempts, 2);
        assert_eq!(config.ndots, 2);
        assert!(config.rotate);
        assert_eq!(
            config.hosts.lookup("local.example"),
            Some(&[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))][..])
        );
    }
}
