//! Socket-address and local-interface helpers.
//!
//! Rust's [`SocketAddr`] already provides ownership-safe storage for IPv4
//! and IPv6 socket addresses.  This module adds Sofia's comparison,
//! wildcard-matching, IPv4-mapped canonicalization, resolution, and address
//! scope behavior on top of those standard types.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

use tokio::net::{lookup_host, ToSocketAddrs};

use crate::error::{Result, SuError};

fn ipv4_mapped(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = ip.octets();
    if octets[0..10] == [0; 10] && octets[10] == 0xff && octets[11] == 0xff {
        Some(Ipv4Addr::new(
            octets[12], octets[13], octets[14], octets[15],
        ))
    } else {
        None
    }
}

fn ipv4_compatible(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let octets = ip.octets();
    let embedded = u32::from_be_bytes([octets[12], octets[13], octets[14], octets[15]]);
    if octets[0..12] == [0; 12] && embedded > 1 {
        Some(Ipv4Addr::from(embedded))
    } else {
        None
    }
}

/// Returns true when `ip` is an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`).
pub fn su_is_v4_mapped(ip: Ipv6Addr) -> bool {
    ipv4_mapped(ip).is_some()
}

/// Returns true when `ip` is an IPv4-compatible IPv6 address (`::a.b.c.d`)
/// other than the unspecified and loopback addresses.
pub fn su_is_v4_compatible(ip: Ipv6Addr) -> bool {
    ipv4_compatible(ip).is_some()
}

/// Returns the embedded IPv4 address for either an IPv4-mapped or an
/// IPv4-compatible IPv6 address.
pub fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    ipv4_mapped(ip).or_else(|| ipv4_compatible(ip))
}

/// Canonically converts IPv4-mapped or IPv4-compatible IPv6 addresses to
/// IPv4 addresses.  Other addresses are returned unchanged.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => embedded_ipv4(v6).map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Canonically converts the address portion of a socket address while
/// preserving its port.  Addresses left as IPv6 also preserve their flow
/// information and interface scope identifier.
pub fn canonicalize_sockaddr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => embedded_ipv4(*v6.ip()).map_or(SocketAddr::V6(v6), |v4| {
            SocketAddr::new(IpAddr::V4(v4), v6.port())
        }),
    }
}

/// Upstream-named alias for [`canonicalize_sockaddr`].
pub fn su_canonize_sockaddr(addr: SocketAddr) -> SocketAddr {
    canonicalize_sockaddr(addr)
}

/// Converts `addr` in place to canonical form and returns true when it was
/// an IPv4-mapped or IPv4-compatible IPv6 address.
pub fn canonize_sockaddr_in_place(addr: &mut SocketAddr) -> bool {
    let original = *addr;
    *addr = canonicalize_sockaddr(*addr);
    *addr != original
}

/// Compares socket addresses by address family, address bytes, and port.
pub fn su_cmp_sockaddr(left: SocketAddr, right: SocketAddr) -> Ordering {
    let family_order = |addr: SocketAddr| match addr {
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(_) => 1,
    };

    family_order(left)
        .cmp(&family_order(right))
        .then_with(|| left.ip().cmp(&right.ip()))
        .then_with(|| left.port().cmp(&right.port()))
}

fn same_family(left: SocketAddr, right: SocketAddr) -> bool {
    matches!(
        (left, right),
        (SocketAddr::V4(_), SocketAddr::V4(_)) | (SocketAddr::V6(_), SocketAddr::V6(_))
    )
}

/// Returns true when `candidate` matches `pattern` using Sofia wildcard
/// semantics.
///
/// In the pattern, the unspecified address (`0.0.0.0` or `::`) matches any
/// address in the same address family, and port zero matches any port.  For
/// IPv6, a nonzero scope identifier in the pattern must match exactly when
/// the pattern address is not a wildcard.  Unlike C, the Rust type system
/// has no "family zero" socket address, so the address family itself is
/// never a wildcard.
pub fn su_match_sockaddr(pattern: SocketAddr, candidate: SocketAddr) -> bool {
    if !same_family(pattern, candidate) {
        return false;
    }

    if !pattern.ip().is_unspecified() {
        if let (SocketAddr::V6(pattern), SocketAddr::V6(candidate)) = (pattern, candidate) {
            if pattern.scope_id() != 0 && pattern.scope_id() != candidate.scope_id() {
                return false;
            }
        }
        if pattern.ip() != candidate.ip() {
            return false;
        }
    }

    pattern.port() == 0 || pattern.port() == candidate.port()
}

/// Formats an IP address without a port.
pub fn format_address(ip: IpAddr) -> String {
    ip.to_string()
}

/// Formats a socket address with its port, using brackets for IPv6.
pub fn format_addr_port(addr: SocketAddr) -> String {
    addr.to_string()
}

/// Combines an IP address and port using brackets for IPv6.
pub fn join_host_port(ip: IpAddr, port: u16) -> String {
    SocketAddr::new(ip, port).to_string()
}

/// Resolves a target asynchronously using Tokio's `lookup_host` support.
///
/// The argument can be any type implementing [`ToSocketAddrs`], including
/// `(host, port)` tuples, strings such as `"example.org:5060"`, and
/// existing socket addresses.
///
/// # Errors
///
/// Returns [`SuError::Resolve`] when Tokio's address resolution fails.
pub async fn resolve_addrinfo<T>(target: T) -> Result<Vec<SocketAddr>>
where
    T: ToSocketAddrs,
{
    lookup_host(target)
        .await
        .map(|addresses| addresses.collect())
        .map_err(SuError::Resolve)
}

/// Resolves a host and numeric port asynchronously.
///
/// # Errors
///
/// Returns [`SuError::Resolve`] when address resolution fails.
pub async fn resolve_host_service(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    resolve_addrinfo((host, port)).await
}

/// Parses a service as a numeric port.
///
/// Upstream passes service strings to `getaddrinfo()`, which also resolves
/// `/etc/services` names.  Safe Rust has no portable async API for that
/// database, so this compatibility helper deliberately accepts only
/// numeric services; host resolution itself is asynchronous.
///
/// # Errors
///
/// Returns [`SuError::InvalidService`] when `service` is not a numeric
/// port in the range 0 through 65535.
pub fn parse_numeric_service(service: &str) -> Result<u16> {
    service
        .parse::<u16>()
        .map_err(|_| SuError::InvalidService(service.to_owned()))
}

/// Sofia/RFC address scope.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddressScope {
    /// Address valid only within this host (`127/8`, `::1`).
    Host,
    /// Link-local address (`169.254/16`, `fe80::/10`).
    Link,
    /// Organization/site-local address (`10/8`, `172.16/12`, `192.168/16`,
    /// deprecated IPv6 site-local).
    Site,
    /// Globally routable address.
    Global,
}

impl AddressScope {
    /// Numeric bitmask used by upstream `su_localinfo.h`.
    pub const fn bits(self) -> u32 {
        match self {
            Self::Host => 0x10,
            Self::Link => 0x20,
            Self::Site => 0x40,
            Self::Global => 0x80,
        }
    }

    /// Determines the scope of an IPv4 address using Sofia's rules.
    pub fn of_ipv4(ip: Ipv4Addr) -> Self {
        let value = u32::from(ip);
        if value & 0xff00_0000 == 0x7f00_0000 {
            Self::Host
        } else if value & 0xffff_0000 == 0xa9fe_0000 {
            Self::Link
        } else if value & 0xff00_0000 == 0x0a00_0000
            || value & 0xfff0_0000 == 0xac10_0000
            || value & 0xffff_0000 == 0xc0a8_0000
        {
            Self::Site
        } else {
            Self::Global
        }
    }

    /// Determines the scope of an IPv6 address using Sofia's rules.
    pub fn of_ipv6(ip: Ipv6Addr) -> Self {
        if let Some(v4) = embedded_ipv4(ip) {
            return Self::of_ipv4(v4);
        }
        if ip.is_loopback() {
            return Self::Host;
        }
        let first = ip.segments()[0];
        // fe80::/10
        if first & 0xffc0 == 0xfe80 {
            return Self::Link;
        }
        // fec0::/10 (deprecated site-local), retained for compatibility.
        if first & 0xffc0 == 0xfec0 {
            return Self::Site;
        }
        Self::Global
    }

    /// Determines the scope of an IP address.
    pub fn of_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::of_ipv4(v4),
            IpAddr::V6(v6) => Self::of_ipv6(v6),
        }
    }
}

impl fmt::Display for AddressScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Host => "host",
            Self::Link => "link",
            Self::Site => "site",
            Self::Global => "global",
        };
        formatter.write_str(name)
    }
}

/// Returns the Sofia scope for a socket address.
pub fn su_sockaddr_scope(addr: SocketAddr) -> AddressScope {
    AddressScope::of_ip(addr.ip())
}

/// Information about one local interface address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalInfo {
    /// Local IP address.
    pub address: IpAddr,
    /// Interface index when known.
    pub interface_index: Option<u32>,
    /// Interface name when known.
    pub interface_name: Option<String>,
    /// Sofia address scope.
    pub scope: AddressScope,
    /// Optional canonical or numeric display name.
    pub canonical_name: Option<String>,
    /// Whether the canonical/display representation is numeric rather than
    /// DNS-derived, corresponding to upstream's `LI_NUMERIC` flag.
    pub numeric: bool,
}

impl LocalInfo {
    /// Creates a `LocalInfo` with only an address; metadata can be filled
    /// in by platform-specific enumeration code.
    pub fn new(address: IpAddr) -> Self {
        Self {
            address,
            interface_index: None,
            interface_name: None,
            scope: AddressScope::of_ip(address),
            canonical_name: None,
            numeric: true,
        }
    }

    /// Returns true when the address is numeric rather than DNS-derived.
    /// Rust's `/proc` and socket-based enumeration always sets this flag.
    pub fn is_numeric(&self) -> bool {
        self.numeric
    }
}

fn parse_linux_ipv4_locals() -> Vec<Ipv4Addr> {
    let Ok(contents) = fs::read_to_string("/proc/net/fib_trie") else {
        return Vec::new();
    };
    parse_linux_ipv4_locals_from(&contents)
}

fn parse_linux_ipv4_locals_from(contents: &str) -> Vec<Ipv4Addr> {
    let mut in_local_table = false;
    let mut current = None;
    let mut addresses = Vec::new();

    for line in contents.lines() {
        let trimmed = line.trim();
        match trimmed {
            "Main:" => {
                in_local_table = false;
                continue;
            }
            "Local:" => {
                in_local_table = true;
                continue;
            }
            _ => {}
        }
        if !in_local_table {
            continue;
        }

        if let Some((_, after_marker)) = trimmed.split_once("--") {
            let candidate = after_marker.split_whitespace().next().unwrap_or("");
            current = candidate.parse::<Ipv4Addr>().ok();
        } else if trimmed.starts_with("/32 ") && trimmed.ends_with("host LOCAL") {
            if let Some(ip) = current.take() {
                addresses.push(ip);
            }
        }
    }

    addresses
}

fn parse_linux_ipv6_interfaces() -> Vec<LocalInfo> {
    let Ok(contents) = fs::read_to_string("/proc/net/if_inet6") else {
        return Vec::new();
    };
    parse_linux_ipv6_interfaces_from(&contents)
}

fn parse_linux_ipv6_interfaces_from(contents: &str) -> Vec<LocalInfo> {
    let mut result = Vec::new();

    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let hex_address = fields[0];
        if hex_address.len() != 32 {
            continue;
        }
        let mut octets = [0_u8; 16];
        let mut valid = true;
        for index in 0..16 {
            match u8::from_str_radix(&hex_address[index * 2..index * 2 + 2], 16) {
                Ok(byte) => octets[index] = byte,
                Err(_) => {
                    valid = false;
                    break;
                }
            }
        }
        if !valid {
            continue;
        }
        let index = u32::from_str_radix(fields[1], 16).ok();
        let name = fields[5].to_owned();
        let mut info = LocalInfo::new(IpAddr::V6(Ipv6Addr::from(octets)));
        info.interface_index = index;
        info.interface_name = Some(name);
        result.push(info);
    }

    result
}

fn primary_ipv4() -> Option<Ipv4Addr> {
    // UDP connect() only selects a route/source address; it does not send
    // packets.  If there is no external route this cleanly returns an error.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(8, 8, 8, 8), 80)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

fn assemble_local_infos(
    ipv4_locals: Vec<Ipv4Addr>,
    ipv6_interfaces: Vec<LocalInfo>,
    primary_ipv4: Option<Ipv4Addr>,
    include_ipv6_loopback: bool,
) -> Result<Vec<LocalInfo>> {
    let mut infos = Vec::new();
    let mut seen = HashSet::new();

    for ipv4 in ipv4_locals {
        if seen.insert(IpAddr::V4(ipv4)) {
            infos.push(LocalInfo::new(IpAddr::V4(ipv4)));
        }
    }

    for info in ipv6_interfaces {
        // IPv6 link-local addresses need not be unique across interfaces.
        // Keep every enumerated interface/index pair even when their address
        // bytes are identical; the address alone is not a complete interface
        // identity.  `seen` is still populated so loopback fallback logic can
        // tell whether an address was enumerated.
        seen.insert(info.address);
        infos.push(info);
    }

    if let Some(primary) = primary_ipv4 {
        let ip = IpAddr::V4(primary);
        if seen.insert(ip) {
            infos.push(LocalInfo::new(ip));
        }
    }

    // IPv4 loopback exists on every supported host, so use it as a fallback
    // when platform enumeration is unavailable or incomplete.
    let ipv4_loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    if seen.insert(ipv4_loopback) {
        infos.push(LocalInfo::new(ipv4_loopback));
    }
    let ipv6_loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
    if include_ipv6_loopback && seen.insert(ipv6_loopback) {
        infos.push(LocalInfo::new(ipv6_loopback));
    }

    if infos.is_empty() {
        return Err(SuError::LocalInfo(
            "no local interface addresses were found".to_owned(),
        ));
    }

    // Upstream orders broader scopes first (global, site, link, host) while
    // preserving enumeration order inside each scope.
    infos.sort_by_key(|info| std::cmp::Reverse(info.scope.bits()));
    Ok(infos)
}

fn should_include_ipv6_loopback(target_is_linux: bool, enumerated: bool) -> bool {
    // On Linux, a missing or empty `/proc/net/if_inet6` means IPv6 is
    // disabled or at least not enumerable in the kernel.  Do not fabricate a
    // `::1` interface there.  Other platforms do not expose that capability
    // signal through `/proc`, so retain the portable loopback fallback.
    enumerated || !target_is_linux
}

/// Enumerates local interface addresses without unsafe code or native
/// dependencies.
///
/// On Linux this reads `/proc/net/fib_trie` and `/proc/net/if_inet6`, then
/// supplements them with the route-selected primary IPv4 address and the
/// loopback address.  IPv6 loopback is added only when the kernel enumerates
/// it.  On other platforms it falls back to the loopback and route-selected
/// addresses where available.  Interface names and indices are optional
/// metadata and may be absent.
///
/// # Errors
///
/// Returns [`SuError::LocalInfo`] if no local interface address can be
/// determined at all.  Individual platform enumeration failures are
/// otherwise tolerated and answered with loopback/route-derived fallbacks.
pub fn local_interfaces() -> Result<Vec<LocalInfo>> {
    let ipv6_interfaces = parse_linux_ipv6_interfaces();
    let ipv6_loopback_enumerated = ipv6_interfaces
        .iter()
        .any(|info| info.address == IpAddr::V6(Ipv6Addr::LOCALHOST));

    assemble_local_infos(
        parse_linux_ipv4_locals(),
        ipv6_interfaces,
        primary_ipv4(),
        should_include_ipv6_loopback(cfg!(target_os = "linux"), ipv6_loopback_enumerated),
    )
}

/// Returns the preferred route-selected local IPv4 address, if one can be
/// determined without sending network traffic.
pub fn local_ipv4() -> Option<Ipv4Addr> {
    primary_ipv4().or_else(|| {
        local_interfaces().ok().and_then(|infos| {
            infos
                .iter()
                .filter_map(|info| match info.address {
                    IpAddr::V4(v4) if info.scope != AddressScope::Host => Some(v4),
                    _ => None,
                })
                .next()
        })
    })
}

/// Returns true if local interface enumeration appears functional.
pub fn have_local_info() -> bool {
    local_interfaces().is_ok()
}

/// Converts an I/O error into Sofia's resolve error variant.  This helper
/// is useful for downstream crates that add their own resolution backends.
pub fn resolve_error(error: io::Error) -> SuError {
    SuError::Resolve(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_fib_trie_parser_accepts_only_host_local_ipv4_slash32() {
        let contents = r#"Main:
  +-- 0.0.0.0/0 2 0 2
     |-- 10.0.0.0
        /8 link UNICAST
     |-- 10.0.0.1
        /32 host LOCAL
Local:
  +-- 127.0.0.0/8 2 0 2
     |-- 127.0.0.0
        /8 host LOCAL
     |-- 127.0.0.1
        /32 host LOCAL
     |-- 127.255.255.255
        /32 link BROADCAST
     |-- 192.168.1.10
        /32 host LOCAL
"#;

        assert_eq!(
            parse_linux_ipv4_locals_from(contents),
            [Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(192, 168, 1, 10)]
        );
    }

    #[test]
    fn linux_if_inet6_parser_decodes_address_index_and_name() {
        let contents = concat!(
            "00000000000000000000000000000001 01 80 10 80       lo\n",
            "fe800000000000000400acfffe10ff02 02 40 20 80     ens5\n"
        );

        let infos = parse_linux_ipv6_interfaces_from(contents);
        assert_eq!(infos.len(), 2);
        assert_eq!(infos[0].address, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(infos[0].interface_index, Some(1));
        assert_eq!(infos[0].interface_name.as_deref(), Some("lo"));
        assert_eq!(
            infos[1].address,
            IpAddr::V6(Ipv6Addr::new(
                0xfe80, 0, 0, 0, 0x0400, 0xacff, 0xfe10, 0xff02
            ))
        );
        assert_eq!(infos[1].interface_index, Some(2));
        assert_eq!(infos[1].interface_name.as_deref(), Some("ens5"));
    }

    #[test]
    fn duplicate_ipv6_addresses_on_distinct_interfaces_are_not_deduplicated() {
        let address = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        let mut first = LocalInfo::new(address);
        first.interface_index = Some(2);
        first.interface_name = Some("ens5".to_owned());
        let mut second = LocalInfo::new(address);
        second.interface_index = Some(3);
        second.interface_name = Some("ens6".to_owned());

        let infos = assemble_local_infos(Vec::new(), vec![first, second], None, false).unwrap();
        let matching: Vec<&LocalInfo> = infos
            .iter()
            .filter(|info| info.address == address)
            .collect();

        assert_eq!(matching.len(), 2);
        assert!(matching.iter().any(|info| info.interface_index == Some(2)));
        assert!(matching.iter().any(|info| info.interface_index == Some(3)));
    }

    #[test]
    fn ipv6_loopback_fallback_is_conservative_on_linux() {
        assert!(!should_include_ipv6_loopback(true, false));
        assert!(should_include_ipv6_loopback(true, true));
        assert!(should_include_ipv6_loopback(false, false));
        assert!(should_include_ipv6_loopback(false, true));
    }
}
