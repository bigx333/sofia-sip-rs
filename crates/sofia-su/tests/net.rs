//! Socket-address and local-interface tests adapted from upstream
//! `torture_su.c:test_sockaddr()` and `su_localinfo.c` scope logic.

use std::cmp::Ordering;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use sofia_su::net::{
    canonicalize_ip, canonicalize_sockaddr, embedded_ipv4, format_addr_port, join_host_port,
    local_interfaces, parse_numeric_service, resolve_addrinfo, su_cmp_sockaddr,
    su_is_v4_compatible, su_is_v4_mapped, su_match_sockaddr, su_sockaddr_scope, AddressScope,
};

fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port)
}

fn v6(ip: Ipv6Addr, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(ip), port)
}

#[test]
fn socket_address_comparison_orders_family_address_then_port() {
    let a = v4([127, 0, 0, 1], 5060);
    let same = v4([127, 0, 0, 1], 5060);
    let different_port = v4([127, 0, 0, 1], 5061);
    let different_address = v4([127, 0, 0, 2], 5060);
    let ipv6 = v6(Ipv6Addr::LOCALHOST, 5060);

    assert_eq!(su_cmp_sockaddr(a, same), Ordering::Equal);
    assert_eq!(su_cmp_sockaddr(a, different_port), Ordering::Less);
    assert_eq!(su_cmp_sockaddr(different_port, a), Ordering::Greater);
    assert_eq!(su_cmp_sockaddr(a, different_address), Ordering::Less);
    assert_eq!(su_cmp_sockaddr(a, ipv6), Ordering::Less);
    assert_eq!(su_cmp_sockaddr(ipv6, a), Ordering::Greater);
}

#[test]
fn socket_address_matching_uses_unspecified_address_and_zero_port_wildcards() {
    let wildcard = v4([0, 0, 0, 0], 0);
    let loopback = v4([127, 0, 0, 1], 0);
    assert!(su_match_sockaddr(wildcard, loopback));

    let wildcard_port = v4([127, 0, 0, 1], 0);
    let loopback_port = v4([127, 0, 0, 1], 12);
    assert!(su_match_sockaddr(wildcard_port, loopback_port));

    let exact = v4([127, 0, 0, 1], 12);
    assert!(su_match_sockaddr(exact, loopback_port));
    assert!(!su_match_sockaddr(exact, v4([127, 0, 0, 1], 13)));
    assert!(!su_match_sockaddr(v4([127, 0, 0, 2], 0), loopback_port));

    // Address families must match in Rust's typed representation.
    assert!(!su_match_sockaddr(
        v6(Ipv6Addr::UNSPECIFIED, 0),
        loopback_port
    ));

    let v6_wildcard = v6(Ipv6Addr::UNSPECIFIED, 0);
    let v6_loopback = v6(Ipv6Addr::LOCALHOST, 12);
    assert!(su_match_sockaddr(v6_wildcard, v6_loopback));
    assert!(!su_match_sockaddr(v6_loopback, v6_wildcard));

    let pattern_with_address = v6(Ipv6Addr::LOCALHOST, 0);
    assert!(su_match_sockaddr(pattern_with_address, v6_loopback));
    let wrong_address = v6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2), 12);
    assert!(!su_match_sockaddr(pattern_with_address, wrong_address));
}

#[test]
fn ipv6_scope_id_must_match_when_pattern_scope_is_nonzero() {
    let address = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let pattern = SocketAddr::new(IpAddr::V6(address), 0);
    let candidate = SocketAddr::new(IpAddr::V6(address), 5060);
    let SocketAddr::V6(mut pattern_v6) = pattern else {
        unreachable!()
    };
    let SocketAddr::V6(mut candidate_v6) = candidate else {
        unreachable!()
    };
    pattern_v6.set_scope_id(2);
    candidate_v6.set_scope_id(3);

    assert!(!su_match_sockaddr(
        SocketAddr::V6(pattern_v6),
        SocketAddr::V6(candidate_v6)
    ));
    candidate_v6.set_scope_id(2);
    assert!(su_match_sockaddr(
        SocketAddr::V6(pattern_v6),
        SocketAddr::V6(candidate_v6)
    ));

    // As upstream, an unspecified wildcard address bypasses even the
    // scope-id comparison.
    let mut wildcard = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
    let SocketAddr::V6(mut wildcard_v6) = wildcard else {
        unreachable!()
    };
    wildcard_v6.set_scope_id(2);
    wildcard = SocketAddr::V6(wildcard_v6);
    candidate_v6.set_scope_id(3);
    assert!(su_match_sockaddr(wildcard, SocketAddr::V6(candidate_v6)));
}

#[test]
fn ipv4_mapped_and_compatible_ipv6_are_canonicalized() {
    let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1);
    assert!(su_is_v4_mapped(mapped));
    assert!(!su_is_v4_compatible(mapped));
    assert_eq!(embedded_ipv4(mapped), Some(Ipv4Addr::new(127, 0, 0, 1)));

    let compatible = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x7f00, 2);
    assert!(!su_is_v4_mapped(compatible));
    assert!(su_is_v4_compatible(compatible));
    assert_eq!(embedded_ipv4(compatible), Some(Ipv4Addr::new(127, 0, 0, 2)));

    // :: and ::1 are not considered v4-compatible by the upstream macro.
    assert!(!su_is_v4_compatible(Ipv6Addr::UNSPECIFIED));
    assert!(!su_is_v4_compatible(Ipv6Addr::LOCALHOST));

    let original = v6(mapped, 5060);
    let canonical = canonicalize_sockaddr(original);
    assert_eq!(canonical, v4([127, 0, 0, 1], 5060));
    assert_eq!(
        canonicalize_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    );
}

#[test]
fn canonicalizing_native_ipv6_preserves_scope_and_flowinfo() {
    let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let mut original = SocketAddr::new(IpAddr::V6(link_local), 5060);
    let SocketAddr::V6(mut original_v6) = original else {
        unreachable!()
    };
    original_v6.set_scope_id(7);
    original_v6.set_flowinfo(11);
    original = SocketAddr::V6(original_v6);

    assert_eq!(canonicalize_sockaddr(original), original);
}

#[test]
fn address_formatting_uses_standard_bracketed_ipv6() {
    assert_eq!(format_addr_port(v4([127, 0, 0, 1], 5060)), "127.0.0.1:5060");
    assert_eq!(
        format_addr_port(v6(Ipv6Addr::LOCALHOST, 5060)),
        "[::1]:5060"
    );
    assert_eq!(
        join_host_port(IpAddr::V6(Ipv6Addr::LOCALHOST), 5061),
        "[::1]:5061"
    );
    assert_eq!(parse_numeric_service("5060").unwrap(), 5060);
    assert!(parse_numeric_service("sip").is_err());
}

#[test]
fn address_scopes_match_upstream_rules() {
    assert_eq!(
        AddressScope::of_ipv4(Ipv4Addr::new(127, 1, 2, 3)),
        AddressScope::Host
    );
    assert_eq!(
        AddressScope::of_ipv4(Ipv4Addr::new(169, 254, 1, 1)),
        AddressScope::Link
    );
    for ip in [
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(172, 31, 255, 1),
        Ipv4Addr::new(192, 168, 1, 1),
    ] {
        assert_eq!(AddressScope::of_ipv4(ip), AddressScope::Site);
    }
    assert_eq!(
        AddressScope::of_ipv4(Ipv4Addr::new(172, 32, 0, 1)),
        AddressScope::Global
    );
    assert_eq!(
        AddressScope::of_ipv4(Ipv4Addr::new(8, 8, 8, 8)),
        AddressScope::Global
    );

    assert_eq!(
        AddressScope::of_ipv6(Ipv6Addr::LOCALHOST),
        AddressScope::Host
    );
    assert_eq!(
        AddressScope::of_ipv6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        AddressScope::Link
    );
    assert_eq!(
        AddressScope::of_ipv6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1)),
        AddressScope::Site
    );
    assert_eq!(
        AddressScope::of_ipv6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
        AddressScope::Global
    );

    let mapped_loopback = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1);
    assert_eq!(AddressScope::of_ipv6(mapped_loopback), AddressScope::Host);
    assert_eq!(
        su_sockaddr_scope(v4([192, 168, 0, 1], 5060)),
        AddressScope::Site
    );
    assert_eq!(AddressScope::Host.bits(), 0x10);
    assert_eq!(AddressScope::Link.bits(), 0x20);
    assert_eq!(AddressScope::Site.bits(), 0x40);
    assert_eq!(AddressScope::Global.bits(), 0x80);
}

#[test]
fn local_interface_enumeration_returns_scoped_numeric_addresses() {
    let infos = local_interfaces().expect("local interface enumeration");
    assert!(!infos.is_empty());
    assert!(infos
        .iter()
        .any(|info| info.address == IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(infos.iter().all(|info| info.is_numeric()));
    assert!(infos
        .iter()
        .all(|info| info.scope == AddressScope::of_ip(info.address)));

    let loopback = infos
        .iter()
        .find(|info| info.address == IpAddr::V4(Ipv4Addr::LOCALHOST))
        .unwrap();
    assert_eq!(loopback.scope, AddressScope::Host);
}

#[tokio::test]
async fn async_resolution_resolves_loopback_literals_and_names() {
    let literal = resolve_addrinfo("127.0.0.1:5060").await.unwrap();
    assert_eq!(literal, vec![v4([127, 0, 0, 1], 5060)]);

    let localhost = resolve_addrinfo(("localhost", 5060)).await.unwrap();
    assert!(!localhost.is_empty());
    assert!(localhost.iter().all(|address| address.port() == 5060));
    assert!(localhost.iter().any(|address| address.ip().is_loopback()));
}
