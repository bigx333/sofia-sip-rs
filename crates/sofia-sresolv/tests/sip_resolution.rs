//! RFC 3263 resolution tests modeled on upstream `check_sres_sip.c`, using
//! the same mock DNS zone shapes but fully deterministic in-process DNS.

mod common;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use common::{a, aaaa, cname, naptr, resolver_for, srv, DnsZone, MockDnsServer};
use sofia_sresolv::{
    SipResolutionOptions, SipResolutionSource, SipScheme, SipTarget, SipTransport, SresError,
    SresSipResolver,
};

fn socket(ip: Ipv4Addr, port: u16) -> SocketAddr {
    SocketAddr::new(ip.into(), port)
}

fn tcp_only_zone(domain: &str, target: &str, port: u16) -> DnsZone {
    let service = format!("_sip._tcp.{domain}");
    let mut zone = DnsZone::new();
    zone.insert(naptr(domain, 1, 1, "s", "SIP+D2T", &service));
    zone.insert(srv(&service, 1, 0, port, target));
    zone.insert(a(target, Ipv4Addr::new(11, 12, 13, 14)));
    zone
}

async fn sip_resolver(zone: DnsZone) -> (MockDnsServer, SresSipResolver) {
    let server = MockDnsServer::start(zone).await;
    let resolver = SresSipResolver::new(resolver_for(&server));
    (server, resolver)
}

#[tokio::test]
async fn numeric_ipv4_and_explicit_port_bypass_dns() {
    let (server, resolver) = sip_resolver(DnsZone::new()).await;
    let results = resolver.resolve_uri("sip:212.114.32.4:5555").await.unwrap();

    assert_eq!(results.len(), 2);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(212, 114, 32, 4), 5555)
    );
    assert_eq!(results[0].transport, SipTransport::Udp);
    assert_eq!(results[0].source, SipResolutionSource::Numeric);
    assert_eq!(results[1].transport, SipTransport::Tcp);
    assert_eq!(server.query_count(), 0);
}

#[tokio::test]
async fn numeric_ipv4_without_port_uses_scheme_default() {
    let (server, resolver) = sip_resolver(DnsZone::new()).await;
    let results = resolver.resolve_uri("sip:212.114.32.4").await.unwrap();

    assert_eq!(results.len(), 2);
    assert!(results
        .iter()
        .all(|target| target.address == socket(Ipv4Addr::new(212, 114, 32, 4), 5060)));
    assert_eq!(server.query_count(), 0);
}

#[tokio::test]
async fn bracketed_numeric_ipv6_is_supported() {
    let (server, resolver) = sip_resolver(DnsZone::new()).await;
    let results = resolver
        .resolve_uri("sip:[2001:db8::44]:5090;transport=tcp")
        .await
        .unwrap();

    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].address,
        SocketAddr::new("2001:db8::44".parse::<Ipv6Addr>().unwrap().into(), 5090)
    );
    assert_eq!(results[0].transport, SipTransport::Tcp);
    assert_eq!(server.query_count(), 0);
}

#[tokio::test]
async fn explicit_port_and_transport_skip_naptr_and_srv() {
    let mut zone = DnsZone::new();
    zone.insert(a("example.com", Ipv4Addr::new(11, 12, 13, 14)));
    let (server, resolver) = sip_resolver(zone).await;

    let results = resolver
        .resolve_uri("sip:example.com:5070;transport=udp")
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(11, 12, 13, 14), 5070)
    );
    assert_eq!(results[0].transport, SipTransport::Udp);
    assert_eq!(results[0].source, SipResolutionSource::Address);

    // Only the final A/AAAA stage runs. In particular no NAPTR query is made.
    assert!(server
        .queries()
        .iter()
        .all(|query| query.name == "example.com."));
}

#[tokio::test]
async fn domain_without_service_records_falls_back_to_direct_address() {
    let mut zone = DnsZone::new();
    zone.insert(a("direct.example.com", Ipv4Addr::new(192, 0, 2, 44)));
    let (_server, resolver) = sip_resolver(zone).await;

    let results = resolver
        .resolve_uri("sip:direct.example.com")
        .await
        .unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].transport, SipTransport::Udp);
    assert_eq!(results[1].transport, SipTransport::Tcp);
    assert!(results.iter().all(|target| {
        target.address == socket(Ipv4Addr::new(192, 0, 2, 44), 5060)
            && target.source == SipResolutionSource::Address
    }));
}

#[tokio::test]
async fn naptr_tcp_only_vector_matches_upstream_check_sres_sip() {
    let zone = tcp_only_zone("example.com", "server1.example.com", 5060);
    let (_server, resolver) = sip_resolver(zone).await;

    let results = resolver.resolve_uri("sip:example.com").await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(11, 12, 13, 14), 5060)
    );
    assert_eq!(results[0].transport, SipTransport::Tcp);
    assert_eq!(results[0].source, SipResolutionSource::Naptr);
    assert_eq!(
        results[0].canonical_name.as_deref(),
        Some("server1.example.com")
    );
    assert_eq!(results[0].priority, Some(1));
}

#[tokio::test]
async fn naptr_same_order_supports_tcp_and_udp_and_higher_order_is_not_used() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "example.com",
        1,
        1,
        "s",
        "SIP+D2T",
        "_sip._tcp.example.com",
    ));
    zone.insert(naptr(
        "example.com",
        1,
        2,
        "s",
        "SIP+D2U",
        "_sip._udp.example.com",
    ));
    zone.insert(naptr(
        "example.com",
        2,
        1,
        "s",
        "SIPS+D2T",
        "_sips._tcp.example.com",
    ));
    for service in ["_sip._tcp.example.com", "_sip._udp.example.com"] {
        zone.insert(srv(service, 1, 0, 5060, "server1.example.com"));
        zone.insert(srv(service, 1, 0, 5060, "server2.example.com"));
    }
    zone.insert(srv("_sips._tcp.example.com", 1, 0, 5061, "tls.example.com"));
    zone.insert(a("server1.example.com", Ipv4Addr::new(11, 12, 13, 14)));
    zone.insert(a("server2.example.com", Ipv4Addr::new(12, 13, 14, 15)));
    zone.insert(a("tls.example.com", Ipv4Addr::new(13, 14, 15, 16)));

    let (_server, resolver) = sip_resolver(zone).await;
    let results = resolver.resolve_uri("sip:example.com").await.unwrap();

    assert_eq!(results.len(), 4);
    assert_eq!(results[0].transport, SipTransport::Tcp);
    assert_eq!(results[1].transport, SipTransport::Tcp);
    assert_eq!(results[2].transport, SipTransport::Udp);
    assert_eq!(results[3].transport, SipTransport::Udp);
    assert!(!results
        .iter()
        .any(|target| target.transport == SipTransport::Tls));
    assert!(results
        .iter()
        .any(|target| target.address.ip() == Ipv4Addr::new(11, 12, 13, 14)));
    assert!(results
        .iter()
        .any(|target| target.address.ip() == Ipv4Addr::new(12, 13, 14, 15)));
}

#[tokio::test]
async fn transport_preference_selects_matching_naptr_service() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "example.com",
        1,
        1,
        "s",
        "SIP+D2T",
        "_sip._tcp.example.com",
    ));
    zone.insert(naptr(
        "example.com",
        1,
        1,
        "s",
        "SIP+D2U",
        "_sip._udp.example.com",
    ));
    zone.insert(srv("_sip._tcp.example.com", 1, 0, 5060, "tcp.example.com"));
    zone.insert(srv("_sip._udp.example.com", 1, 0, 5060, "udp.example.com"));
    zone.insert(a("tcp.example.com", Ipv4Addr::new(192, 0, 2, 1)));
    zone.insert(a("udp.example.com", Ipv4Addr::new(192, 0, 2, 2)));
    let (_server, resolver) = sip_resolver(zone).await;

    let udp_only = SipResolutionOptions {
        transports: vec![SipTransport::Udp],
        ..SipResolutionOptions::default()
    };
    let target = SipTarget::parse("sip:example.com").unwrap();
    let results = resolver
        .resolve_target_with_options(&target, &udp_only)
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].transport, SipTransport::Udp);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(192, 0, 2, 2), 5060)
    );
}

#[tokio::test]
async fn srv_priority_orders_lower_numeric_priority_first() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "priority.example.com",
        1,
        1,
        "s",
        "SIP+D2U",
        "_sip._udp.priority.example.com",
    ));
    zone.insert(srv(
        "_sip._udp.priority.example.com",
        20,
        0,
        5060,
        "backup.priority.example.com",
    ));
    zone.insert(srv(
        "_sip._udp.priority.example.com",
        10,
        0,
        5060,
        "primary.priority.example.com",
    ));
    zone.insert(a(
        "primary.priority.example.com",
        Ipv4Addr::new(192, 0, 2, 10),
    ));
    zone.insert(a(
        "backup.priority.example.com",
        Ipv4Addr::new(192, 0, 2, 20),
    ));
    let (_server, resolver) = sip_resolver(zone).await;

    let results = resolver
        .resolve_uri("sip:priority.example.com")
        .await
        .unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(192, 0, 2, 10), 5060)
    );
    assert_eq!(
        results[1].address,
        socket(Ipv4Addr::new(192, 0, 2, 20), 5060)
    );
}

#[tokio::test]
async fn sips_uses_tls_naptr_service_and_port_5061() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "sips.example.com",
        1,
        1,
        "s",
        "SIPS+D2T",
        "_sips._tcp.sips.example.com",
    ));
    zone.insert(srv(
        "_sips._tcp.sips.example.com",
        1,
        0,
        5061,
        "tls.sips.example.com",
    ));
    zone.insert(aaaa(
        "tls.sips.example.com",
        "2001:db8::5061".parse().unwrap(),
    ));
    let (_server, resolver) = sip_resolver(zone).await;

    let results = resolver.resolve_uri("sips:sips.example.com").await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].transport, SipTransport::Tls);
    assert_eq!(results[0].address.port(), 5061);
    assert!(results[0].address.is_ipv6());
}

#[tokio::test]
async fn incompatible_explicit_transport_in_naptr_is_no_transport() {
    let zone = tcp_only_zone("example.com", "server1.example.com", 5060);
    let (_server, resolver) = sip_resolver(zone).await;

    let error = resolver
        .resolve_uri("sip:example.com;transport=udp")
        .await
        .unwrap_err();
    assert!(matches!(error, SresError::NoTransport(_)));
}

#[tokio::test]
async fn cname_in_srv_target_chain_is_followed() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "alias.example.com",
        1,
        1,
        "s",
        "SIP+D2U",
        "_sip._udp.alias.example.com",
    ));
    zone.insert(srv(
        "_sip._udp.alias.example.com",
        1,
        0,
        5060,
        "www.alias.example.com",
    ));
    zone.insert(cname("www.alias.example.com", "real.alias.example.com"));
    zone.insert(a("real.alias.example.com", Ipv4Addr::new(192, 0, 2, 55)));
    let (_server, resolver) = sip_resolver(zone).await;

    let results = resolver.resolve_uri("sip:alias.example.com").await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(192, 0, 2, 55), 5060)
    );
}

#[tokio::test]
async fn direct_target_cname_chain_is_followed_like_upstream() {
    let mut zone = DnsZone::new();
    zone.insert(cname("cname1.example.com", "a.example.com"));
    zone.insert(a("a.example.com", Ipv4Addr::new(11, 12, 13, 14)));
    let (_server, resolver) = sip_resolver(zone).await;

    // Mirrors upstream `found_cname`: service discovery expires into NODATA,
    // then the direct A lookup follows the alias and produces UDP/TCP targets.
    let results = resolver
        .resolve_uri("sip:cname1.example.com")
        .await
        .unwrap();
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|target| {
        target.address == socket(Ipv4Addr::new(11, 12, 13, 14), 5060)
            && target.source == SipResolutionSource::Address
    }));
    assert_eq!(results[0].transport, SipTransport::Udp);
    assert_eq!(results[1].transport, SipTransport::Tcp);
}

#[tokio::test]
async fn nxdomain_sip_target_returns_no_such_name() {
    let (_server, resolver) = sip_resolver(DnsZone::new()).await;
    let error = resolver
        .resolve_uri("sip:missing.example.com")
        .await
        .unwrap_err();
    assert!(matches!(error, SresError::NoSuchName(_)));
}

#[tokio::test]
async fn sip_uri_retains_sips_naptr_service_when_tls_is_supported() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "example.com",
        30,
        50,
        "s",
        "SIP+D2T",
        "_sip._tcp.example.com",
    ));
    zone.insert(naptr(
        "example.com",
        20,
        50,
        "s",
        "SIPS+D2T",
        "_sips._tcp.example.com",
    ));
    zone.insert(srv(
        "_sips._tcp.example.com",
        2,
        100,
        5061,
        "secure.example.com",
    ));
    zone.insert(srv(
        "_sip._tcp.example.com",
        2,
        100,
        5060,
        "plain.example.com",
    ));
    zone.insert(a("secure.example.com", Ipv4Addr::new(12, 13, 14, 15)));
    zone.insert(a("plain.example.com", Ipv4Addr::new(12, 13, 14, 16)));
    let (_server, resolver) = sip_resolver(zone).await;

    // Upstream `found_naptr3`: although the URI scheme is sip:, a SIP URI
    // retains SIPS+NAPTR records when TLS is supported.
    let results = resolver.resolve_uri("sip:example.com").await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].transport, SipTransport::Tls);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(12, 13, 14, 15), 5061)
    );

    // If TLS is not in the supported-transport hints, the higher-order TCP
    // NAPTR record is used instead.
    let target = SipTarget::parse("sip:example.com").unwrap();
    let udp_tcp =
        SipResolutionOptions::default().transports(vec![SipTransport::Udp, SipTransport::Tcp]);
    let results = resolver
        .resolve_target_with_options(&target, &udp_tcp)
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].transport, SipTransport::Tcp);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(12, 13, 14, 16), 5060)
    );
}

#[tokio::test]
async fn naptr_a_flag_returns_udp_tcp_tls_in_record_order_and_cache_is_stable() {
    let mut zone = DnsZone::new();
    for service in ["SIP+D2U", "SIP+D2T", "SIPS+D2T"] {
        zone.insert(naptr(
            "example.com",
            20,
            50,
            "a",
            service,
            "sip00.example.com",
        ));
    }
    zone.insert(a("sip00.example.com", Ipv4Addr::new(12, 13, 14, 15)));
    let (_server, resolver) = sip_resolver(zone).await;

    for _ in 0..3 {
        let results = resolver.resolve_uri("sip:example.com").await.unwrap();
        let transports = results
            .iter()
            .map(|target| target.transport)
            .collect::<Vec<_>>();
        assert_eq!(
            transports,
            vec![SipTransport::Udp, SipTransport::Tcp, SipTransport::Tls]
        );
        assert!(results
            .iter()
            .all(|target| target.address.ip() == Ipv4Addr::new(12, 13, 14, 15)));
    }
}

#[tokio::test]
async fn srv_fallback_follows_transport_hint_order() {
    let mut zone = DnsZone::new();
    zone.insert(srv(
        "_sips._tcp.example.com",
        2,
        100,
        5061,
        "sips00.example.com",
    ));
    zone.insert(srv(
        "_sip._tcp.example.com",
        2,
        100,
        5060,
        "sip00.example.com",
    ));
    zone.insert(a("sips00.example.com", Ipv4Addr::new(12, 13, 14, 15)));
    zone.insert(a("sip00.example.com", Ipv4Addr::new(12, 13, 14, 16)));
    let (server, resolver) = sip_resolver(zone).await;
    let target = SipTarget::parse("sip:example.com").unwrap();

    let udp_tcp =
        SipResolutionOptions::default().transports(vec![SipTransport::Udp, SipTransport::Tcp]);
    let results = resolver
        .resolve_target_with_options(&target, &udp_tcp)
        .await
        .unwrap();
    assert_eq!(
        results
            .iter()
            .map(|result| result.transport)
            .collect::<Vec<_>>(),
        vec![SipTransport::Tcp]
    );

    let tls_first = SipResolutionOptions::default().transports(vec![
        SipTransport::Tls,
        SipTransport::Udp,
        SipTransport::Tcp,
    ]);
    let results = resolver
        .resolve_target_with_options(&target, &tls_first)
        .await
        .unwrap();
    assert_eq!(
        results
            .iter()
            .map(|result| result.transport)
            .collect::<Vec<_>>(),
        vec![SipTransport::Tls, SipTransport::Tcp]
    );

    let udp_tcp_tls = SipResolutionOptions::default().transports(vec![
        SipTransport::Udp,
        SipTransport::Tcp,
        SipTransport::Tls,
    ]);
    let results = resolver
        .resolve_target_with_options(&target, &udp_tcp_tls)
        .await
        .unwrap();
    assert_eq!(
        results
            .iter()
            .map(|result| result.transport)
            .collect::<Vec<_>>(),
        vec![SipTransport::Tcp, SipTransport::Tls]
    );

    server.add_record(srv(
        "_sip._udp.example.com",
        1,
        100,
        5060,
        "sip00.example.com",
    ));
    // The earlier missing UDP SRV answer was negative-cached; clear it just
    // as a TTL expiry or operator restart would before the zone change.
    resolver.resolver().cache().clear();
    let results = resolver
        .resolve_target_with_options(&target, &udp_tcp_tls)
        .await
        .unwrap();
    assert_eq!(
        results
            .iter()
            .map(|result| result.transport)
            .collect::<Vec<_>>(),
        vec![SipTransport::Udp, SipTransport::Tcp, SipTransport::Tls]
    );
}

#[tokio::test]
async fn direct_a_aaaa_results_are_grouped_ipv6_then_ipv4_per_transport() {
    let mut zone = DnsZone::new();
    zone.insert(aaaa("ip6ip4.example.com", "2001:db8::25".parse().unwrap()));
    zone.insert(a("ip6ip4.example.com", Ipv4Addr::new(12, 13, 14, 25)));
    let (_server, resolver) = sip_resolver(zone).await;

    let results = resolver
        .resolve_uri("sip:ip6ip4.example.com")
        .await
        .unwrap();
    assert_eq!(results.len(), 4);
    assert_eq!(results[0].transport, SipTransport::Udp);
    assert!(results[0].address.is_ipv6());
    assert_eq!(results[1].transport, SipTransport::Tcp);
    assert!(results[1].address.is_ipv6());
    assert_eq!(results[2].transport, SipTransport::Udp);
    assert!(results[2].address.is_ipv4());
    assert_eq!(results[3].transport, SipTransport::Tcp);
    assert!(results[3].address.is_ipv4());
}

#[tokio::test]
async fn maddr_selects_resolution_target_for_dns_and_numeric_ip() {
    let mut zone = DnsZone::new();
    zone.insert(a("maddr.example.com", Ipv4Addr::new(11, 12, 13, 14)));
    zone.insert(a("test.example.com", Ipv4Addr::new(12, 13, 14, 25)));
    let (server, resolver) = sip_resolver(zone).await;

    let results = resolver
        .resolve_uri("sip:test.example.com;lr=1;maddr=maddr.example.com;more")
        .await
        .unwrap();
    assert_eq!(results.len(), 2);
    assert!(results
        .iter()
        .all(|target| target.address.ip() == Ipv4Addr::new(11, 12, 13, 14)));
    assert!(server
        .queries()
        .iter()
        .any(|query| query.name == "maddr.example.com."));
    assert!(!server
        .queries()
        .iter()
        .any(|query| query.name == "test.example.com."));

    let before = server.query_count();
    let results = resolver
        .resolve_uri("sip:not.existing.net;maddr=2001:db8::37")
        .await
        .unwrap();
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|target| target.address.is_ipv6()));
    assert_eq!(server.query_count(), before);
}

#[tokio::test]
async fn non_sip_naptr_is_ignored_and_unknown_sip_service_is_no_transport() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "example.com",
        20,
        50,
        "s",
        "ZIP+D2T",
        "_zip._tcp.example.com",
    ));
    zone.insert(a("example.com", Ipv4Addr::new(11, 12, 13, 14)));
    let (server, resolver) = sip_resolver(zone).await;

    let results = resolver.resolve_uri("sip:example.com").await.unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].transport, SipTransport::Udp);
    assert_eq!(results[1].transport, SipTransport::Tcp);

    server.add_record(naptr(
        "bad.example.com",
        20,
        50,
        "s",
        "SIP+D2Z",
        "_sip._tilulilu.bad.example.com",
    ));
    server.add_record(a("bad.example.com", Ipv4Addr::new(11, 12, 13, 15)));
    let error = resolver
        .resolve_uri("sip:bad.example.com")
        .await
        .unwrap_err();
    assert!(matches!(error, SresError::NoTransport(_)));
}

#[tokio::test]
async fn missing_srv_for_one_naptr_choice_does_not_block_another_choice() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "example.com",
        1,
        1,
        "s",
        "SIP+D2T",
        "_sip._tcp.example.com",
    ));
    zone.insert(naptr(
        "example.com",
        1,
        2,
        "s",
        "SIP+D2U",
        "_sip._udp.example.com",
    ));
    zone.insert(srv("_sip._udp.example.com", 1, 0, 5060, "udp.example.com"));
    zone.insert(a("udp.example.com", Ipv4Addr::new(192, 0, 2, 2)));
    let (_server, resolver) = sip_resolver(zone).await;

    let results = resolver.resolve_uri("sip:example.com").await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].transport, SipTransport::Udp);
}

#[tokio::test]
async fn dot_srv_target_suppresses_direct_address_fallback() {
    let mut zone = DnsZone::new();
    zone.insert(srv("_sip._udp.example.com", 1, 0, 0, "."));
    zone.insert(a("example.com", Ipv4Addr::new(192, 0, 2, 44)));
    let (_server, resolver) = sip_resolver(zone).await;

    let error = resolver.resolve_uri("sip:example.com").await.unwrap_err();
    assert!(matches!(error, SresError::NoData { .. }));
}

#[tokio::test]
async fn direct_fallback_honors_supported_transport_hints() {
    let mut zone = DnsZone::new();
    zone.insert(a("direct.example.com", Ipv4Addr::new(192, 0, 2, 44)));
    let (_server, resolver) = sip_resolver(zone).await;
    let target = SipTarget::parse("sip:direct.example.com").unwrap();

    let udp_only = SipResolutionOptions::default().transports(vec![SipTransport::Udp]);
    let results = resolver
        .resolve_target_with_options(&target, &udp_only)
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].transport, SipTransport::Udp);

    let tls_only = SipResolutionOptions::default().transports(vec![SipTransport::Tls]);
    let error = resolver
        .resolve_target_with_options(&target, &tls_only)
        .await
        .unwrap_err();
    assert!(matches!(error, SresError::NoTransport(_)));
}

#[tokio::test]
async fn explicit_transport_must_be_supported_by_options() {
    let (server, resolver) = sip_resolver(DnsZone::new()).await;
    let options = SipResolutionOptions::default().transports(vec![SipTransport::Udp]);
    let target = SipTarget::parse("sip:127.0.0.1;transport=tcp").unwrap();
    let error = resolver
        .resolve_target_with_options(&target, &options)
        .await
        .unwrap_err();
    assert!(matches!(error, SresError::NoTransport(_)));
    assert_eq!(server.query_count(), 0);
}

#[tokio::test]
async fn malformed_targets_are_rejected() {
    let (_server, resolver) = sip_resolver(DnsZone::new()).await;
    assert!(matches!(
        resolver.resolve_uri("http:example.com").await,
        Err(SresError::InvalidUri(_))
    ));
    // Upstream `check_sres_sip.c` invalid case: a bare host is not a SIP URI.
    assert!(matches!(
        resolver.resolve_uri("tilu.liu.").await,
        Err(SresError::InvalidUri(_))
    ));
    assert!(matches!(
        resolver.resolve_uri("sip:example.com;transport=sctp").await,
        Err(SresError::InvalidTransport(_))
    ));
}

#[tokio::test]
async fn sips_transport_tcp_is_secure_tcp_like_upstream() {
    let (_server, resolver) = sip_resolver(DnsZone::new()).await;

    for target in [
        SipTarget::parse("sips:127.0.0.1;transport=tcp").unwrap(),
        SipTarget::new(SipScheme::Sips, "127.0.0.1").with_transport(SipTransport::Tcp),
    ] {
        let results = resolver.resolve_target(&target).await.unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].transport, SipTransport::Tls);
        assert_eq!(results[0].address.port(), 5061);
    }

    let target = SipTarget::new(SipScheme::Sips, "127.0.0.1").with_transport(SipTransport::Udp);
    assert!(matches!(
        resolver.resolve_target(&target).await,
        Err(SresError::NoTransport(_))
    ));
}

#[tokio::test]
async fn struct_api_accepts_downstream_parsed_target_without_uri_parsing() {
    let zone = tcp_only_zone("structured.example.com", "pbx.structured.example.com", 5080);
    let (_server, resolver) = sip_resolver(zone).await;
    let target = SipTarget {
        scheme: SipScheme::Sip,
        host: "structured.example.com".to_owned(),
        port: None,
        transport: None,
    };

    let results = resolver.resolve_target(&target).await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(11, 12, 13, 14), 5080)
    );
}

#[tokio::test]
async fn sips_discards_nonsecure_naptr_and_uses_secure_srv_fallback() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "example.com",
        1,
        1,
        "s",
        "SIP+D2U",
        "_sip._udp.example.com",
    ));
    zone.insert(srv(
        "_sips._tcp.example.com",
        1,
        100,
        5061,
        "secure.example.com",
    ));
    zone.insert(a("secure.example.com", Ipv4Addr::new(192, 0, 2, 61)));
    let (_server, resolver) = sip_resolver(zone).await;

    let results = resolver.resolve_uri("sips:example.com").await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].transport, SipTransport::Tls);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(192, 0, 2, 61), 5061)
    );
    assert_eq!(results[0].source, SipResolutionSource::Srv);
}

#[tokio::test]
async fn lookup_stage_flags_skip_naptr_or_srv_queries() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "flags.example.com",
        1,
        1,
        "s",
        "SIP+D2U",
        "_sip._udp.flags.example.com",
    ));
    zone.insert(srv(
        "_sip._udp.flags.example.com",
        1,
        100,
        5060,
        "direct.flags.example.com",
    ));
    zone.insert(a("direct.flags.example.com", Ipv4Addr::new(192, 0, 2, 70)));
    zone.insert(a("flags.example.com", Ipv4Addr::new(192, 0, 2, 71)));
    let (server, resolver) = sip_resolver(zone).await;
    let target = SipTarget::parse("sip:flags.example.com").unwrap();

    let no_naptr = SipResolutionOptions::default().naptr(false);
    let results = resolver
        .resolve_target_with_options(&target, &no_naptr)
        .await
        .unwrap();
    assert_eq!(results[0].source, SipResolutionSource::Srv);
    assert!(server
        .queries()
        .iter()
        .all(|query| query.name != "flags.example.com."
            || !matches!(query.qtype, sofia_sresolv::RecordType::Naptr)));

    let no_srv = SipResolutionOptions::default().naptr(false).srv(false);
    let results = resolver
        .resolve_target_with_options(&target, &no_srv)
        .await
        .unwrap();
    assert_eq!(results[0].source, SipResolutionSource::Address);
}

#[tokio::test]
async fn numeric_explicit_tls_without_port_uses_tls_default_port() {
    let (server, resolver) = sip_resolver(DnsZone::new()).await;
    let results = resolver
        .resolve_uri("sip:192.0.2.44;transport=tls")
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].transport, SipTransport::Tls);
    assert_eq!(results[0].address.port(), 5061);
    assert_eq!(server.query_count(), 0);
}

#[tokio::test]
async fn unsupported_naptr_flags_do_not_hide_later_processable_order() {
    let mut zone = DnsZone::new();
    zone.insert(naptr(
        "flags2.example.com",
        10,
        50,
        "u",
        "SIP+D2U",
        "_sip._udp.flags2.example.com",
    ));
    zone.insert(naptr(
        "flags2.example.com",
        20,
        50,
        "s",
        "SIP+D2T",
        "_sip._tcp.flags2.example.com",
    ));
    zone.insert(srv(
        "_sip._tcp.flags2.example.com",
        1,
        100,
        5060,
        "tcp.flags2.example.com",
    ));
    zone.insert(a("tcp.flags2.example.com", Ipv4Addr::new(192, 0, 2, 121)));
    let (_server, resolver) = sip_resolver(zone).await;

    let results = resolver
        .resolve_uri("sip:flags2.example.com")
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].transport, SipTransport::Tcp);
    assert_eq!(
        results[0].address,
        socket(Ipv4Addr::new(192, 0, 2, 121), 5060)
    );
}
