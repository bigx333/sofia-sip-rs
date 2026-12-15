//! End-to-end asynchronous resolver tests against an in-process UDP/TCP DNS
//! server. No external network or system resolver is used.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use common::{a, aaaa, cname, ptr, resolver_for, soa, DnsZone, MockDnsServer, QueryProtocol};
use sofia_sresolv::{
    CacheLookup, NegativeKind, RData, RecordType, ResponseCode, SresConfig, SresError, SresResolver,
};

#[tokio::test]
async fn udp_a_query_returns_wire_record() {
    let mut zone = DnsZone::new();
    zone.insert(a("test.example.com", Ipv4Addr::new(12, 13, 14, 25)));
    let server = MockDnsServer::start(zone).await;
    let resolver = resolver_for(&server);

    let records = resolver
        .resolve("test.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].name, "test.example.com.");
    assert!(matches!(
        records[0].data,
        RData::A(address) if address == Ipv4Addr::new(12, 13, 14, 25)
    ));
    assert_eq!(server.query_count(), 1);
    assert_eq!(server.queries()[0].protocol, QueryProtocol::Udp);
}

#[tokio::test]
async fn positive_cache_avoids_second_network_query() {
    let mut zone = DnsZone::new();
    zone.insert(a("cache.example.com", Ipv4Addr::new(192, 0, 2, 10)));
    let server = MockDnsServer::start(zone).await;
    let resolver = resolver_for(&server);

    resolver
        .resolve("cache.example.com", RecordType::A)
        .await
        .unwrap();
    resolver
        .resolve("cache.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(server.query_count(), 1);
    assert!(matches!(
        resolver.cache().get("cache.example.com", RecordType::A),
        CacheLookup::Positive(_)
    ));
}

#[tokio::test]
async fn cname_answer_includes_alias_and_terminal_address() {
    let mut zone = DnsZone::new();
    zone.insert(cname("cname1.example.com", "a.example.com"));
    zone.insert(a("a.example.com", Ipv4Addr::new(11, 12, 13, 14)));
    let server = MockDnsServer::start(zone).await;
    let resolver = resolver_for(&server);

    let records = resolver
        .resolve("cname1.example.com", RecordType::A)
        .await
        .unwrap();
    assert!(records
        .iter()
        .any(|record| matches!(record.data, RData::Cname(_))));
    assert!(records.iter().any(|record| matches!(
        record.data,
        RData::A(address) if address == Ipv4Addr::new(11, 12, 13, 14)
    )));

    // The cached alias chain is complete and also avoids another query.
    resolver
        .resolve("cname1.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(server.query_count(), 1);
}

#[tokio::test]
async fn nxdomain_and_nodata_are_negative_cached() {
    let mut zone = DnsZone::new();
    zone.insert(soa("example.com", 30));
    zone.insert(aaaa("empty.example.com", Ipv6Addr::LOCALHOST));
    let server = MockDnsServer::start(zone).await;
    let resolver = resolver_for(&server);

    let missing = resolver.resolve("missing.example.com", RecordType::A).await;
    assert!(matches!(missing, Err(SresError::NoSuchName(_))));
    assert!(matches!(
        resolver.cache().get("missing.example.com", RecordType::A),
        CacheLookup::Negative(NegativeKind::NxDomain)
    ));
    resolver
        .resolve("missing.example.com", RecordType::A)
        .await
        .unwrap_err();

    let empty = resolver.resolve("empty.example.com", RecordType::A).await;
    assert!(matches!(empty, Err(SresError::NoData { .. })));
    assert!(matches!(
        resolver.cache().get("empty.example.com", RecordType::A),
        CacheLookup::Negative(NegativeKind::NoData)
    ));
    resolver
        .resolve("empty.example.com", RecordType::A)
        .await
        .unwrap_err();

    // Each negative answer required exactly one network query; subsequent
    // queries were answered by the negative cache.
    assert_eq!(server.query_count(), 2);
}

#[tokio::test]
async fn truncated_udp_response_falls_back_to_tcp() {
    let mut zone = DnsZone::new();
    zone.insert(a("large.example.com", Ipv4Addr::new(192, 0, 2, 99)));
    let server = MockDnsServer::start(zone).await;
    server.set_truncate_udp(true);
    let resolver = resolver_for(&server);

    let records = resolver
        .resolve("large.example.com", RecordType::A)
        .await
        .unwrap();
    assert!(matches!(records[0].data, RData::A(_)));
    let protocols = server
        .queries()
        .iter()
        .map(|query| query.protocol)
        .collect::<Vec<_>>();
    assert_eq!(protocols, vec![QueryProtocol::Udp, QueryProtocol::Tcp]);
}

#[tokio::test]
async fn mismatched_query_id_is_ignored_until_retry() {
    let mut zone = DnsZone::new();
    zone.insert(a("id.example.com", Ipv4Addr::new(192, 0, 2, 77)));
    let server = MockDnsServer::start(zone).await;
    server.send_wrong_id_once();
    let resolver = resolver_for(&server);

    resolver
        .resolve("id.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(server.query_count(), 2);
    let ids = server
        .queries()
        .iter()
        .map(|query| query.id)
        .collect::<Vec<_>>();
    assert_eq!(ids[0], ids[1], "retries preserve the query ID");
}

#[tokio::test]
async fn dropped_queries_retry_with_backoff_then_time_out() {
    let server = MockDnsServer::start(DnsZone::new()).await;
    server.set_drop_queries(true);
    let resolver = resolver_for(&server);

    let error = resolver
        .resolve("timeout.example.net", RecordType::A)
        .await
        .unwrap_err();
    assert!(matches!(error, SresError::Timeout { attempts: 2, .. }));
    assert_eq!(server.query_count(), 2);
}

#[tokio::test]
async fn hosts_file_entries_answer_a_and_aaaa_without_network() {
    let server = MockDnsServer::start(DnsZone::new()).await;
    let config = SresConfig::builder()
        .nameserver(server.addr())
        .timeout(Duration::from_millis(20))
        .hosts_entry(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)), "local.example")
        .hosts_entry(IpAddr::V6("2001:db8::20".parse().unwrap()), "local.example")
        .build();
    let resolver = SresResolver::new(config).unwrap();

    let v4 = resolver
        .resolve("local.example", RecordType::A)
        .await
        .unwrap();
    assert!(matches!(
        v4[0].data,
        RData::A(address) if address == Ipv4Addr::new(192, 0, 2, 20)
    ));
    let v6 = resolver
        .resolve("local.example", RecordType::Aaaa)
        .await
        .unwrap();
    assert!(matches!(v6[0].data, RData::Aaaa(_)));
    let all = resolver.lookup_host("local.example").await.unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(server.query_count(), 0);
}

#[tokio::test]
async fn search_domains_expand_relative_names() {
    let mut zone = DnsZone::new();
    zone.insert(a("host.example.com", Ipv4Addr::new(192, 0, 2, 30)));
    let server = MockDnsServer::start(zone).await;
    let config = SresConfig::builder()
        .nameserver(server.addr())
        .search_domain("example.com")
        .unwrap()
        .timeout(Duration::from_millis(30))
        .attempts(1)
        .build();
    let resolver = SresResolver::new(config).unwrap();

    let records = resolver.search("host", RecordType::A).await.unwrap();
    assert!(matches!(records[0].data, RData::A(_)));
    assert_eq!(server.queries()[0].name, "host.example.com.");
}

#[tokio::test]
async fn cname_without_terminal_answer_triggers_followup_query() {
    let mut zone = DnsZone::new().without_cname_chaining();
    zone.insert(cname("alias.example.com", "real.example.com"));
    zone.insert(a("real.example.com", Ipv4Addr::new(192, 0, 2, 88)));
    let server = MockDnsServer::start(zone).await;
    let resolver = resolver_for(&server);

    let records = resolver
        .resolve("alias.example.com", RecordType::A)
        .await
        .unwrap();
    assert!(records
        .iter()
        .any(|record| matches!(record.data, RData::Cname(_))));
    assert!(records.iter().any(|record| matches!(
        record.data,
        RData::A(address) if address == Ipv4Addr::new(192, 0, 2, 88)
    )));
    let names = server
        .queries()
        .into_iter()
        .map(|query| query.name)
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["alias.example.com.", "real.example.com."]);
}

#[tokio::test]
async fn failed_first_nameserver_falls_back_to_second() {
    let blackhole = MockDnsServer::start(DnsZone::new()).await;
    blackhole.set_drop_queries(true);
    let mut zone = DnsZone::new();
    zone.insert(a("fallback.example.com", Ipv4Addr::new(192, 0, 2, 99)));
    let working = MockDnsServer::start(zone).await;
    let config = SresConfig::builder()
        .nameservers([blackhole.addr(), working.addr()])
        .timeout(Duration::from_millis(25))
        .attempts(1)
        .build();
    let resolver = SresResolver::new(config).unwrap();

    let records = resolver
        .resolve("fallback.example.com", RecordType::A)
        .await
        .unwrap();
    assert!(matches!(records[0].data, RData::A(_)));
    assert_eq!(blackhole.query_count(), 1);
    assert_eq!(working.query_count(), 1);
}

#[tokio::test]
async fn rotate_option_changes_initial_nameserver_order() {
    let mut first_zone = DnsZone::new();
    first_zone.insert(a("rotate.example.com", Ipv4Addr::new(192, 0, 2, 1)));
    let first = MockDnsServer::start(first_zone).await;
    let mut second_zone = DnsZone::new();
    second_zone.insert(a("rotate.example.com", Ipv4Addr::new(192, 0, 2, 2)));
    let second = MockDnsServer::start(second_zone).await;
    let config = SresConfig::builder()
        .nameservers([first.addr(), second.addr()])
        .timeout(Duration::from_millis(20))
        .attempts(1)
        .rotate(true)
        .build();
    let resolver = SresResolver::new(config).unwrap();

    resolver
        .resolve("rotate.example.com", RecordType::A)
        .await
        .unwrap();
    resolver.cache().clear();
    resolver
        .resolve("rotate.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(first.query_count(), 1);
    assert_eq!(second.query_count(), 1);
}

#[tokio::test]
async fn reverse_ipv4_lookup_uses_in_addr_arpa() {
    let mut zone = DnsZone::new();
    zone.insert(ptr("1.2.0.192.in-addr.arpa", "host.example.com"));
    let server = MockDnsServer::start(zone).await;
    let resolver = resolver_for(&server);

    let records = resolver
        .reverse_lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        .await
        .unwrap();
    assert!(matches!(
        &records[0].data,
        RData::Ptr(target) if target == "host.example.com."
    ));
    assert_eq!(server.queries()[0].name, "1.2.0.192.in-addr.arpa.");
}

#[tokio::test]
async fn server_failure_response_is_returned_without_caching() {
    let server = MockDnsServer::start(DnsZone::new()).await;
    server.set_response_code(ResponseCode::ServerFailure);
    let resolver = resolver_for(&server);

    let error = resolver
        .resolve("failure.example.com", RecordType::A)
        .await
        .unwrap_err();
    assert!(matches!(error, SresError::Response { code: 2, .. }));
    assert!(matches!(
        resolver.cache().get("failure.example.com", RecordType::A),
        CacheLookup::Miss
    ));
}

#[tokio::test]
async fn reverse_ipv6_lookup_can_use_legacy_ip6_int_suffix() {
    let address: Ipv6Addr = "3ffe:1200:3012:c000:0a08:20ff:fe7d:e7ac".parse().unwrap();
    let reverse = "c.a.7.e.d.7.e.f.f.f.0.2.8.0.a.0.0.0.0.c.2.1.0.3.0.0.2.1.e.f.f.3.ip6.int";
    let mut zone = DnsZone::new();
    zone.insert(ptr(reverse, "host.example.com"));
    let server = MockDnsServer::start(zone).await;
    let config = SresConfig::builder()
        .nameserver(server.addr())
        .timeout(Duration::from_millis(30))
        .attempts(1)
        .ip6_dotint(true)
        .build();
    let resolver = SresResolver::new(config).unwrap();

    let records = resolver.reverse_lookup(IpAddr::V6(address)).await.unwrap();
    assert!(matches!(&records[0].data, RData::Ptr(target) if target == "host.example.com."));
    assert_eq!(server.queries()[0].name, format!("{reverse}."));
}

#[tokio::test]
async fn zero_soa_minimum_disables_negative_caching() {
    let mut zone = DnsZone::new();
    zone.insert(soa("example.com", 0));
    let server = MockDnsServer::start(zone).await;
    let resolver = resolver_for(&server);

    for _ in 0..2 {
        let error = resolver
            .resolve("missing.example.com", RecordType::A)
            .await
            .unwrap_err();
        assert!(matches!(error, SresError::NoSuchName(_)));
    }
    assert_eq!(server.query_count(), 2);
}

#[tokio::test]
async fn malformed_truncated_udp_response_still_falls_back_to_tcp() {
    let mut zone = DnsZone::new();
    zone.insert(a("partial.example.com", Ipv4Addr::new(192, 0, 2, 98)));
    let server = MockDnsServer::start(zone).await;
    server.set_malformed_truncate_udp(true);
    let resolver = resolver_for(&server);

    let records = resolver
        .resolve("partial.example.com", RecordType::A)
        .await
        .unwrap();
    assert!(matches!(records[0].data, RData::A(_)));
    let protocols = server
        .queries()
        .iter()
        .map(|query| query.protocol)
        .collect::<Vec<_>>();
    assert_eq!(protocols, vec![QueryProtocol::Udp, QueryProtocol::Tcp]);
}

#[tokio::test]
async fn server_failure_tries_secondary_nameserver() {
    let failing = MockDnsServer::start(DnsZone::new()).await;
    failing.set_response_code(ResponseCode::ServerFailure);
    let mut zone = DnsZone::new();
    zone.insert(a("fallback.example.com", Ipv4Addr::new(192, 0, 2, 111)));
    let answering = MockDnsServer::start(zone).await;
    let config = SresConfig::builder()
        .nameserver(failing.addr())
        .nameserver(answering.addr())
        .timeout(Duration::from_millis(40))
        .attempts(2)
        .build();
    let resolver = SresResolver::new(config).unwrap();

    let records = resolver
        .resolve("fallback.example.com", RecordType::A)
        .await
        .unwrap();
    assert!(matches!(records[0].data, RData::A(_)));
    assert_eq!(failing.query_count(), 1);
    assert_eq!(answering.query_count(), 1);
}

#[tokio::test]
async fn nxdomain_after_cname_is_cached_at_missing_target_without_erasing_alias() {
    let mut zone = DnsZone::new();
    zone.insert(soa("example.com", 30));
    zone.insert(cname("alias.example.com", "missing-target.example.com"));
    let server = MockDnsServer::start(zone).await;
    let resolver = resolver_for(&server);

    let error = resolver
        .resolve("alias.example.com", RecordType::A)
        .await
        .unwrap_err();
    assert!(matches!(error, SresError::NoSuchName(_)));
    assert!(matches!(
        resolver.cache().get("alias.example.com", RecordType::Cname),
        CacheLookup::Positive(_)
    ));
    assert_eq!(
        resolver
            .cache()
            .get("missing-target.example.com", RecordType::A),
        CacheLookup::Negative(NegativeKind::NxDomain)
    );
    assert_eq!(server.query_count(), 1);
}

#[tokio::test]
async fn cname_targets_are_answered_from_hosts_file() {
    let zone = DnsZone::new().without_cname_chaining();
    let mut zone = zone;
    zone.insert(cname("alias.example.com", "local-target.example.com"));
    let server = MockDnsServer::start(zone).await;
    let config = SresConfig::builder()
        .nameserver(server.addr())
        .timeout(Duration::from_millis(40))
        .attempts(2)
        .hosts_entry(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 130)),
            "local-target.example.com",
        )
        .build();
    let resolver = SresResolver::new(config).unwrap();

    let records = resolver
        .resolve("alias.example.com", RecordType::A)
        .await
        .unwrap();
    assert!(matches!(records[0].data, RData::Cname(_)));
    assert!(matches!(
        records[1].data,
        RData::A(address) if address == Ipv4Addr::new(192, 0, 2, 130)
    ));
    assert_eq!(server.query_count(), 1);
}

#[tokio::test]
async fn questionless_truncated_udp_response_falls_back_to_tcp() {
    let mut zone = DnsZone::new();
    zone.insert(a("header-only.example.com", Ipv4Addr::new(192, 0, 2, 140)));
    let server = MockDnsServer::start(zone).await;
    server.set_questionless_truncate_udp(true);
    let resolver = resolver_for(&server);

    let records = resolver
        .resolve("header-only.example.com", RecordType::A)
        .await
        .unwrap();
    assert!(matches!(records[0].data, RData::A(_)));
    let protocols = server
        .queries()
        .iter()
        .map(|query| query.protocol)
        .collect::<Vec<_>>();
    assert_eq!(protocols, vec![QueryProtocol::Udp, QueryProtocol::Tcp]);
}
