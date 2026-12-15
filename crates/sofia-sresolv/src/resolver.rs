//! Asynchronous DNS resolver built on Tokio.
//!
//! Queries are sent over UDP with TCP fallback when the truncation bit is
//! set. The resolver matches response IDs, retries with exponential backoff,
//! maintains positive and negative caches, honors search domains, and checks
//! static hosts-file entries before sending address queries to DNS.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time;
use tracing::{debug, trace};

use crate::cache::{CacheLookup, NegativeKind, SresCache};
use crate::config::SresConfig;
use crate::domain::{canonicalize_domain, expand_search, reverse_name};
use crate::error::SresError;
use crate::wire::{Packet, RData, RecordType, ResourceRecord, ResponseCode, CLASS_IN};

/// Cloneable asynchronous DNS resolver.
#[derive(Clone, Debug)]
pub struct SresResolver {
    config: Arc<SresConfig>,
    cache: SresCache,
    rotation: Arc<AtomicUsize>,
}

impl SresResolver {
    /// Creates a resolver from an explicit configuration.
    pub fn new(config: SresConfig) -> Result<Self, SresError> {
        if config.nameservers.is_empty() {
            return Err(SresError::NoNameservers);
        }
        Ok(Self {
            config: Arc::new(config),
            cache: SresCache::new(),
            rotation: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Creates a resolver using `/etc/resolv.conf` and `/etc/hosts`.
    pub fn system() -> Result<Self, SresError> {
        Self::new(SresConfig::system()?)
    }

    /// Creates a resolver sharing `cache` with other resolver instances.
    pub fn with_cache(config: SresConfig, cache: SresCache) -> Result<Self, SresError> {
        if config.nameservers.is_empty() {
            return Err(SresError::NoNameservers);
        }
        Ok(Self {
            config: Arc::new(config),
            cache,
            rotation: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Returns the immutable configuration.
    pub fn config(&self) -> &SresConfig {
        &self.config
    }

    /// Returns the cloneable cache handle.
    pub fn cache(&self) -> SresCache {
        self.cache.clone()
    }

    /// Resolves one absolute or relative name exactly as written; no search
    /// domains are applied. Use [`SresResolver::search`] for resolver search
    /// semantics.
    #[tracing::instrument(skip(self), fields(name, qtype = %qtype))]
    pub async fn resolve(
        &self,
        name: &str,
        qtype: RecordType,
    ) -> Result<Vec<ResourceRecord>, SresError> {
        let canonical = canonicalize_domain(name)?;

        if let Some(records) = self.hosts_records(&canonical, qtype) {
            debug!(%canonical, %qtype, "answering address query from hosts table");
            return Ok(records);
        }

        match self.cache.get_recursive(&canonical, qtype) {
            CacheLookup::Positive(records) => {
                trace!(%canonical, %qtype, count = records.len(), "cache hit");
                return Ok(records);
            }
            CacheLookup::Negative(kind) => {
                trace!(%canonical, %qtype, ?kind, "negative cache hit");
                return Err(negative_error(kind, canonical, qtype));
            }
            CacheLookup::Miss => {}
        }

        let mut visited = Vec::new();
        self.resolve_uncached(canonical, qtype, &mut visited).await
    }

    /// Resolves a name using the configured search-domain list and `ndots`.
    ///
    /// Search candidates are tried sequentially. Positive answers short-circuit
    /// the search. Network and server failures are returned immediately rather
    /// than multiplying an outage by every search suffix; NXDOMAIN and NODATA
    /// answers advance to the next candidate.
    pub async fn search(
        &self,
        name: &str,
        qtype: RecordType,
    ) -> Result<Vec<ResourceRecord>, SresError> {
        let candidates = expand_search(name, &self.config.search_domains, self.config.ndots)?;
        let mut last_error = None;

        for candidate in candidates {
            match self.resolve(&candidate, qtype).await {
                Ok(records) => return Ok(records),
                Err(error) if error.is_no_such_name() || error.is_no_data() => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }

        Err(last_error.unwrap_or_else(|| SresError::NoData {
            name: name.to_owned(),
            record_type: qtype.name(),
        }))
    }

    /// Looks up A and AAAA addresses for a host. Hosts-file entries are
    /// consulted first. If one address family fails but the other succeeds,
    /// the successful family is returned; if both fail, the first error is
    /// returned.
    pub async fn lookup_host(&self, name: &str) -> Result<Vec<IpAddr>, SresError> {
        let mut addresses = Vec::new();
        let mut first_error = None;

        for qtype in [RecordType::Aaaa, RecordType::A] {
            if qtype == RecordType::Aaaa && !self.config.inet6 {
                continue;
            }
            match self.resolve(name, qtype).await {
                Ok(records) => {
                    addresses.extend(records.iter().filter_map(|record| match record.data {
                        RData::A(address) => Some(IpAddr::V4(address)),
                        RData::Aaaa(address) => Some(IpAddr::V6(address)),
                        _ => None,
                    }));
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }

        if addresses.is_empty() {
            Err(first_error.unwrap_or_else(|| SresError::NoData {
                name: name.to_owned(),
                record_type: "A/AAAA",
            }))
        } else {
            addresses.sort();
            addresses.dedup();
            Ok(addresses)
        }
    }

    /// Performs a reverse PTR lookup for an IP address.
    pub async fn reverse_lookup(&self, address: IpAddr) -> Result<Vec<ResourceRecord>, SresError> {
        self.resolve(
            &reverse_name(address, self.config.ip6_dotint),
            RecordType::Ptr,
        )
        .await
    }

    fn hosts_records(&self, canonical: &str, qtype: RecordType) -> Option<Vec<ResourceRecord>> {
        if !matches!(qtype, RecordType::A | RecordType::Aaaa) {
            return None;
        }
        let ipv6 = qtype == RecordType::Aaaa;
        let host_addresses = self.config.hosts.lookup_family(canonical, ipv6);
        if host_addresses.is_empty() {
            return None;
        }
        Some(
            host_addresses
                .into_iter()
                .map(|address| {
                    let data = match address {
                        IpAddr::V4(address) => RData::A(address),
                        IpAddr::V6(address) => RData::Aaaa(address),
                    };
                    ResourceRecord::new(canonical.to_owned(), u32::MAX, data)
                })
                .collect(),
        )
    }

    async fn resolve_uncached(
        &self,
        name: String,
        qtype: RecordType,
        visited: &mut Vec<String>,
    ) -> Result<Vec<ResourceRecord>, SresError> {
        if visited.iter().any(|seen| seen == &name) || visited.len() >= 16 {
            return Err(SresError::NoData {
                name,
                record_type: qtype.name(),
            });
        }
        visited.push(name.clone());

        let answers = self.query_network_exact(&name, qtype).await?;
        if qtype == RecordType::Cname || has_record_type(&answers, qtype) {
            return Ok(answers);
        }

        let target = answers.iter().find_map(|record| match &record.data {
            RData::Cname(target) => Some(target.clone()),
            _ => None,
        });
        let Some(target) = target else {
            return Err(SresError::NoData {
                name,
                record_type: qtype.name(),
            });
        };
        let target = canonicalize_domain(&target)?;

        // Hosts-file overrides apply not only to the originally queried
        // owner but also to the canonical target selected by DNS.
        if let Some(mut terminal) = self.hosts_records(&target, qtype) {
            let mut combined = answers;
            combined.append(&mut terminal);
            return Ok(combined);
        }

        // Some servers omit terminal address records even when they include
        // the CNAME. First consult the cache; then issue a follow-up query.
        match self.cache.get_recursive(&target, qtype) {
            CacheLookup::Positive(mut terminal) => {
                let mut combined = answers;
                combined.append(&mut terminal);
                return Ok(combined);
            }
            CacheLookup::Negative(kind) => return Err(negative_error(kind, target, qtype)),
            CacheLookup::Miss => {}
        }

        let mut terminal = Box::pin(self.resolve_uncached(target, qtype, visited)).await?;
        let mut combined = answers;
        combined.append(&mut terminal);
        Ok(combined)
    }

    async fn query_network_exact(
        &self,
        name: &str,
        qtype: RecordType,
    ) -> Result<Vec<ResourceRecord>, SresError> {
        let packet = self.exchange_query(name, qtype).await?;
        let answers = packet.answers.clone();

        // Positive answer-chain records are useful even when the direct
        // query result is a CNAME or an error. Authority SOA records are
        // still consulted for the negative TTL below, while authority and
        // additional section data is deliberately kept out of the cache.
        cache_response_records(&self.cache, &packet, name, qtype);

        match packet.header.response_code {
            ResponseCode::NoError => {}
            ResponseCode::NameError => {
                let ttl = negative_ttl(&packet);
                let missing_name = nxdomain_cache_name(&packet, name);
                let _ = self.cache.insert_negative(
                    &missing_name,
                    qtype,
                    NegativeKind::NxDomain,
                    Duration::from_secs(ttl),
                );
                return Err(SresError::NoSuchName(name.to_owned()));
            }
            code => {
                return Err(SresError::Response {
                    name: name.to_owned(),
                    code: code.code(),
                });
            }
        }

        let has_answer = has_record_type(&answers, qtype);
        let has_cname = has_record_type(&answers, RecordType::Cname);
        if answers.is_empty() || (!has_answer && !has_cname) {
            let ttl = negative_ttl(&packet);
            let _ = self.cache.insert_negative(
                name,
                qtype,
                NegativeKind::NoData,
                Duration::from_secs(ttl),
            );
            return Err(SresError::NoData {
                name: name.to_owned(),
                record_type: qtype.name(),
            });
        }

        Ok(answers)
    }

    async fn exchange_query(&self, name: &str, qtype: RecordType) -> Result<Packet, SresError> {
        if self.config.nameservers.is_empty() {
            return Err(SresError::NoNameservers);
        }

        let id = rand::thread_rng().gen::<u16>();
        let query = Packet::new_query(id, name, qtype).encode()?;
        let mut last_error = None;
        let mut error_response = None::<Packet>;
        let mut error_servers = HashSet::new();
        let attempts = self.config.attempts.max(1);

        'attempts: for attempt in 0..attempts {
            let timeout = backoff_timeout(self.config.timeout, attempt);
            for server in self.ordered_nameservers() {
                if error_servers.contains(&server) {
                    continue;
                }
                trace!(%server, attempt, %name, %qtype, "sending DNS query");
                let udp_result = udp_exchange(server, &query, id, timeout).await;
                let response = match udp_result {
                    Ok(response) => response,
                    Err(error) => {
                        trace!(%server, attempt, error = %error, "UDP query attempt failed");
                        last_error = Some(error);
                        continue;
                    }
                };

                let packet = match Packet::decode(&response) {
                    // A truncated UDP response may omit even the question
                    // section. Its contents cannot be validated as a complete
                    // answer, so fetch the full response over TCP first.
                    Ok(packet) if packet.header.truncated => packet,
                    Ok(packet) => match validate_response_packet(&packet, id, name, qtype) {
                        Ok(()) => packet,
                        Err(error) => {
                            last_error = Some(error);
                            continue;
                        }
                    },
                    Err(error) => {
                        if response_indicates_truncation(&response) {
                            debug!(%server, %name, %qtype, "malformed truncated UDP response; retrying over TCP");
                            match tcp_fallback_exchange(server, &query, id, name, qtype, timeout)
                                .await
                            {
                                Ok(packet) => {
                                    if retryable_dns_error(packet.header.response_code) {
                                        error_servers.insert(server);
                                        error_response.get_or_insert(packet);
                                        if error_servers.len() == self.config.nameservers.len() {
                                            break 'attempts;
                                        }
                                        continue;
                                    }
                                    return Ok(packet);
                                }
                                Err(error) => {
                                    last_error = Some(error);
                                    continue;
                                }
                            }
                        }
                        last_error = Some(error);
                        continue;
                    }
                };

                if packet.header.truncated {
                    debug!(%server, %name, %qtype, "UDP response truncated; retrying over TCP");
                    match tcp_fallback_exchange(server, &query, id, name, qtype, timeout).await {
                        Ok(packet) => {
                            if retryable_dns_error(packet.header.response_code) {
                                error_servers.insert(server);
                                error_response.get_or_insert(packet);
                                if error_servers.len() == self.config.nameservers.len() {
                                    break 'attempts;
                                }
                                continue;
                            }
                            return Ok(packet);
                        }
                        Err(error) => {
                            last_error = Some(error);
                            continue;
                        }
                    }
                }

                if retryable_dns_error(packet.header.response_code) {
                    error_servers.insert(server);
                    error_response.get_or_insert(packet);
                    if error_servers.len() == self.config.nameservers.len() {
                        break 'attempts;
                    }
                    continue;
                }
                return Ok(packet);
            }
        }

        if let Some(packet) = error_response {
            return Ok(packet);
        }

        Err(match last_error {
            Some(SresError::Timeout { .. }) | None => SresError::Timeout {
                name: name.to_owned(),
                attempts,
            },
            Some(error) => error,
        })
    }

    fn ordered_nameservers(&self) -> Vec<SocketAddr> {
        let servers = &self.config.nameservers;
        if !self.config.rotate || servers.len() <= 1 {
            return servers.clone();
        }
        let start = self.rotation.fetch_add(1, Ordering::Relaxed) % servers.len();
        servers[start..]
            .iter()
            .chain(&servers[..start])
            .copied()
            .collect::<Vec<_>>()
    }
}

fn nxdomain_cache_name(packet: &Packet, query_name: &str) -> String {
    let mut current = canonicalize_domain(query_name).unwrap_or_else(|_| query_name.to_owned());
    let mut visited = HashSet::new();

    for _ in 0..16 {
        if !visited.insert(current.clone()) {
            break;
        }
        let next = packet.answers.iter().find_map(|record| {
            let RData::Cname(target) = &record.data else {
                return None;
            };
            let owner = canonical_cache_name(&record.name)?;
            if owner == current {
                canonical_cache_name(target)
            } else {
                None
            }
        });
        let Some(next) = next else {
            break;
        };
        current = next;
    }

    current
}

fn retryable_dns_error(code: ResponseCode) -> bool {
    !matches!(code, ResponseCode::NoError | ResponseCode::NameError)
}

fn response_indicates_truncation(response: &Bytes) -> bool {
    response.len() >= 4 && response[2] & 0x02 != 0
}

async fn tcp_fallback_exchange(
    server: SocketAddr,
    query: &Bytes,
    expected_id: u16,
    expected_name: &str,
    expected_qtype: RecordType,
    timeout: Duration,
) -> Result<Packet, SresError> {
    let response = tcp_exchange(server, query, timeout).await?;
    let packet = Packet::decode(&response)?;
    validate_response_packet(&packet, expected_id, expected_name, expected_qtype)?;
    Ok(packet)
}

fn canonical_cache_name(name: &str) -> Option<String> {
    canonicalize_domain(name).ok()
}

fn target_names(record: &ResourceRecord) -> Vec<&str> {
    match &record.data {
        RData::Cname(target) | RData::Ptr(target) => vec![target],
        RData::Mx { exchange, .. } => vec![exchange],
        RData::Srv { target, .. } => vec![target],
        RData::Naptr { replacement, .. } => vec![replacement],
        _ => Vec::new(),
    }
}

fn validate_response_packet(
    packet: &Packet,
    expected_id: u16,
    expected_name: &str,
    expected_qtype: RecordType,
) -> Result<(), SresError> {
    if packet.header.id != expected_id {
        return Err(SresError::decode("response ID mismatch"));
    }
    if !packet.header.response {
        return Err(SresError::decode("DNS packet is not a response"));
    }
    if packet.header.opcode != 0 {
        return Err(SresError::decode("DNS response uses a non-standard opcode"));
    }
    let Some(question) = packet.questions.first() else {
        return Err(SresError::decode("DNS response has no question"));
    };
    if question.qtype != expected_qtype
        || question.qclass != CLASS_IN
        || !question.name.eq_ignore_ascii_case(expected_name)
    {
        return Err(SresError::decode(
            "DNS response question does not match query",
        ));
    }
    Ok(())
}

/// Caches records that are part of the answer chain for this query.
///
/// Authority and additional section data is deliberately not cached: this
/// resolver uses authority SOA data for negative TTL calculation, but glue
/// and other extra-section records can cross administrative boundaries and
/// are not needed for correctness because indirection targets are explicitly
/// re-queried when they are not already cached. Within the answer section,
/// CNAME, SRV, MX, NAPTR, and PTR targets are treated as part of the chain
/// because those records are exactly the indirections a resolver must chase.
fn cache_response_records(cache: &SresCache, packet: &Packet, query_name: &str, qtype: RecordType) {
    let mut trusted_names = HashSet::new();
    if let Some(query_name) = canonical_cache_name(query_name) {
        trusted_names.insert(query_name);
    }

    let mut processed = HashSet::new();
    loop {
        let mut added_name = false;
        for (index, record) in packet.answers.iter().enumerate() {
            let Some(owner) = canonical_cache_name(&record.name) else {
                continue;
            };
            if !trusted_names.contains(&owner) {
                continue;
            }
            if !processed.insert(index) {
                continue;
            }
            for target in target_names(record) {
                if let Some(target) = canonical_cache_name(target) {
                    added_name |= trusted_names.insert(target);
                }
            }
        }
        if !added_name {
            break;
        }
    }

    for record in &packet.answers {
        let cacheable_type = qtype == RecordType::Any
            || record.record_type() == qtype
            || record.record_type() == RecordType::Cname;
        if cacheable_type
            && canonical_cache_name(&record.name)
                .is_some_and(|owner| trusted_names.contains(&owner))
        {
            let _ = cache.insert(record.clone());
        }
    }
}

fn has_record_type(records: &[ResourceRecord], qtype: RecordType) -> bool {
    qtype == RecordType::Any && !records.is_empty()
        || records.iter().any(|record| record.record_type() == qtype)
}

fn negative_error(kind: NegativeKind, name: String, qtype: RecordType) -> SresError {
    match kind {
        NegativeKind::NxDomain => SresError::NoSuchName(name),
        NegativeKind::NoData => SresError::NoData {
            name,
            record_type: qtype.name(),
        },
    }
}

fn negative_ttl(packet: &Packet) -> u64 {
    packet
        .authorities
        .iter()
        .find_map(|record| match record.data {
            // RFC 2308: negative answers are cached for the lesser of the
            // SOA MINIMUM field and the TTL of the SOA record itself.
            RData::Soa { minimum, .. } => Some(u64::from(minimum.min(record.ttl))),
            _ => None,
        })
        .unwrap_or(300)
        .min(3600)
}

fn backoff_timeout(initial: Duration, attempt: usize) -> Duration {
    let shift = u32::try_from(attempt.min(3)).unwrap_or(3);
    let factor = 1_u32 << shift;
    initial
        .checked_mul(factor)
        .unwrap_or_else(|| Duration::from_secs(10))
}

fn unspecified_bind_addr(server: SocketAddr) -> SocketAddr {
    if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

async fn udp_exchange(
    server: SocketAddr,
    query: &Bytes,
    expected_id: u16,
    timeout_duration: Duration,
) -> Result<Bytes, SresError> {
    let socket = UdpSocket::bind(unspecified_bind_addr(server))
        .await
        .map_err(|error| SresError::network("binding UDP resolver socket", error))?;
    socket
        .connect(server)
        .await
        .map_err(|error| SresError::network("connecting UDP resolver socket", error))?;
    socket
        .send(query)
        .await
        .map_err(|error| SresError::network("sending UDP DNS query", error))?;

    let deadline = time::Instant::now() + timeout_duration;
    let mut buffer = vec![0_u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(time::Instant::now());
        if remaining.is_zero() {
            return Err(SresError::Timeout {
                name: "UDP query".to_owned(),
                attempts: 1,
            });
        }
        let received = match time::timeout(remaining, socket.recv(&mut buffer)).await {
            Ok(result) => {
                result.map_err(|error| SresError::network("receiving UDP DNS response", error))?
            }
            Err(_) => {
                return Err(SresError::Timeout {
                    name: "UDP query".to_owned(),
                    attempts: 1,
                });
            }
        };
        if received >= 2 && u16::from_be_bytes([buffer[0], buffer[1]]) == expected_id {
            return Ok(Bytes::copy_from_slice(&buffer[..received]));
        }
        trace!(
            expected_id,
            "ignoring UDP datagram with mismatched DNS query ID"
        );
    }
}

async fn tcp_exchange(
    server: SocketAddr,
    query: &Bytes,
    timeout_duration: Duration,
) -> Result<Bytes, SresError> {
    let connect = TcpStream::connect(server);
    let mut stream = time::timeout(timeout_duration, connect)
        .await
        .map_err(|_| SresError::Timeout {
            name: "TCP connect".to_owned(),
            attempts: 1,
        })?
        .map_err(|error| SresError::network("connecting TCP DNS socket", error))?;

    if query.len() > usize::from(u16::MAX) {
        return Err(SresError::encode("DNS query exceeds TCP length prefix"));
    }
    let length = (query.len() as u16).to_be_bytes();
    time::timeout(timeout_duration, stream.write_all(&length))
        .await
        .map_err(|_| SresError::Timeout {
            name: "TCP write".to_owned(),
            attempts: 1,
        })?
        .map_err(|error| SresError::network("writing TCP DNS length", error))?;
    time::timeout(timeout_duration, stream.write_all(query))
        .await
        .map_err(|_| SresError::Timeout {
            name: "TCP write".to_owned(),
            attempts: 1,
        })?
        .map_err(|error| SresError::network("writing TCP DNS query", error))?;

    let mut length_buffer = [0_u8; 2];
    time::timeout(timeout_duration, stream.read_exact(&mut length_buffer))
        .await
        .map_err(|_| SresError::Timeout {
            name: "TCP read".to_owned(),
            attempts: 1,
        })?
        .map_err(|error| SresError::network("reading TCP DNS length", error))?;
    let response_length = usize::from(u16::from_be_bytes(length_buffer));
    let mut response = vec![0_u8; response_length];
    time::timeout(timeout_duration, stream.read_exact(&mut response))
        .await
        .map_err(|_| SresError::Timeout {
            name: "TCP read".to_owned(),
            attempts: 1,
        })?
        .map_err(|error| SresError::network("reading TCP DNS response", error))?;
    Ok(Bytes::from(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_exponential_and_capped() {
        let initial = Duration::from_millis(25);
        assert_eq!(backoff_timeout(initial, 0), Duration::from_millis(25));
        assert_eq!(backoff_timeout(initial, 1), Duration::from_millis(50));
        assert_eq!(backoff_timeout(initial, 2), Duration::from_millis(100));
        assert_eq!(backoff_timeout(initial, 3), Duration::from_millis(200));
        assert_eq!(backoff_timeout(initial, 8), Duration::from_millis(200));
    }

    #[test]
    fn record_matching_treats_any_as_positive_when_answers_exist() {
        assert!(has_record_type(
            &[ResourceRecord::new(
                "example.com.",
                60,
                RData::A(Ipv4Addr::LOCALHOST)
            )],
            RecordType::Any
        ));
        assert!(!has_record_type(&[], RecordType::Any));
    }

    #[test]
    fn response_validation_requires_matching_response_question() {
        let mut packet = Packet::new_query(7, "example.com.", RecordType::A);
        packet.header.response = true;
        assert!(validate_response_packet(&packet, 7, "example.com.", RecordType::A).is_ok());
        assert!(validate_response_packet(&packet, 8, "example.com.", RecordType::A).is_err());
        packet.questions[0].name = "other.example.com.".into();
        assert!(validate_response_packet(&packet, 7, "example.com.", RecordType::A).is_err());
        packet.questions[0].name = "example.com.".into();
        packet.questions[0].qtype = RecordType::Aaaa;
        assert!(validate_response_packet(&packet, 7, "example.com.", RecordType::A).is_err());
        packet.questions[0].qtype = RecordType::A;
        packet.header.response = false;
        assert!(validate_response_packet(&packet, 7, "example.com.", RecordType::A).is_err());
    }

    #[test]
    fn response_caching_accepts_answer_chain_but_not_extra_section_glue() {
        let cache = SresCache::new();
        let mut packet = Packet::new_query(1, "_sip._tcp.example.com.", RecordType::Srv);
        packet.answers.push(ResourceRecord::new(
            "_sip._tcp.example.com.",
            60,
            RData::Srv {
                priority: 1,
                weight: 100,
                port: 5060,
                target: "server.example.com.".into(),
            },
        ));
        packet.additionals.push(ResourceRecord::new(
            "server.example.com.",
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 10)),
        ));
        packet.additionals.push(ResourceRecord::new(
            "unrelated.example.net.",
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 11)),
        ));
        packet.authorities.push(ResourceRecord::new(
            "authority-only.example.net.",
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 12)),
        ));

        cache_response_records(&cache, &packet, "_sip._tcp.example.com.", RecordType::Srv);
        assert!(matches!(
            cache.get("_sip._tcp.example.com", RecordType::Srv),
            CacheLookup::Positive(_)
        ));
        assert_eq!(
            cache.get("server.example.com", RecordType::A),
            CacheLookup::Miss
        );
        assert_eq!(
            cache.get("unrelated.example.net", RecordType::A),
            CacheLookup::Miss
        );
        assert_eq!(
            cache.get("authority-only.example.net", RecordType::A),
            CacheLookup::Miss
        );
    }

    #[test]
    fn negative_ttl_uses_minimum_of_soa_minimum_and_soa_ttl() {
        let mut packet = Packet::new_query(1, "missing.example.com.", RecordType::A);
        packet.authorities.push(ResourceRecord::new(
            "example.com.",
            10,
            RData::Soa {
                mname: "ns.example.com.".into(),
                rname: "hostmaster.example.com.".into(),
                serial: 1,
                refresh: 7200,
                retry: 600,
                expire: 3_600_000,
                minimum: 30,
            },
        ));
        assert_eq!(negative_ttl(&packet), 10);
        packet.authorities[0].ttl = 60;
        assert_eq!(negative_ttl(&packet), 30);
    }
}
