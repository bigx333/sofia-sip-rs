//! TTL-aware DNS answer cache.
//!
//! The cache stores positive resource records and negative NXDOMAIN/NODATA
//! answers. Expired entries are pruned lazily on lookup and periodically on
//! insertion. It uses interior mutability so a resolver can share it across
//! asynchronous tasks without exposing mutable references in its public API.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rand::Rng;

use crate::domain::canonicalize_domain;
use crate::error::SresError;
use crate::wire::{RData, RecordType, ResourceRecord, CLASS_IN};

/// Kind of negative answer stored in the cache.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum NegativeKind {
    /// The DNS server reported NXDOMAIN.
    NxDomain,
    /// The name exists but does not have the requested record type.
    NoData,
}

/// Result of a cache lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheLookup {
    /// Positive records were found. CNAME records may precede target records
    /// when a cached alias chain was followed.
    Positive(Vec<ResourceRecord>),
    /// A negative answer was found.
    Negative(NegativeKind),
    /// Nothing unexpired is known for the query.
    Miss,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct CacheKey {
    name: String,
    record_type: u16,
    class: u16,
}

#[derive(Clone, Debug)]
struct PositiveEntry {
    record: ResourceRecord,
    expires_at: Option<Instant>,
}

#[derive(Clone, Copy, Debug)]
struct NegativeEntry {
    kind: NegativeKind,
    expires_at: Option<Instant>,
}

#[derive(Debug, Default)]
struct CacheInner {
    positive: HashMap<CacheKey, Vec<PositiveEntry>>,
    negative: HashMap<CacheKey, NegativeEntry>,
    last_prune: Option<Instant>,
}

const AUTOMATIC_PRUNE_INTERVAL: Duration = Duration::from_secs(60);

fn expiration(now: Instant, ttl: u32) -> Option<Instant> {
    now.checked_add(Duration::from_secs(u64::from(ttl)))
}

fn expired(expires_at: Option<Instant>, now: Instant) -> bool {
    expires_at.is_some_and(|expires| now >= expires)
}

fn key(name: &str, record_type: RecordType, class: u16) -> Result<CacheKey, SresError> {
    Ok(CacheKey {
        name: canonicalize_domain(name)?,
        record_type: record_type.code(),
        class,
    })
}

fn key_for_record(record: &ResourceRecord) -> Result<CacheKey, SresError> {
    key(&record.name, record.record_type(), record.class)
}

fn lock_inner(inner: &Mutex<CacheInner>) -> MutexGuard<'_, CacheInner> {
    inner.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Cloneable TTL-aware DNS cache.
#[derive(Clone, Debug, Default)]
pub struct SresCache {
    inner: Arc<Mutex<CacheInner>>,
}

impl SresCache {
    /// Creates an empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a positive resource record using its TTL.
    pub fn insert(&self, record: ResourceRecord) -> Result<(), SresError> {
        self.insert_at(record, Instant::now())
    }

    /// Stores a positive resource record using `now` as the timebase. The
    /// explicit-time form is public so tests and embedders can exercise cache
    /// expiration without sleeping.
    pub fn insert_at(&self, record: ResourceRecord, now: Instant) -> Result<(), SresError> {
        let cache_key = key_for_record(&record)?;
        let expires_at = expiration(now, record.ttl);
        let mut inner = lock_inner(&self.inner);
        Self::prune_if_due_locked(&mut inner, now);
        inner.negative.remove(&cache_key);
        // Any positive answer proves that the owner exists, invalidating
        // cached NXDOMAIN answers for every qtype at that owner.
        inner.negative.retain(|existing, entry| {
            !(existing.name == cache_key.name && entry.kind == NegativeKind::NxDomain)
        });
        let entries = inner.positive.entry(cache_key).or_default();

        if let Some(existing) = entries
            .iter_mut()
            .find(|entry| entry.record.data == record.data)
        {
            existing.record.ttl = record.ttl;
            existing.expires_at = expires_at;
        } else {
            entries.push(PositiveEntry { record, expires_at });
        }
        Ok(())
    }

    /// Stores every record in a DNS packet section set.
    pub fn insert_message_records(
        &self,
        answers: &[ResourceRecord],
        authorities: &[ResourceRecord],
        additionals: &[ResourceRecord],
    ) -> Result<(), SresError> {
        let now = Instant::now();
        for record in answers.iter().chain(authorities).chain(additionals) {
            self.insert_at(record.clone(), now)?;
        }
        Ok(())
    }

    /// Stores a negative answer for `name` and `record_type`.
    ///
    /// NXDOMAIN invalidates all positive records for the owner name; NODATA
    /// invalidates only the queried type.
    pub fn insert_negative(
        &self,
        name: &str,
        record_type: RecordType,
        kind: NegativeKind,
        ttl: Duration,
    ) -> Result<(), SresError> {
        self.insert_negative_at(name, record_type, kind, ttl, Instant::now())
    }

    /// Stores a negative answer using an explicit timebase.
    pub fn insert_negative_at(
        &self,
        name: &str,
        record_type: RecordType,
        kind: NegativeKind,
        ttl: Duration,
        now: Instant,
    ) -> Result<(), SresError> {
        let cache_key = key(name, record_type, CLASS_IN)?;
        let ttl_secs = ttl.as_secs().min(u64::from(u32::MAX)) as u32;
        let expires_at = expiration(now, ttl_secs);
        let mut inner = lock_inner(&self.inner);
        Self::prune_if_due_locked(&mut inner, now);

        if kind == NegativeKind::NxDomain {
            inner
                .positive
                .retain(|existing, _| existing.name != cache_key.name);
            inner
                .negative
                .retain(|existing, _| existing.name != cache_key.name);
        } else {
            inner.positive.remove(&cache_key);
        }
        inner
            .negative
            .insert(cache_key, NegativeEntry { kind, expires_at });
        Ok(())
    }

    /// Looks up unexpired records or a negative answer.
    pub fn get(&self, name: &str, record_type: RecordType) -> CacheLookup {
        self.get_at(name, record_type, Instant::now())
    }

    /// Looks up unexpired records or a negative answer using an explicit
    /// timebase.
    pub fn get_at(&self, name: &str, record_type: RecordType, now: Instant) -> CacheLookup {
        let Ok(cache_key) = key(name, record_type, CLASS_IN) else {
            return CacheLookup::Miss;
        };
        let mut inner = lock_inner(&self.inner);
        Self::prune_key_locked(&mut inner, &cache_key, now);

        if record_type == RecordType::Any {
            let records = inner
                .positive
                .iter()
                .filter(|(existing, _)| existing.name == cache_key.name)
                .flat_map(|(_, entries)| {
                    entries
                        .iter()
                        .filter(|entry| !expired(entry.expires_at, now))
                        .map(|entry| entry.record.clone())
                })
                .collect::<Vec<_>>();
            if !records.is_empty() {
                return CacheLookup::Positive(records);
            }
        } else if let Some(entries) = inner.positive.get(&cache_key) {
            if !entries.is_empty() {
                return CacheLookup::Positive(
                    entries.iter().map(|entry| entry.record.clone()).collect(),
                );
            }
        }

        if let Some(negative) = inner.negative.get(&cache_key) {
            return CacheLookup::Negative(negative.kind);
        }
        CacheLookup::Miss
    }

    /// Looks up records while following cached CNAME chains.
    ///
    /// The returned positive vector contains each traversed CNAME followed by
    /// the terminal records. Chains are limited to 16 aliases; a loop or an
    /// overlong chain is treated as a cache miss rather than recursing or
    /// spinning forever.
    pub fn get_recursive(&self, name: &str, record_type: RecordType) -> CacheLookup {
        self.get_recursive_at(name, record_type, Instant::now())
    }

    /// Explicit-time variant of [`SresCache::get_recursive`].
    pub fn get_recursive_at(
        &self,
        name: &str,
        record_type: RecordType,
        now: Instant,
    ) -> CacheLookup {
        let Ok(mut current) = canonicalize_domain(name) else {
            return CacheLookup::Miss;
        };
        let mut chain = Vec::new();
        let mut visited = Vec::new();

        for _ in 0..16 {
            if visited.iter().any(|seen| seen == &current) {
                return CacheLookup::Miss;
            }
            visited.push(current.clone());

            match self.get_at(&current, record_type, now) {
                CacheLookup::Positive(mut records) => {
                    chain.append(&mut records);
                    return CacheLookup::Positive(chain);
                }
                CacheLookup::Negative(_) | CacheLookup::Miss => {}
            }

            let mut cname_records = match self.get_at(&current, RecordType::Cname, now) {
                CacheLookup::Positive(records) => records,
                _ => Vec::new(),
            };

            if cname_records.is_empty() {
                return match self.get_at(&current, record_type, now) {
                    CacheLookup::Negative(kind) => CacheLookup::Negative(kind),
                    _ => CacheLookup::Miss,
                };
            }

            let Some(target) = cname_records.iter().find_map(|record| {
                if let RData::Cname(target) = &record.data {
                    Some(target.clone())
                } else {
                    None
                }
            }) else {
                return CacheLookup::Miss;
            };

            chain.append(&mut cname_records);
            current = match canonicalize_domain(&target) {
                Ok(target) => target,
                Err(_) => return CacheLookup::Miss,
            };
        }

        CacheLookup::Miss
    }

    /// Removes expired entries and returns the number removed.
    pub fn prune(&self) -> usize {
        self.prune_at(Instant::now())
    }

    /// Explicit-time variant of [`SresCache::prune`].
    pub fn prune_at(&self, now: Instant) -> usize {
        let mut inner = lock_inner(&self.inner);
        Self::prune_locked(&mut inner, now)
    }

    fn prune_locked(inner: &mut CacheInner, now: Instant) -> usize {
        let positive_before = inner.positive.values().map(Vec::len).sum::<usize>();
        inner.positive.retain(|_, entries| {
            entries.retain(|entry| !expired(entry.expires_at, now));
            !entries.is_empty()
        });
        let positive_after = inner.positive.values().map(Vec::len).sum::<usize>();

        let negative_before = inner.negative.len();
        inner
            .negative
            .retain(|_, entry| !expired(entry.expires_at, now));
        (positive_before - positive_after) + (negative_before - inner.negative.len())
    }

    fn prune_if_due_locked(inner: &mut CacheInner, now: Instant) {
        let due = match inner.last_prune {
            None => true,
            Some(last) if now < last => true,
            Some(last) => now.duration_since(last) >= AUTOMATIC_PRUNE_INTERVAL,
        };
        if due {
            Self::prune_locked(inner, now);
            inner.last_prune = Some(now);
        }
    }

    fn prune_key_locked(inner: &mut CacheInner, cache_key: &CacheKey, now: Instant) {
        if let Some(entries) = inner.positive.get_mut(cache_key) {
            entries.retain(|entry| !expired(entry.expires_at, now));
            if entries.is_empty() {
                inner.positive.remove(cache_key);
            }
        }
        if inner
            .negative
            .get(cache_key)
            .is_some_and(|entry| expired(entry.expires_at, now))
        {
            inner.negative.remove(cache_key);
        }
    }

    /// Number of unexpired positive cache keys. Expired entries are pruned as
    /// a side effect.
    pub fn len(&self) -> usize {
        self.prune();
        lock_inner(&self.inner).positive.len()
    }

    /// Returns true when there are no positive cache keys.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes all positive and negative entries.
    pub fn clear(&self) {
        let mut inner = lock_inner(&self.inner);
        inner.positive.clear();
        inner.negative.clear();
    }
}

fn compare_strings(left: &str, right: &str) -> std::cmp::Ordering {
    left.as_bytes().cmp(right.as_bytes())
}

/// Compares records using Sofia's type-specific ordering rules.
pub fn compare_records(left: &ResourceRecord, right: &ResourceRecord) -> std::cmp::Ordering {
    use std::cmp::Ordering;

    left.class
        .cmp(&right.class)
        .then_with(|| left.record_type().code().cmp(&right.record_type().code()))
        .then_with(|| match (&left.data, &right.data) {
            (RData::A(a), RData::A(b)) => a.cmp(b),
            (RData::Aaaa(a), RData::Aaaa(b)) => a.cmp(b),
            (RData::Cname(a), RData::Cname(b)) => compare_strings(a, b),
            (RData::Ptr(a), RData::Ptr(b)) => compare_strings(a, b),
            (
                RData::Mx {
                    preference: ap,
                    exchange: ae,
                },
                RData::Mx {
                    preference: bp,
                    exchange: be,
                },
            ) => ap.cmp(bp).then_with(|| compare_strings(ae, be)),
            (RData::Txt(a), RData::Txt(b)) => a.cmp(b),
            (
                RData::Srv {
                    priority: ap,
                    weight: aw,
                    port: aport,
                    target: at,
                },
                RData::Srv {
                    priority: bp,
                    weight: bw,
                    port: bport,
                    target: bt,
                },
            ) => ap
                .cmp(bp)
                .then_with(|| bw.cmp(aw))
                .then_with(|| compare_strings(at, bt))
                .then_with(|| aport.cmp(bport)),
            (
                RData::Naptr {
                    order: ao,
                    preference: ap,
                    flags: af,
                    services: aservices,
                    regexp: aregexp,
                    replacement: areplacement,
                },
                RData::Naptr {
                    order: bo,
                    preference: bp,
                    flags: bf,
                    services: bservices,
                    regexp: bregexp,
                    replacement: breplacement,
                },
            ) => ao
                .cmp(bo)
                .then_with(|| ap.cmp(bp))
                .then_with(|| compare_strings(af, bf))
                .then_with(|| compare_strings(aservices, bservices))
                .then_with(|| compare_strings(aregexp, bregexp))
                .then_with(|| compare_strings(areplacement, breplacement)),
            (
                RData::Soa {
                    serial: aserial,
                    mname: amname,
                    rname: arname,
                    refresh: arefresh,
                    retry: aretry,
                    expire: aexpire,
                    minimum: aminimum,
                },
                RData::Soa {
                    serial: bserial,
                    mname: bmname,
                    rname: brname,
                    refresh: brefresh,
                    retry: bretry,
                    expire: bexpire,
                    minimum: bminimum,
                },
            ) => aserial
                .cmp(bserial)
                .then_with(|| compare_strings(amname, bmname))
                .then_with(|| compare_strings(arname, brname))
                .then_with(|| arefresh.cmp(brefresh))
                .then_with(|| aretry.cmp(bretry))
                .then_with(|| aexpire.cmp(bexpire))
                .then_with(|| aminimum.cmp(bminimum)),
            _ => Ordering::Equal,
        })
}

/// Stable type-aware sort used for cached answers.
pub fn sort_records(records: &mut [ResourceRecord]) {
    records.sort_by(compare_records);
}

/// Stable NAPTR ordering by ascending order then ascending preference.
pub fn sort_naptr_records(records: &mut [ResourceRecord]) {
    records.sort_by(|left, right| match (&left.data, &right.data) {
        (
            RData::Naptr {
                order: left_order,
                preference: left_preference,
                ..
            },
            RData::Naptr {
                order: right_order,
                preference: right_preference,
                ..
            },
        ) => left_order
            .cmp(right_order)
            .then_with(|| left_preference.cmp(right_preference)),
        _ => std::cmp::Ordering::Equal,
    });
}

/// Orders SRV records by ascending priority and randomized RFC 2782 weight
/// selection within each priority.
///
/// Zero-weight records are selected only after positive-weight records in the
/// same priority group. Ordering across different priorities remains strict.
pub fn weighted_srv_order(records: &[ResourceRecord]) -> Vec<ResourceRecord> {
    let mut by_priority: Vec<ResourceRecord> = records
        .iter()
        .filter(|record| matches!(record.data, RData::Srv { .. }))
        .cloned()
        .collect();
    by_priority.sort_by(|left, right| match (&left.data, &right.data) {
        (
            RData::Srv {
                priority: left_priority,
                ..
            },
            RData::Srv {
                priority: right_priority,
                ..
            },
        ) => left_priority.cmp(right_priority),
        _ => std::cmp::Ordering::Equal,
    });

    let mut result = Vec::with_capacity(by_priority.len());
    let mut index = 0;
    while index < by_priority.len() {
        let priority = match by_priority[index].data {
            RData::Srv { priority, .. } => priority,
            _ => unreachable!(),
        };
        let mut end = index + 1;
        while end < by_priority.len()
            && matches!(by_priority[end].data, RData::Srv { priority: p, .. } if p == priority)
        {
            end += 1;
        }

        let mut group = by_priority[index..end].to_vec();
        let mut rng = rand::thread_rng();
        while !group.is_empty() {
            let total_weight: u32 = group
                .iter()
                .map(|record| match record.data {
                    RData::Srv { weight, .. } => u32::from(weight),
                    _ => 0,
                })
                .sum();
            let selected = if total_weight == 0 {
                0
            } else {
                let mut draw = rng.gen_range(0..total_weight);
                let mut selected = group.len() - 1;
                for (candidate_index, record) in group.iter().enumerate() {
                    let weight = match record.data {
                        RData::Srv { weight, .. } => u32::from(weight),
                        _ => 0,
                    };
                    if weight == 0 {
                        continue;
                    }
                    if draw < weight {
                        selected = candidate_index;
                        break;
                    }
                    draw -= weight;
                }
                selected
            };
            result.push(group.remove(selected));
        }
        index = end;
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn a_record(name: &str, last_octet: u8, ttl: u32) -> ResourceRecord {
        ResourceRecord::new(name, ttl, RData::A(Ipv4Addr::new(192, 0, 2, last_octet)))
    }

    #[test]
    fn positive_entries_expire_and_prune() {
        let cache = SresCache::new();
        let now = Instant::now();
        cache
            .insert_at(a_record("example.com", 1, 10), now)
            .unwrap();
        assert!(matches!(
            cache.get_at("example.com", RecordType::A, now),
            CacheLookup::Positive(_)
        ));
        assert!(matches!(
            cache.get_at("example.com", RecordType::A, now + Duration::from_secs(10)),
            CacheLookup::Miss
        ));
        assert_eq!(cache.prune_at(now + Duration::from_secs(11)), 0);
    }

    #[test]
    fn any_lookup_does_not_return_expired_records() {
        let cache = SresCache::new();
        let now = Instant::now();
        cache
            .insert_at(a_record("example.com", 1, 10), now)
            .unwrap();
        assert!(matches!(
            cache.get_at("example.com", RecordType::Any, now),
            CacheLookup::Positive(_)
        ));
        assert_eq!(
            cache.get_at(
                "example.com",
                RecordType::Any,
                now + Duration::from_secs(10)
            ),
            CacheLookup::Miss
        );
    }

    #[test]
    fn inserting_after_prune_interval_removes_expired_unvisited_names() {
        let cache = SresCache::new();
        let now = Instant::now();
        cache
            .insert_at(a_record("stale.example.com", 1, 10), now)
            .unwrap();
        cache
            .insert_at(
                a_record("new.example.com", 2, 60),
                now + AUTOMATIC_PRUNE_INTERVAL + Duration::from_secs(1),
            )
            .unwrap();

        let inner = lock_inner(&cache.inner);
        assert!(!inner
            .positive
            .keys()
            .any(|key| key.name == "stale.example.com."));
        assert!(inner
            .positive
            .keys()
            .any(|key| key.name == "new.example.com."));
    }

    #[test]
    fn negative_nxdomain_and_nodata_are_distinct() {
        let cache = SresCache::new();
        cache
            .insert_negative(
                "missing.example.com",
                RecordType::A,
                NegativeKind::NxDomain,
                Duration::from_secs(30),
            )
            .unwrap();
        cache
            .insert_negative(
                "empty.example.com",
                RecordType::Aaaa,
                NegativeKind::NoData,
                Duration::from_secs(30),
            )
            .unwrap();
        assert_eq!(
            cache.get("missing.example.com", RecordType::A),
            CacheLookup::Negative(NegativeKind::NxDomain)
        );
        assert_eq!(
            cache.get("empty.example.com", RecordType::Aaaa),
            CacheLookup::Negative(NegativeKind::NoData)
        );
    }

    #[test]
    fn positive_records_invalidate_nxdomain_for_other_types() {
        let cache = SresCache::new();
        cache
            .insert_negative(
                "example.com",
                RecordType::Aaaa,
                NegativeKind::NxDomain,
                Duration::from_secs(30),
            )
            .unwrap();
        cache.insert(a_record("example.com", 1, 60)).unwrap();
        assert_eq!(
            cache.get("example.com", RecordType::Aaaa),
            CacheLookup::Miss
        );
    }

    #[test]
    fn recursive_lookup_follows_cname_and_rejects_loop() {
        let cache = SresCache::new();
        cache
            .insert(ResourceRecord::new(
                "alias.example.com.",
                60,
                RData::Cname("target.example.com.".into()),
            ))
            .unwrap();
        cache.insert(a_record("target.example.com", 7, 60)).unwrap();
        match cache.get_recursive("alias.example.com", RecordType::A) {
            CacheLookup::Positive(records) => {
                assert_eq!(records.len(), 2);
                assert!(matches!(records[0].data, RData::Cname(_)));
                assert!(matches!(records[1].data, RData::A(_)));
            }
            other => panic!("unexpected lookup: {other:?}"),
        }

        cache
            .insert(ResourceRecord::new(
                "loop-a.example.com.",
                60,
                RData::Cname("loop-b.example.com.".into()),
            ))
            .unwrap();
        cache
            .insert(ResourceRecord::new(
                "loop-b.example.com.",
                60,
                RData::Cname("loop-a.example.com.".into()),
            ))
            .unwrap();
        assert_eq!(
            cache.get_recursive("loop-a.example.com", RecordType::A),
            CacheLookup::Miss
        );
    }

    #[test]
    fn recursive_lookup_preserves_terminal_negative_answer() {
        let cache = SresCache::new();
        cache
            .insert(ResourceRecord::new(
                "alias.example.com.",
                60,
                RData::Cname("empty.example.com.".into()),
            ))
            .unwrap();
        cache
            .insert_negative(
                "empty.example.com",
                RecordType::A,
                NegativeKind::NoData,
                Duration::from_secs(30),
            )
            .unwrap();
        assert_eq!(
            cache.get_recursive("alias.example.com", RecordType::A),
            CacheLookup::Negative(NegativeKind::NoData)
        );
    }

    #[test]
    fn naptr_sort_uses_order_then_preference() {
        let mut records = vec![
            ResourceRecord::new(
                "example.com.",
                60,
                RData::Naptr {
                    order: 20,
                    preference: 60,
                    flags: "s".into(),
                    services: "SIP+D2U".into(),
                    regexp: String::new(),
                    replacement: "_sip._udp.example.com.".into(),
                },
            ),
            ResourceRecord::new(
                "example.com.",
                60,
                RData::Naptr {
                    order: 20,
                    preference: 50,
                    flags: "s".into(),
                    services: "SIP+D2T".into(),
                    regexp: String::new(),
                    replacement: "_sip._tcp.example.com.".into(),
                },
            ),
        ];
        sort_naptr_records(&mut records);
        assert!(matches!(
            &records[0].data,
            RData::Naptr { services, .. } if services == "SIP+D2T"
        ));
    }

    #[test]
    fn weighted_srv_order_prioritizes_low_priority_value_and_zero_last() {
        let records = vec![
            ResourceRecord::new(
                "_sip._tcp.example.com.",
                60,
                RData::Srv {
                    priority: 10,
                    weight: 0,
                    port: 5060,
                    target: "zero.example.com.".into(),
                },
            ),
            ResourceRecord::new(
                "_sip._tcp.example.com.",
                60,
                RData::Srv {
                    priority: 1,
                    weight: 0,
                    port: 5060,
                    target: "first-zero.example.com.".into(),
                },
            ),
            ResourceRecord::new(
                "_sip._tcp.example.com.",
                60,
                RData::Srv {
                    priority: 1,
                    weight: 100,
                    port: 5060,
                    target: "weighted.example.com.".into(),
                },
            ),
        ];
        for _ in 0..20 {
            let ordered = weighted_srv_order(&records);
            assert!(matches!(
                &ordered[0].data,
                RData::Srv { target, .. } if target == "weighted.example.com."
            ));
            assert!(matches!(
                &ordered[1].data,
                RData::Srv { target, .. } if target == "first-zero.example.com."
            ));
            assert!(matches!(
                &ordered[2].data,
                RData::Srv { target, .. } if target == "zero.example.com."
            ));
        }
    }
}
