//! Tests for GUID generation, log-level mapping, and typed tags.

use std::collections::HashSet;
use std::time::Duration;

use bytes::Bytes;
use sofia_su::log::SuLogLevel;
use sofia_su::tag::{TagKey, TagList, TagValue};
use sofia_su::time::SuTime;
use sofia_su::uniqueid::{
    su_guid_generate, su_guid_sprintf, su_node_identifier, su_randint, su_randint64, su_randmem,
    su_random, su_random64, SuGuid, SU_GUID_STRLEN,
};

#[test]
fn generated_guids_are_version_one_dce_and_unique() {
    let mut strings = HashSet::new();
    let mut previous_timestamp = 0;
    let first = su_guid_generate();
    let node = first.node();

    for _ in 0..256 {
        let guid = su_guid_generate();
        assert_eq!(guid.version(), 1);
        assert_eq!(guid.as_bytes()[8] & 0xc0, 0x80);
        assert!(guid.clock_sequence() < 16_384);
        assert_eq!(guid.node(), node);
        assert!(guid.timestamp() >= previous_timestamp);
        previous_timestamp = guid.timestamp();

        let text = su_guid_sprintf(guid);
        assert_eq!(text.len(), SU_GUID_STRLEN);
        assert!(strings.insert(text));
    }
}

#[test]
fn guid_byte_layout_and_formatting_are_stable() {
    let guid = SuGuid::from_bytes([
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x17, 0x88, 0x89, 0xaa, 1, 2, 3, 4, 5, 6,
    ]);

    assert_eq!(guid.version(), 1);
    assert_eq!(guid.timestamp(), 0x788_5566_1122_3344);
    assert_eq!(guid.clock_sequence(), 0x09aa);
    assert_eq!(guid.node(), [1, 2, 3, 4, 5, 6]);
    assert_eq!(
        guid.to_rfc4122_string(),
        "11223344-5566-1788-89aa-010203040506"
    );
    // Sofia historically reverses the order of the two clock-sequence
    // bytes in its text format.
    assert_eq!(
        su_guid_sprintf(guid),
        "11223344-5566-1788-aa89-010203040506"
    );
    assert_eq!(format!("{guid}"), su_guid_sprintf(guid));
}

#[test]
fn node_identifier_is_stable_and_random_helpers_respect_bounds() {
    let node = su_node_identifier(6);
    assert_eq!(node.len(), 6);
    assert_eq!(su_node_identifier(6), node);
    assert!(node.iter().any(|octet| *octet != 0));
    assert_eq!(su_node_identifier(3), node[..3]);

    for _ in 0..128 {
        let value = su_randint(-10, 10);
        assert!((-10..=10).contains(&value));
        let value64 = su_randint64(-1_000_000, 1_000_000);
        assert!((-1_000_000..=1_000_000).contains(&value64));
    }
    assert_eq!(su_randint(7, 7), 7);
    assert_eq!(su_randint64(9, 9), 9);
    // Full-width ranges are valid upstream inputs and must not overflow.
    let _ = su_randint(i32::MIN, i32::MAX);
    let _ = su_randint64(i64::MIN, i64::MAX);

    let _ = su_random();
    let _ = su_random64();
    let mut bytes = [0_u8; 64];
    su_randmem(&mut bytes);
    // All-zero output is possible in principle but negligibly unlikely;
    // more importantly this exercises the full fill path.
    assert!(bytes.iter().any(|byte| *byte != 0));
}

#[test]
fn sofia_log_levels_map_to_tracing_levels() {
    assert_eq!(SuLogLevel::new(0).get(), 0);
    assert_eq!(SuLogLevel::new(10).get(), SuLogLevel::MAX);
    assert_eq!(SuLogLevel::default(), SuLogLevel::DEFAULT);
    assert_eq!(SuLogLevel::new(0).to_tracing(), tracing::Level::ERROR);
    assert_eq!(SuLogLevel::new(1).to_tracing(), tracing::Level::WARN);
    assert_eq!(SuLogLevel::new(2).to_tracing(), tracing::Level::INFO);
    assert_eq!(SuLogLevel::new(3).to_tracing(), tracing::Level::DEBUG);
    assert_eq!(SuLogLevel::new(4).to_tracing(), tracing::Level::TRACE);
    assert_eq!(SuLogLevel::new(9).to_tracing(), tracing::Level::TRACE);

    assert!(SuLogLevel::new(3).allows(SuLogLevel::new(3)));
    assert!(SuLogLevel::new(3).allows(SuLogLevel::new(0)));
    assert!(!SuLogLevel::new(3).allows(SuLogLevel::new(4)));
    assert_eq!("7".parse::<SuLogLevel>().unwrap().get(), 7);
}

#[test]
fn typed_tag_list_insert_get_replace_remove_and_iterate() {
    static ENABLED: TagKey<bool> = TagKey::new("enabled");
    static RETRY: TagKey<u32> = TagKey::new("retry");
    static NAME: TagKey<String> = TagKey::new("name");
    static PAYLOAD: TagKey<Bytes> = TagKey::new("payload");
    static EXPIRES: TagKey<SuTime> = TagKey::new("expires");
    static TIMEOUT: TagKey<Duration> = TagKey::new("timeout");

    let mut tags = TagList::new();
    assert!(tags.is_empty());

    assert_eq!(tags.insert(ENABLED, true), None);
    assert_eq!(tags.insert(RETRY, 3_u32), None);
    assert_eq!(tags.insert(NAME, "alice".to_owned()), None);
    assert_eq!(tags.insert(PAYLOAD, Bytes::from_static(b"abc")), None);
    assert_eq!(tags.insert(EXPIRES, SuTime::UNIX_EPOCH), None);
    assert_eq!(tags.insert(TIMEOUT, Duration::from_millis(25)), None);

    assert_eq!(tags.len(), 6);
    assert_eq!(tags.get(ENABLED), Some(true));
    assert_eq!(tags.get(RETRY), Some(3));
    assert_eq!(tags.get(NAME), Some("alice".to_owned()));
    assert_eq!(tags.get(PAYLOAD), Some(Bytes::from_static(b"abc")));
    assert_eq!(tags.get(EXPIRES), Some(SuTime::UNIX_EPOCH));
    assert_eq!(tags.get(TIMEOUT), Some(Duration::from_millis(25)));

    assert_eq!(tags.insert(RETRY, 4_u32), Some(3));
    assert_eq!(tags.get(RETRY), Some(4));

    let names: Vec<_> = tags.iter().map(|entry| entry.name).collect();
    assert_eq!(
        names,
        ["enabled", "retry", "name", "payload", "expires", "timeout"]
    );
    assert!(matches!(
        tags.get_value(ENABLED),
        Some(TagValue::Bool(true))
    ));

    assert_eq!(tags.remove(RETRY), Some(4));
    assert!(!tags.contains(RETRY));
    assert_eq!(tags.remove(RETRY), None);
}

#[test]
fn tag_keys_are_distinct_by_type_and_filtering_is_ordered() {
    static AS_U32: TagKey<u32> = TagKey::new("number");
    static AS_U64: TagKey<u64> = TagKey::new("number");
    static KEEP: TagKey<bool> = TagKey::new("keep");
    static DROP: TagKey<bool> = TagKey::new("drop");

    let mut tags = TagList::new();
    tags.insert(AS_U32, 32_u32);
    tags.insert(AS_U64, 64_u64);
    tags.insert(KEEP, true);
    tags.insert(DROP, false);

    assert_eq!(tags.get(AS_U32), Some(32));
    assert_eq!(tags.get(AS_U64), Some(64));
    assert_eq!(tags.len(), 4);

    let filtered = tags.filtered(|name, _, _| name != "drop");
    assert_eq!(filtered.len(), 3);
    assert!(filtered.contains(KEEP));
    assert!(!filtered.contains(DROP));

    tags.filter(|name, _, _| name != "drop");
    assert_eq!(tags.len(), 3);
}

#[test]
fn null_and_skip_tag_values_are_explicit() {
    static MISSING: TagKey<()> = TagKey::new("missing");
    static SKIP_ME: TagKey<()> = TagKey::new("skip-me");

    let mut tags = TagList::new();
    tags.insert_null(MISSING);
    tags.insert_skip(SKIP_ME);
    assert!(matches!(tags.get_value(MISSING), Some(TagValue::Null)));
    assert!(matches!(tags.get_value(SKIP_ME), Some(TagValue::Skip)));
    assert!(tags.get_value(SKIP_ME).unwrap().is_skip());

    tags.remove_skipped();
    assert!(tags.contains(MISSING));
    assert!(!tags.contains(SKIP_ME));
}
