//! Integration tests for `UrlMap`, porting the portable parts of upstream
//! `urlmap.c`'s `test_path()` and `test_balance()`.
//!
//! Upstream additionally verifies red-black tree internals (rotations, node
//! colors, heights). Those invariants belong to the intrusive C
//! representation; the Rust port uses `BTreeMap`, so the tests here cover the
//! observable routing behavior: ordering, replacement, exact and relative
//! lookup, and removal under permuted insertion orders.

use sofia_url::{Url, UrlMap};

fn parse(input: &str) -> Url {
    Url::parse(input).unwrap_or_else(|error| panic!("failed to parse {input:?}: {error}"))
}

#[test]
fn urlmap_path_vectors_from_upstream_test_path() {
    let mut map = UrlMap::new();

    // Insertion order is deepest-first, as in upstream test_path().
    assert!(map
        .insert_parsed("http://host/aa/bb/cc/", 3)
        .unwrap()
        .is_none());
    assert!(map
        .insert_parsed("http://host/aa/bb/", 2)
        .unwrap()
        .is_none());
    assert!(map.insert_parsed("http://host/aa/", 1).unwrap().is_none());
    assert_eq!(map.len(), 3);

    assert_eq!(
        map.find_parsed("http://host/aa/bb/cc", true).unwrap(),
        Some(&2)
    );
    assert_eq!(
        map.find_parsed("http://host/aa/bb/cc/oo", true).unwrap(),
        Some(&3)
    );
    assert_eq!(
        map.find_parsed("http://host/aa/bb", true).unwrap(),
        Some(&1)
    );
    assert_eq!(map.find_parsed("http://host/aa/bb", false).unwrap(), None);
    assert_eq!(
        map.find_parsed("http://host/aa/bb/", true).unwrap(),
        Some(&2)
    );
}

#[test]
fn urlmap_exact_lookup_and_authority_fallback() {
    let mut map = UrlMap::new();
    map.insert_parsed("http://host", 0).unwrap();

    // A missing path is normalized to the empty path and acts as the
    // authority-wide fallback for relative lookups.
    assert_eq!(map.find_parsed("http://host", true).unwrap(), Some(&0));
    assert_eq!(
        map.find_parsed("http://host/anything/here", true).unwrap(),
        Some(&0)
    );
    assert_eq!(
        map.find_parsed("http://host/anything/here", false).unwrap(),
        None
    );

    // A different authority does not match.
    assert_eq!(
        map.find_parsed("http://other/anything/here", true).unwrap(),
        None
    );
}

#[test]
fn urlmap_trailing_slash_lookup_does_not_hang() {
    // Upstream url_map_find() never makes progress for a missing exact route
    // whose lookup path ends in '/'; the Rust port deliberately terminates.
    let mut map = UrlMap::new();
    map.insert_parsed("http://host/aa/", 1).unwrap();

    assert_eq!(
        map.find_parsed("http://host/aa/bb/", true).unwrap(),
        Some(&1)
    );

    let empty = UrlMap::<()>::new();
    assert_eq!(empty.find_parsed("http://host/aa/bb/", true).unwrap(), None);

    let mut only_deep = UrlMap::new();
    only_deep.insert_parsed("http://host/aa/bb/cc/", 3).unwrap();
    assert_eq!(
        only_deep.find_parsed("http://host/xx/", true).unwrap(),
        None
    );
}

#[test]
fn urlmap_consecutive_slash_lookup_visits_parent_routes() {
    let mut map = UrlMap::new();
    map.insert_parsed("http://host/aa/", 1).unwrap();
    map.insert_parsed("http://host/", 2).unwrap();

    // The empty last segment is relaxed away like any other segment: the
    // lookup for /aa// reaches the /aa/ prefix route, and // reaches the /
    // route.
    assert_eq!(map.find_parsed("http://host/aa//", true).unwrap(), Some(&1));
    assert_eq!(map.find_parsed("http://host//", true).unwrap(), Some(&2));

    // With no matching prefix the empty path is the authority-wide fallback.
    let mut fallback = UrlMap::new();
    fallback.insert_parsed("http://host", 0).unwrap();
    assert_eq!(
        fallback.find_parsed("http://host/aa//", true).unwrap(),
        Some(&0)
    );
    assert_eq!(
        fallback.find_parsed("http://host//", true).unwrap(),
        Some(&0)
    );
    assert_eq!(
        fallback.find_parsed("http://host/aa/bb", true).unwrap(),
        Some(&0)
    );

    // A bare slash lookup relaxes to the empty path as well.
    assert_eq!(
        fallback.find_parsed("http://host/", true).unwrap(),
        Some(&0)
    );
}

#[test]
fn urlmap_mixed_ip_and_hostname_routes_stay_reachable() {
    // host_cmp ordering is not transitive for mixed tables: numerically
    // 2.0.0.1 < 10.0.0.1, but against the host name "5" text ordering gives
    // 10.0.0.1 < 5 < 2.0.0.1. The map keys use a total-order refinement so
    // every inserted route stays reachable regardless of insertion order.
    let hosts = [
        "2.0.0.1",
        "10.0.0.1",
        "5",
        "abc",
        "[::1]",
        "127.0.0.1",
        "zzz",
    ];

    for shift in 0..hosts.len() {
        let mut map = UrlMap::new();
        for (index, host) in hosts
            .iter()
            .cycle()
            .skip(shift)
            .take(hosts.len())
            .enumerate()
        {
            map.insert_parsed(&format!("http://{host}/"), index)
                .unwrap();
        }
        assert_eq!(map.len(), hosts.len());
        for (index, host) in hosts
            .iter()
            .cycle()
            .skip(shift)
            .take(hosts.len())
            .enumerate()
        {
            assert_eq!(
                map.find_parsed(&format!("http://{host}/"), false).unwrap(),
                Some(&index),
                "host {host} unreachable after shifted insertion {shift}"
            );
            assert_eq!(
                map.find_parsed(&format!("http://{host}/child"), true)
                    .unwrap(),
                Some(&index),
                "host {host} prefix lookup failed after shifted insertion {shift}"
            );
        }
    }
}

#[test]
fn urlmap_insert_replaces_and_returns_old_value() {
    let mut map = UrlMap::new();
    assert_eq!(map.insert_parsed("http://host/aa/", 1).unwrap(), None);
    assert_eq!(map.insert_parsed("http://host/aa/", 2).unwrap(), Some(1));
    assert_eq!(map.len(), 1);
    assert_eq!(map.find_parsed("http://host/aa/", false).unwrap(), Some(&2));
}

#[test]
fn urlmap_scheme_and_host_are_significant() {
    let mut map = UrlMap::new();
    map.insert_parsed("http://host/aa/", 1).unwrap();

    assert_eq!(map.find_parsed("https://host/aa/", true).unwrap(), None);
    assert_eq!(map.find_parsed("http://host./aa/", true).unwrap(), None);
    assert_eq!(map.find_parsed("http://HOST/aa/", true).unwrap(), Some(&1));
}

#[test]
fn urlmap_remove_and_get_mut() {
    let mut map = UrlMap::new();
    let url = parse("http://host/aa/");
    map.insert(url.clone(), 1);

    *map.get_mut(&url).unwrap() = 42;
    assert_eq!(map.get(&url), Some(&42));

    assert_eq!(map.remove(&url), Some(42));
    assert!(map.is_empty());
    assert_eq!(map.remove(&url), None);
}

#[test]
fn urlmap_iteration_is_sorted_by_upstream_ordering() {
    let mut map = UrlMap::new();
    for path in ["/5", "/1", "/7", "/3", "/6"] {
        map.insert_parsed(path, path.to_owned()).unwrap();
    }

    let ordered: Vec<&str> = map
        .iter()
        .map(|(url, _)| url.path.as_deref().unwrap())
        .collect();
    assert_eq!(ordered, ["1", "3", "5", "6", "7"]);
}

/// Ports the permuted insert/find/remove stress sequences of upstream
/// `test_balance()` with a smaller node count.
#[test]
fn urlmap_permuted_insertion_stress() {
    const N: usize = 200;

    for stride in [1usize, 57, 517] {
        let mut map = UrlMap::new();
        let mut inserted = [false; N];

        for i in 0..N {
            let sn = (i * stride) % N;
            assert!(!inserted[sn]);
            let input = format!("http://host/p{sn:07}");
            assert!(map.insert_parsed(&input, sn).unwrap().is_none());
            inserted[sn] = true;
        }
        assert_eq!(map.len(), N);

        // Every exact key is found, in order, and iteration is sorted.
        for (index, (url, value)) in map.iter().enumerate() {
            assert_eq!(url.path.as_deref().unwrap(), format!("p{index:07}"));
            assert_eq!(*value, index);
        }
        for i in 0..N {
            let input = format!("http://host/p{i:07}");
            assert_eq!(map.find_parsed(&input, true).unwrap(), Some(&i));
        }

        for i in 0..N {
            let sn = (i * stride) % N;
            assert!(inserted[sn]);
            let input = format!("http://host/p{sn:07}");
            assert_eq!(map.remove(&parse(&input)), Some(sn));
            inserted[sn] = false;
        }
        assert!(map.is_empty());
    }
}

/// Alternating small/big insertion order, mirroring another upstream
/// `test_balance()` pass.
#[test]
fn urlmap_alternating_extremes_stress() {
    const N: usize = 200;
    let mut map = UrlMap::new();

    for i in 0..N / 2 {
        let sn = N - i - 1;
        map.insert_parsed(&format!("http://host/p{i:07}"), i)
            .unwrap();
        map.insert_parsed(&format!("http://host/p{sn:07}"), sn)
            .unwrap();
    }
    assert_eq!(map.len(), N);

    for (index, (_, value)) in map.iter().enumerate() {
        assert_eq!(*value, index);
    }

    // Remove first, last, first, last...
    for i in 0..N {
        let target = if i.is_multiple_of(2) {
            map.iter().next().map(|(_, value)| *value)
        } else {
            map.iter().next_back().map(|(_, value)| *value)
        }
        .unwrap();
        let input = format!("http://host/p{target:07}");
        assert_eq!(map.remove(&parse(&input)), Some(target));
    }
    assert!(map.is_empty());
}

#[test]
fn urlmap_find_entry_returns_stored_url() {
    let mut map = UrlMap::new();
    map.insert_parsed("http://host/aa/", 1).unwrap();

    let lookup = parse("http://host/aa/bb");
    let (stored_url, value) = map.find_entry(&lookup, true).unwrap();
    assert_eq!(*value, 1);
    assert_eq!(stored_url.path.as_deref(), Some("aa/"));
}

#[test]
fn urlmap_owned_into_iterator() {
    let mut map = UrlMap::new();
    map.insert_parsed("/2", 2).unwrap();
    map.insert_parsed("/1", 1).unwrap();

    let collected: Vec<(Url, i32)> = map.into_iter().collect();
    assert_eq!(collected.len(), 2);
    assert_eq!(collected[0].1, 1);
    assert_eq!(collected[1].1, 2);
}
