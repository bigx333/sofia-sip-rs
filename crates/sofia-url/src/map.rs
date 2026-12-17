//! Ordered URL routing map.
//!
//! Upstream `urlmap.c` implements an intrusive red-black tree. Rust ownership
//! makes an intrusive node representation unnecessary, so this module exposes
//! the same routing semantics through a safe ordered map. Keys are ordered by
//! a strict refinement of upstream `url_cmp()` and then by exact path bytes;
//! lookups optionally use slash-boundary prefix relaxation.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::error::UrlError;
use crate::ops::strict_url_cmp;
use crate::url::Url;

#[derive(Debug, Clone)]
struct UrlMapKey {
    url: Url,
}

impl UrlMapKey {
    fn new(mut url: Url) -> Self {
        // url_map_new() upstream normalizes a missing path to an empty path.
        if url.path.is_none() {
            url.path = Some(compact_str::CompactString::default());
        }
        Self { url }
    }

    fn path(&self) -> &str {
        self.url.path.as_deref().unwrap_or("")
    }
}

impl PartialEq for UrlMapKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for UrlMapKey {}

impl PartialOrd for UrlMapKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for UrlMapKey {
    fn cmp(&self, other: &Self) -> Ordering {
        // url_cmp() itself is unusable here: its lazy wildcard equality and
        // its non-transitive mixed IP/host-name ordering violate the total
        // order a binary search map requires, which would make insertion and
        // lookup paths diverge and stored routes unreachable. strict_url_cmp
        // preserves the upstream key-equality semantics in every case where
        // they are coherent.
        strict_url_cmp(&self.url, &other.url)
            .then_with(|| self.path().as_bytes().cmp(other.path().as_bytes()))
    }
}

/// A scheme/host-aware URL routing table.
///
/// Inserting a key that compares equal to an existing key replaces the old
/// value, as `url_map_insert()` does in upstream. `find(..., true)` first
/// tries an exact match and then progressively trims complete path segments.
/// Consequently a route whose stored path ends in `/` acts as a prefix route
/// for descendants, and an empty path is the authority-wide fallback.
pub struct UrlMap<T = ()> {
    entries: BTreeMap<UrlMapKey, T>,
}

impl<T> Default for UrlMap<T> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

impl<T> std::fmt::Debug for UrlMap<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UrlMap")
            .field("len", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl<T> UrlMap<T> {
    /// Creates an empty map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of routes in the map.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when the map is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts a route and returns the replaced value, if any.
    pub fn insert(&mut self, url: Url, value: T) -> Option<T> {
        let key = UrlMapKey::new(url);
        let old = self.entries.remove(&key);
        self.entries.insert(key, value);
        old
    }

    /// Parses and inserts a route.
    pub fn insert_parsed(&mut self, input: &str, value: T) -> Result<Option<T>, UrlError> {
        Ok(self.insert(Url::parse(input)?, value))
    }

    /// Returns the value for an exactly matching route.
    #[must_use]
    pub fn get(&self, url: &Url) -> Option<&T> {
        self.entries.get(&UrlMapKey::new(url.clone()))
    }

    /// Returns the mutable value for an exactly matching route.
    pub fn get_mut(&mut self, url: &Url) -> Option<&mut T> {
        self.entries.get_mut(&UrlMapKey::new(url.clone()))
    }

    /// Removes an exactly matching route.
    pub fn remove(&mut self, url: &Url) -> Option<T> {
        self.entries.remove(&UrlMapKey::new(url.clone()))
    }

    /// Removes all routes.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Finds a route, optionally relaxing the path at slash boundaries.
    ///
    /// Exact matching always takes precedence. Relative lookup then tries
    /// every slash-terminated proper prefix of the path, longest first,
    /// followed by the empty path. This reproduces the intended routing
    /// behavior of upstream `url_map_find()`, whose truncation loop yields
    /// the same sequence for paths not ending in `/` but never terminates
    /// for the others.
    #[must_use]
    pub fn find(&self, url: &Url, relative: bool) -> Option<&T> {
        self.find_entry(url, relative).map(|(_, value)| value)
    }

    /// Finds a route and returns both the stored URL key and its value.
    #[must_use]
    pub fn find_entry(&self, url: &Url, relative: bool) -> Option<(&Url, &T)> {
        let key = UrlMapKey::new(url.clone());
        if let Some((key, value)) = self.entries.get_key_value(&key) {
            return Some((&key.url, value));
        }
        if !relative {
            return None;
        }

        // End offsets (slash inclusive) of every slash-terminated proper
        // prefix, longest first. Upstream truncates at the final slash each
        // round; enumerating the prefixes directly terminates even for
        // consecutive or trailing slashes, where upstream's loop never
        // makes progress, while still visiting every parent route.
        let path = key.path();
        let mut ends: Vec<usize> = path
            .bytes()
            .enumerate()
            .filter_map(|(index, byte)| (byte == b'/').then_some(index + 1))
            .collect();
        if ends.last() == Some(&path.len()) {
            ends.pop();
        }
        ends.reverse();
        let candidates = ends
            .iter()
            .map(|&end| &path[..end])
            .chain(std::iter::once(""));

        for candidate_path in candidates {
            if candidate_path == path {
                continue;
            }
            let mut candidate_url = key.url.clone();
            candidate_url.path = Some(compact_str::CompactString::from(candidate_path));
            let candidate = UrlMapKey::new(candidate_url);
            if let Some((key, value)) = self.entries.get_key_value(&candidate) {
                return Some((&key.url, value));
            }
        }

        None
    }

    /// Finds a route after parsing the lookup URL.
    pub fn find_parsed(&self, input: &str, relative: bool) -> Result<Option<&T>, UrlError> {
        Ok(self.find(&Url::parse(input)?, relative))
    }

    /// Iterates over routes in upstream URL ordering.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&Url, &T)> {
        self.entries.iter().map(|(key, value)| (&key.url, value))
    }
}

impl<T> IntoIterator for UrlMap<T> {
    type Item = (Url, T);
    type IntoIter = std::vec::IntoIter<(Url, T)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries
            .into_iter()
            .map(|(key, value)| (key.url, value))
            .collect::<Vec<_>>()
            .into_iter()
    }
}
