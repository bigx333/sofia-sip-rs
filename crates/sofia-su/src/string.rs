//! String, memory-span, substring-search, and string-list utilities.
//!
//! The comparison functions deliberately use ASCII-only case folding and
//! stop at embedded NUL bytes, matching Sofia's protocol-safe string
//! semantics rather than locale-dependent libc behavior.  Where C accepted
//! nullable strings, these functions accept `Option<&str>`.

use std::cmp::Ordering;

fn c_bytes(value: &str) -> &[u8] {
    let bytes = value.as_bytes();
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    &bytes[..end]
}

fn nullable_c_bytes(value: Option<&str>) -> &[u8] {
    value.map(c_bytes).unwrap_or(b"")
}

fn compare_bytes(left: &[u8], right: &[u8], case_insensitive: bool) -> Ordering {
    let mut index = 0;
    loop {
        let a = left.get(index).copied();
        let b = right.get(index).copied();
        match (a, b) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(mut a), Some(mut b)) => {
                if case_insensitive {
                    a = a.to_ascii_lowercase();
                    b = b.to_ascii_lowercase();
                }
                match a.cmp(&b) {
                    Ordering::Equal => index += 1,
                    ordering => return ordering,
                }
            }
        }
    }
}

fn compare_bytes_n(left: &[u8], right: &[u8], length: usize, case_insensitive: bool) -> Ordering {
    for index in 0..length {
        let a = left.get(index).copied();
        let b = right.get(index).copied();
        match (a, b) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(mut a), Some(mut b)) => {
                if case_insensitive {
                    a = a.to_ascii_lowercase();
                    b = b.to_ascii_lowercase();
                }
                if a != b {
                    return a.cmp(&b);
                }
            }
        }
    }
    Ordering::Equal
}

fn ascii_eq(left: u8, right: u8, case_insensitive: bool) -> bool {
    if case_insensitive {
        left.eq_ignore_ascii_case(&right)
    } else {
        left == right
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8], case_insensitive: bool) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }

    let first = if case_insensitive {
        needle[0].to_ascii_lowercase()
    } else {
        needle[0]
    };

    let mut start = 0;
    while start + needle.len() <= haystack.len() {
        let candidate = if case_insensitive {
            haystack[start].to_ascii_lowercase()
        } else {
            haystack[start]
        };
        if candidate == first
            && haystack[start..start + needle.len()]
                .iter()
                .zip(needle)
                .all(|(h, n)| ascii_eq(*h, *n, case_insensitive))
        {
            return Some(start);
        }
        start += 1;
    }
    None
}

/// Compares two nullable C-style strings exactly, stopping at embedded
/// NUL bytes.  `None` compares as an empty string.
pub fn su_strcmp(left: Option<&str>, right: Option<&str>) -> Ordering {
    compare_bytes(nullable_c_bytes(left), nullable_c_bytes(right), false)
}

/// Compares two nullable C-style strings with ASCII-only case folding.
/// `None` compares as an empty string.
pub fn su_strcasecmp(left: Option<&str>, right: Option<&str>) -> Ordering {
    compare_bytes(nullable_c_bytes(left), nullable_c_bytes(right), true)
}

/// Compares at most `length` bytes of two nullable C-style strings.
/// `None` compares as an empty string.
pub fn su_strncmp(left: Option<&str>, right: Option<&str>, length: usize) -> Ordering {
    compare_bytes_n(
        nullable_c_bytes(left),
        nullable_c_bytes(right),
        length,
        false,
    )
}

/// Compares at most `length` bytes of two nullable C-style strings with
/// ASCII-only case folding.
pub fn su_strncasecmp(left: Option<&str>, right: Option<&str>, length: usize) -> Ordering {
    compare_bytes_n(
        nullable_c_bytes(left),
        nullable_c_bytes(right),
        length,
        true,
    )
}

/// Returns true when two nullable strings match exactly.
///
/// As in upstream `su_strmatch()`, two `None` values match one another,
/// but `None` does not match even an empty string.
pub fn su_strmatch(left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => c_bytes(left) == c_bytes(right),
        _ => false,
    }
}

/// Returns true when two nullable strings match after ASCII case folding.
/// Two `None` values match one another, but `None` does not match an empty
/// string.
pub fn su_casematch(left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            compare_bytes(c_bytes(left), c_bytes(right), true) == Ordering::Equal
        }
        _ => false,
    }
}

/// Returns true when the first `length` bytes of two nullable strings
/// match exactly.  `length == 0` always matches, including `None` inputs.
pub fn su_strnmatch(left: Option<&str>, right: Option<&str>, length: usize) -> bool {
    if length == 0 {
        return true;
    }
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            compare_bytes_n(c_bytes(left), c_bytes(right), length, false) == Ordering::Equal
        }
        _ => false,
    }
}

/// Returns true when the first `length` bytes of two nullable strings
/// match after ASCII case folding.  `length == 0` always matches.
pub fn su_casenmatch(left: Option<&str>, right: Option<&str>, length: usize) -> bool {
    if length == 0 {
        return true;
    }
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            compare_bytes_n(c_bytes(left), c_bytes(right), length, true) == Ordering::Equal
        }
        _ => false,
    }
}

/// Calculates the length of the initial segment of at most `limit` bytes
/// of `value` consisting entirely of bytes in `accept`.
///
/// Strings stop at embedded NUL bytes, as upstream `su_strnspn()` does.
pub fn su_strnspn(value: Option<&str>, limit: usize, accept: Option<&str>) -> usize {
    let Some(value) = value else {
        return 0;
    };
    let Some(accept) = accept else {
        return 0;
    };
    let value = c_bytes(value);
    let accept = c_bytes(accept);
    if accept.is_empty() {
        return 0;
    }
    let mut accepted = [false; 256];
    for byte in accept {
        accepted[usize::from(*byte)] = true;
    }
    value
        .iter()
        .take(limit)
        .position(|byte| !accepted[usize::from(*byte)])
        .unwrap_or_else(|| value.len().min(limit))
}

/// Calculates the length of the initial segment of at most `limit` bytes
/// of `value` consisting entirely of bytes not in `reject`.
///
/// A missing or empty reject set accepts the whole bounded string.
pub fn su_strncspn(value: Option<&str>, limit: usize, reject: Option<&str>) -> usize {
    let Some(value) = value else {
        return 0;
    };
    let value = c_bytes(value);
    let reject = reject.map(c_bytes).unwrap_or(b"");
    if reject.is_empty() {
        return value.len().min(limit);
    }
    let mut rejected = [false; 256];
    for byte in reject {
        rejected[usize::from(*byte)] = true;
    }
    value
        .iter()
        .take(limit)
        .position(|byte| rejected[usize::from(*byte)])
        .unwrap_or_else(|| value.len().min(limit))
}

/// Searches a C-style string ASCII-case-insensitively and returns the byte
/// index of the first match.
///
/// Both strings stop at their first embedded NUL byte.  An empty needle
/// matches at index zero.  Returning an index is the safe Rust equivalent
/// of upstream's pointer into the haystack.
pub fn su_strcasestr(haystack: &str, needle: &str) -> Option<usize> {
    find_bytes(c_bytes(haystack), c_bytes(needle), true)
}

/// Calculates the length of the initial segment of `memory` consisting
/// entirely of bytes in `accept`.
pub fn su_memspn(memory: &[u8], accept: &[u8]) -> usize {
    if memory.is_empty() || accept.is_empty() {
        return 0;
    }
    let mut accepted = [false; 256];
    for byte in accept {
        accepted[usize::from(*byte)] = true;
    }
    memory
        .iter()
        .position(|byte| !accepted[usize::from(*byte)])
        .unwrap_or(memory.len())
}

/// Calculates the length of the initial segment of `memory` consisting
/// entirely of bytes not in `reject`.
pub fn su_memcspn(memory: &[u8], reject: &[u8]) -> usize {
    if memory.is_empty() {
        return 0;
    }
    if reject.is_empty() {
        return memory.len();
    }
    let mut rejected = [false; 256];
    for byte in reject {
        rejected[usize::from(*byte)] = true;
    }
    memory
        .iter()
        .position(|byte| rejected[usize::from(*byte)])
        .unwrap_or(memory.len())
}

/// Finds the first occurrence of a binary needle in a binary haystack.
///
/// An empty needle matches at index zero, including when the haystack is
/// empty.  This is binary-safe and embedded NUL bytes have no special
/// meaning.
pub fn su_memmem(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    find_bytes(haystack, needle, false)
}

/// A preprocessed Boyer-Moore substring searcher.
///
/// The struct owns its needle and bad-character table, so it can be reused
/// for many haystacks without rebuilding the table.  Only the bad-character
/// rule is implemented, as in upstream `su_bm.c`; no good-suffix table is
/// constructed.
#[derive(Clone, Debug)]
pub struct BoyerMoore {
    needle: Vec<u8>,
    folded_needle: Vec<u8>,
    table: [usize; 256],
    case_insensitive: bool,
}

impl BoyerMoore {
    /// Builds a case-sensitive searcher.
    pub fn new(needle: &[u8]) -> Self {
        Self::build(needle, false)
    }

    /// Builds an ASCII-case-insensitive searcher.
    ///
    /// Unlike upstream `bm_memcasemem()`, the length-one fast path is also
    /// case-insensitive.  Upstream compares a one-byte needle exactly; that
    /// inconsistency is treated as a bug and not reproduced.
    pub fn new_case_insensitive(needle: &[u8]) -> Self {
        Self::build(needle, true)
    }

    fn build(needle: &[u8], case_insensitive: bool) -> Self {
        let mut folded_needle = needle.to_vec();
        if case_insensitive {
            folded_needle.make_ascii_lowercase();
        }

        let length = folded_needle.len();
        let mut table = [length; 256];
        for (index, byte) in folded_needle.iter().enumerate() {
            table[usize::from(*byte)] = length - index - 1;
        }

        Self {
            needle: needle.to_vec(),
            folded_needle,
            table,
            case_insensitive,
        }
    }

    /// Returns the original needle owned by this searcher.  For a
    /// case-insensitive searcher this is not pre-folded.
    pub fn needle(&self) -> &[u8] {
        &self.needle
    }

    /// Finds the first occurrence of the needle in `haystack`.
    ///
    /// An empty needle matches at index zero.  The return value is the safe
    /// Rust equivalent of upstream's pointer into the haystack.
    pub fn find(&self, haystack: &[u8]) -> Option<usize> {
        let needle_length = self.folded_needle.len();
        if needle_length == 0 {
            return Some(0);
        }
        if needle_length > haystack.len() {
            return None;
        }
        if needle_length == 1 {
            let needle = self.folded_needle[0];
            return haystack
                .iter()
                .position(|byte| ascii_eq(*byte, needle, self.case_insensitive));
        }

        let mut i = needle_length - 1;
        let mut j = needle_length - 1;
        while i < haystack.len() {
            let mut h = haystack[i];
            if self.case_insensitive {
                h = h.to_ascii_lowercase();
            }
            let n = self.folded_needle[j];

            if h == n {
                if j == 0 {
                    return Some(i);
                }
                i -= 1;
                j -= 1;
            } else {
                i += self.table[usize::from(h)].max(needle_length - j);
                j = needle_length - 1;
            }
        }
        None
    }
}

/// Convenience case-sensitive Boyer-Moore search.
pub fn bm_memmem(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    BoyerMoore::new(needle).find(haystack)
}

/// Convenience ASCII-case-insensitive Boyer-Moore search.
pub fn bm_memcasemem(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    BoyerMoore::new_case_insensitive(needle).find(haystack)
}

/// Owned list of strings corresponding to upstream `su_strlst_t`.
///
/// Rust ownership removes the distinction between upstream's shallow and
/// deep copies: all strings stored in the list are owned by the list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StrList {
    items: Vec<String>,
}

impl StrList {
    /// Creates an empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a list from owned strings.
    pub fn from_items<I, S>(items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        items.into_iter().map(Into::into).collect()
    }

    /// Appends a string and returns its index.
    pub fn append<S: Into<String>>(&mut self, value: S) -> usize {
        self.items.push(value.into());
        self.items.len() - 1
    }

    /// Appends an optional string.  `None` is stored as an empty string,
    /// matching upstream `su_strlst_append()`.
    pub fn append_optional<S: Into<String>>(&mut self, value: Option<S>) -> usize {
        match value {
            Some(value) => self.append(value),
            None => self.append(""),
        }
    }

    /// Returns a numbered item, or `None` when out of bounds.
    pub fn item(&self, index: usize) -> Option<&str> {
        self.items.get(index).map(String::as_str)
    }

    /// Sets a numbered item.
    ///
    /// If `index == len`, the string is appended.  If `index > len`, no
    /// change is made and `false` is returned, matching upstream's failure
    /// behavior.
    pub fn set_item<S: Into<String>>(&mut self, index: usize, value: S) -> bool {
        if index == self.items.len() {
            self.items.push(value.into());
            true
        } else if index < self.items.len() {
            self.items[index] = value.into();
            true
        } else {
            false
        }
    }

    /// Removes and returns a numbered item.
    pub fn remove_item(&mut self, index: usize) -> Option<String> {
        if index < self.items.len() {
            Some(self.items.remove(index))
        } else {
            None
        }
    }

    /// Concatenates all items, inserting `separator` only between items.
    /// A missing or empty separator concatenates directly.
    pub fn join(&self, separator: Option<&str>) -> String {
        self.items.join(separator.unwrap_or(""))
    }

    /// Splits a string by a separator into an owned list.
    ///
    /// Unlike upstream `su_strlst_split()`, the input is not modified.  A
    /// missing or empty separator produces a single-item list.  Embedded
    /// NUL bytes terminate the input and separator as they would in C.
    pub fn split(input: &str, separator: Option<&str>) -> Self {
        let input_bytes = c_bytes(input);
        let input = std::str::from_utf8(input_bytes)
            .expect("truncating at ASCII NUL cannot invalidate UTF-8");
        let Some(separator) = separator
            .map(c_bytes)
            .filter(|separator| !separator.is_empty())
        else {
            return Self::from_items([input]);
        };
        let separator = std::str::from_utf8(separator)
            .expect("truncating at ASCII NUL cannot invalidate UTF-8");
        input.split(separator).collect()
    }

    /// Returns the number of strings in the list.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns true when the list is empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Iterates over the strings in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.items.iter().map(String::as_str)
    }

    /// Returns the strings as a slice.
    pub fn as_slice(&self) -> &[String] {
        &self.items
    }
}

impl FromIterator<String> for StrList {
    fn from_iter<T: IntoIterator<Item = String>>(iter: T) -> Self {
        Self {
            items: iter.into_iter().collect(),
        }
    }
}

impl<'a> FromIterator<&'a str> for StrList {
    fn from_iter<T: IntoIterator<Item = &'a str>>(iter: T) -> Self {
        Self {
            items: iter.into_iter().map(str::to_owned).collect(),
        }
    }
}

impl IntoIterator for StrList {
    type Item = String;
    type IntoIter = std::vec::IntoIter<String>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter()
    }
}

impl<'a> IntoIterator for &'a StrList {
    type Item = &'a str;
    type IntoIter = std::iter::Map<std::slice::Iter<'a, String>, fn(&'a String) -> &'a str>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.iter().map(String::as_str)
    }
}
