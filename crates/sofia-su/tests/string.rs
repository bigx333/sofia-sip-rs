//! Ported string vectors from upstream `test_memmem.c` and
//! `torture_su_bm.c`.

use std::cmp::Ordering;

use sofia_su::string::{
    bm_memcasemem, bm_memmem, su_casematch, su_casenmatch, su_memcspn, su_memmem, su_memspn,
    su_strcasecmp, su_strcasestr, su_strcmp, su_strmatch, su_strncasecmp, su_strncmp, su_strncspn,
    su_strnmatch, su_strnspn, BoyerMoore, StrList,
};

const NONE: Option<&str> = None;

fn long_body() -> &'static str {
    concat!(
        "Lorem ipsum dolor sit amet, consectetuer adipiscing elit. Integer felis. ",
        "Suspendisse potenti. Morbi malesuada erat eget enim. Sed dui lorem, aliquam ",
        "eu, lobortis eget, dapibus vitae, velit. Cras non purus. Suspendisse massa. ",
        "Curabitur gravida condimentum massa. Donec nunc magna, lacinia non, ",
        "pellentesque ac, laoreet vel, eros. Praesent lectus leo, vestibulum eu, ",
        "tempus eu, ullamcorper tristique, mi. Duis fringilla ultricies lacus. Ut ",
        "non pede. Donec id libero. Cum sociis natoque penatibus et magnis dis ",
        "parturient montes, nascetur ridiculus mus. Phasellus bibendum.\n",
        "Vestibulum turpis. Nunc euismod. Maecenas venenatis, purus at pharetra ",
        "ultrices, orci orci blandit nisl, eget vulputate enim tortor sed nunc. ",
        "Proin sit amet elit. Donec ut justo. In quis nisi. Praesent posuere. ",
        "Maecenas porta. Curabitur pharetra. Class aptent taciti sociosqu ad litora ",
        "torquent per conubia nostra, per inceptos hymenaeos. Donec suscipit ligula. ",
        "Quisque facilisis ante eget mi. Nunc ac est.\n",
        "Quisque in sapien eget justo aliquam laoreet. Nullam ultricies est id dolor. ",
        "Lorem ipsum dolor sit amet, consectetuer adipiscing elit. Suspendisse ante ",
        "velit, eleifend at, ullamcorper ut, rutrum et, ipsum. Mauris luctus, tellus ",
        "non elementum convallis, nunc ipsum hendrerit lectus, ut lacinia elit nulla ",
        "ac tellus. In sit amet velit. Maecenas non dolor. Sed commodo diam a pede. ",
        "Ut non pede. Vestibulum condimentum turpis vel lacus consectetuer dictum. ",
        "Nulla ullamcorper mi eu pede. Donec mauris tortor, facilisis vitae, ",
        "hendrerit nec, lobortis nec, eros. Nam sit amet mi. Ut pharetra, orci nec ",
        "porta convallis, lacus velit blandit sapien, luctus nonummy lacus dolor vel ",
        "sapien. Suspendisse placerat. Donec ante turpis, volutpat eu, hendrerit ",
        "vel, eleifend ac, arcu. Nulla facilisi. Sed faucibus facilisis lectus. ",
        "Aliquam congue justo nec dui.\n",
        "Donec dapibus dui sed nisl. Proin congue. Curabitur placerat diam id eros. ",
        "Pellentesque vitae nulla. Quisque at lorem et dolor auctor consequat. Sed ",
        "sed tellus non nibh imperdiet venenatis. Integer ultrices dapibus nisi. ",
        "Aenean vehicula malesuada risus. Fusce egestas malesuada leo. In ",
        "ullamcorper pretium lorem. Vestibulum ante ipsum primis in faucibus orci ",
        "luctus et ultrices posuere cubilia Curae;\n",
        "Phasellus congue. Morbi lectus arcu, mattis non, pulvinar et, condimentum ",
        "non, mi. Suspendisse vestibulum nunc eu neque. Sed rutrum felis aliquam ",
        "urna. Ut tincidunt orci vitae ipsum. Nullam eros. Quisque augue. Quisque ",
        "lacinia. Nunc ligula diam, nonummy a, porta in, tristique quis, leo. ",
        "Phasellus nunc nulla, fringilla vel, lacinia et, suscipit a, turpis. ",
        "Integer a est. Curabitur mauris lacus, vehicula sit amet, sodales vel, ",
        "iaculis vitae, massa. Nam diam est, ultrices vitae, varius et, tempor a, ",
        "leo. Class aptent taciti sociosqu ad litora torquent per conubia nostra, ",
        "per inceptos hymenaeos. Fusce felis nibh, ullamcorper non, malesuada eget, ",
        "facilisis vel, purus.\n"
    )
}

fn needle() -> &'static str {
    concat!(
        "Proin congue. Curabitur placerat diam id eros. ",
        "Pellentesque vitae nulla. Quisque at lorem et dolor auctor consequat. Sed ",
        "sed tellus non nibh imperdiet venenatis. Integer ultrices dapibus nisi. ",
        "Aenean vehicula malesuada risus. Fusce egestas malesuada leo. In ",
        "ullamcorper pretium lorem. Vestibulum ante ipsum primis in faucibus orci ",
        "luctus et ultrices posuere cubilia Curae;\n"
    )
}

fn uppercase_needle() -> &'static str {
    concat!(
        "PROIN CONGUE. CURABITUR PLACERAT DIAM ID EROS. ",
        "PELLENTESQUE VITAE NULLA. QUISQUE AT LOREM ET DOLOR AUCTOR CONSEQUAT. SED ",
        "SED TELLUS NON NIBH IMPERDIET VENENATIS. INTEGER ULTRICES DAPIBUS NISI. ",
        "AENEAN VEHICULA MALESUADA RISUS. FUSCE EGESTAS MALESUADA LEO. IN ",
        "ULLAMCORPER PRETIUM LOREM. VESTIBULUM ANTE IPSUM PRIMIS IN FAUCIBUS ORCI ",
        "LUCTUS ET ULTRICES POSUERE CUBILIA CURAE;\n"
    )
}

#[test]
fn memmem_vectors_match_upstream() {
    let haystack = b"abcabcabcabc";
    let needle_bytes = b"cab";

    assert_eq!(su_memmem(haystack, needle_bytes), Some(2));
    assert_eq!(su_memmem(needle_bytes, haystack), None);
    assert_eq!(su_memmem(haystack, b""), Some(0));
    assert_eq!(su_memmem(b"", b""), Some(0));
    assert_eq!(su_memmem(&haystack[2..5], needle_bytes), Some(0));
    assert_eq!(su_memmem(&haystack[2..4], needle_bytes), None);

    let binary = b"a\0bc";
    assert_eq!(su_memmem(binary, b"a\0bc"), Some(0));
    assert_eq!(su_memmem(binary, b"\0bc"), Some(1));
}

#[test]
fn strcasestr_short_vectors_match_upstream() {
    let haystack = "A case-folding string searching test consisting of a Long String";

    assert_eq!(su_strcasestr(haystack, "sting"), Some(42));
    assert_eq!(su_strcasestr(haystack, "String"), Some(15));
    assert_eq!(su_strcasestr(haystack, "S"), Some(4));
    assert_eq!(su_strcasestr(haystack, "L"), Some(9));
    assert_eq!(su_strcasestr(haystack, "trings"), None);
    assert_eq!(su_strcasestr(haystack, "StRiNg"), Some(15));
    assert_eq!(su_strcasestr(haystack, "OnG"), Some(54));

    assert_eq!(su_strcasestr(haystack, ""), Some(0));
    assert_eq!(su_strcasestr("", "ong"), None);
    assert_eq!(su_strcasestr("", "OnG"), None);
    assert_eq!(su_strcasestr("ong", haystack), None);
    assert_eq!(su_strcasestr("OnG", haystack), None);
    assert_eq!(su_strcasestr(haystack, "Z"), None);
    assert_eq!(su_strcasestr(haystack, "z"), None);
    // Upstream test_memmem.c compares the returned pointers with the
    // suffixes "obar"/"OBAR"; those suffixes begin at byte offset 2.
    assert_eq!(su_strcasestr("foobar", "OB"), Some(2));
    assert_eq!(su_strcasestr("FOOBAR", "ob"), Some(2));
}

#[test]
fn strcasestr_long_vectors_match_upstream() {
    let haystack = format!(
        "{}\n{}",
        "A case-folding string searching test consisting of a Very Long String",
        long_body()
    );

    assert_eq!(su_strcasestr(&haystack, needle()), Some(1920));
    assert_eq!(su_strcasestr(&haystack, uppercase_needle()), Some(1920));
}

#[test]
fn boyer_moore_short_vectors_match_upstream() {
    let haystack = b"A Boyer-Moore string searching test consisting of a Long String";

    assert_eq!(bm_memmem(haystack, b"sting"), Some(41));
    assert_eq!(bm_memmem(haystack, b"String"), Some(57));
    assert_eq!(bm_memmem(haystack, b"S"), Some(57));
    assert_eq!(bm_memmem(haystack, b"M"), Some(8));
    assert_eq!(bm_memcasemem(haystack, b"M"), Some(8));
    assert_eq!(bm_memcasemem(haystack, b"trings"), None);
    assert_eq!(bm_memcasemem(haystack, b"String"), Some(14));
    assert_eq!(bm_memcasemem(haystack, b"StRiNg"), Some(14));
    assert_eq!(bm_memcasemem(haystack, b"OnG"), Some(53));

    assert_eq!(bm_memmem(haystack, b""), Some(0));
    assert_eq!(bm_memmem(b"ong", haystack), None);
    assert_eq!(bm_memmem(b"", b"ong"), None);
    assert_eq!(bm_memmem(haystack, b"Z"), None);
    assert_eq!(bm_memcasemem(haystack, b""), Some(0));
    assert_eq!(bm_memcasemem(b"OnG", haystack), None);
    assert_eq!(bm_memcasemem(b"", b"OnG"), None);
    assert_eq!(bm_memcasemem(haystack, b"Z"), None);
}

#[test]
fn boyer_moore_long_vectors_match_upstream() {
    let haystack = format!(
        "{}\n{}",
        "A Boyer-Moore string searching test consisting of a Very Long String",
        long_body()
    );

    assert_eq!(
        bm_memmem(haystack.as_bytes(), needle().as_bytes()),
        Some(1919)
    );
    assert_eq!(
        bm_memmem(haystack.as_bytes(), uppercase_needle().as_bytes()),
        None
    );
    assert_eq!(
        bm_memcasemem(haystack.as_bytes(), uppercase_needle().as_bytes()),
        Some(1919)
    );

    // Reusing a preprocessed searcher finds the same match and demonstrates
    // the upstream `bm_memmem_study()` use case.
    let sensitive = BoyerMoore::new(needle().as_bytes());
    assert_eq!(sensitive.find(haystack.as_bytes()), Some(1919));
    let insensitive = BoyerMoore::new_case_insensitive(uppercase_needle().as_bytes());
    assert_eq!(insensitive.find(haystack.as_bytes()), Some(1919));
}

fn naive_binary_search(haystack: &[u8], needle: &[u8], case_insensitive: bool) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|start| {
        haystack[*start..*start + needle.len()]
            .iter()
            .zip(needle)
            .all(|(h, n)| {
                if case_insensitive {
                    h.eq_ignore_ascii_case(n)
                } else {
                    h == n
                }
            })
    })
}

#[test]
fn boyer_moore_matches_naive_search_on_generated_binary_cases() {
    // Deterministic xorshift data: a small alphabet creates many partial
    // matches and exercises the bad-character shift table thoroughly.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let alphabet = b"abABzZ\0";

    for case in 0..600 {
        let haystack_len = (next() % 65) as usize;
        let needle_len = (next() % 9) as usize;
        let mut haystack = vec![0_u8; haystack_len];
        let mut needle = vec![0_u8; needle_len];
        for byte in &mut haystack {
            *byte = alphabet[(next() as usize) % alphabet.len()];
        }
        for byte in &mut needle {
            *byte = alphabet[(next() as usize) % alphabet.len()];
        }

        for case_insensitive in [false, true] {
            let searcher = if case_insensitive {
                BoyerMoore::new_case_insensitive(&needle)
            } else {
                BoyerMoore::new(&needle)
            };
            assert_eq!(
                searcher.find(&haystack),
                naive_binary_search(&haystack, &needle, case_insensitive),
                "case={case} insensitive={case_insensitive} haystack={haystack:?} needle={needle:?}"
            );
        }
    }
}

#[test]
fn case_match_vectors_match_upstream() {
    assert!(!su_casematch(NONE, Some("")));
    assert!(su_casematch(NONE, NONE));
    assert!(!su_casematch(Some(""), NONE));

    assert!(!su_casenmatch(NONE, Some(""), 1));
    assert!(su_casenmatch(NONE, NONE, 1));
    assert!(!su_casenmatch(Some(""), NONE, 1));

    assert!(su_casenmatch(NONE, Some(""), 0));
    assert!(su_casenmatch(NONE, NONE, 0));
    assert!(su_casenmatch(Some(""), NONE, 0));

    assert!(su_casenmatch(Some("foo"), Some("foo"), 3));
    assert!(su_casenmatch(Some("FOO"), Some("foo"), 3));
    assert!(su_casenmatch(Some("foo"), Some("FOO"), 3));
    assert!(su_casenmatch(Some("foo"), Some("foo"), 4));
    assert!(su_casenmatch(Some("FOO"), Some("foo"), 4));
    assert!(su_casenmatch(Some("foo"), Some("FOO"), 4));

    assert!(su_casematch(Some("foo"), Some("foo")));
    assert!(su_casematch(Some("FOO"), Some("foo")));
    assert!(su_casematch(Some("foo"), Some("FOO")));
    assert!(!su_casematch(Some("foo_"), Some("foo")));
    assert!(!su_casematch(Some("FOO_"), Some("foo")));
    assert!(!su_casematch(Some("foo_"), Some("FOO")));

    assert!(su_casenmatch(Some("foo\0X"), Some("foo\0z"), 5));
    assert!(su_casenmatch(Some("FOO\0X"), Some("foo\0z"), 5));
    assert!(su_casenmatch(Some("foo\0X"), Some("FOO\0z"), 5));
}

#[test]
fn exact_match_vectors_match_upstream() {
    assert!(!su_strmatch(NONE, Some("")));
    assert!(su_strmatch(NONE, NONE));
    assert!(!su_strmatch(Some(""), NONE));

    assert!(!su_strnmatch(NONE, Some(""), 1));
    assert!(su_strnmatch(NONE, NONE, 1));
    assert!(!su_strnmatch(Some(""), NONE, 1));

    assert!(su_strnmatch(NONE, Some(""), 0));
    assert!(su_strnmatch(NONE, NONE, 0));
    assert!(su_strnmatch(Some(""), NONE, 0));

    assert!(su_strnmatch(Some("foo"), Some("foo"), 3));
    assert!(!su_strnmatch(Some("FOO"), Some("foo"), 3));
    assert!(!su_strnmatch(Some("foo"), Some("FOO"), 3));
    assert!(su_strnmatch(Some("foo"), Some("foo"), 4));
    assert!(!su_strnmatch(Some("FOO"), Some("foo"), 4));
    assert!(!su_strnmatch(Some("foo"), Some("FOO"), 4));

    assert!(su_strmatch(Some("foo"), Some("foo")));
    assert!(!su_strmatch(Some("FOO"), Some("foo")));
    assert!(!su_strmatch(Some("foo"), Some("FOO")));
    assert!(!su_strmatch(Some("foo_"), Some("foo")));

    assert!(su_strnmatch(Some("foo\0X"), Some("foo\0z"), 5));
    assert!(!su_strnmatch(Some("FOO\0X"), Some("foo\0z"), 5));
    assert!(!su_strnmatch(Some("foo\0X"), Some("FOO\0z"), 5));
}

#[test]
fn comparison_functions_use_ascii_and_c_string_semantics() {
    assert_eq!(su_strcasecmp(Some("FOO"), Some("foo")), Ordering::Equal);
    assert_eq!(su_strcasecmp(Some("bar"), Some("foo")), Ordering::Less);
    assert_eq!(su_strcasecmp(Some("foo"), Some("bar")), Ordering::Greater);
    assert_eq!(su_strcasecmp(NONE, Some("")), Ordering::Equal);
    assert_eq!(su_strcmp(Some("FOO"), Some("foo")), Ordering::Less);

    assert_eq!(
        su_strncasecmp(Some("aBcDe"), Some("AbCdF"), 4),
        Ordering::Equal
    );
    assert_eq!(
        su_strncmp(Some("abc\0x"), Some("abc\0y"), 5),
        Ordering::Equal
    );
    assert_eq!(su_strncasecmp(NONE, Some("a"), 0), Ordering::Equal);
}

#[test]
fn strnspn_vectors_match_upstream() {
    assert_eq!(su_strnspn(Some("foobar"), 3, Some("")), 0);
    assert_eq!(su_strnspn(Some("foobar"), 5, Some("fo")), 3);
    assert_eq!(su_strnspn(Some("foobar"), 5, Some("o")), 0);
    assert_eq!(su_strnspn(Some("foobar"), 5, Some("f")), 1);
    assert_eq!(su_strnspn(Some(""), 5, Some("fo")), 0);
    assert_eq!(su_strnspn(Some("foobarf"), 5, Some("fob")), 4);

    assert_eq!(su_strncspn(Some("foobar"), 3, Some("")), 3);
    assert_eq!(su_strncspn(Some("foobar"), 5, Some("bach")), 3);
    assert_eq!(su_strncspn(Some("foobar"), 5, Some("ri")), 5);
    assert_eq!(su_strncspn(Some("foobar"), 5, Some("b")), 3);
    assert_eq!(su_strncspn(Some(""), 5, Some("fo")), 0);
    assert_eq!(su_strncspn(NONE, 0, Some("fo")), 0);
    assert_eq!(su_strncspn(Some("foobarf"), 5, Some("a")), 4);
}

#[test]
fn memory_span_functions_are_binary_safe() {
    assert_eq!(su_memspn(b"aaabbb", b"a"), 3);
    assert_eq!(su_memspn(b"aaabbb", b"ab"), 6);
    assert_eq!(su_memspn(b"aaabbb", b""), 0);
    assert_eq!(su_memspn(b"a\0a", b"a\0"), 3);
    assert_eq!(su_memspn(b"", b"a"), 0);

    assert_eq!(su_memcspn(b"aaabbb", b"b"), 3);
    assert_eq!(su_memcspn(b"aaabbb", b""), 6);
    assert_eq!(su_memcspn(b"a\0a", b"\0"), 1);
    assert_eq!(su_memcspn(b"", b"a"), 0);
}

#[test]
fn strlist_matches_upstream_list_semantics() {
    let mut list = StrList::new();
    assert!(list.is_empty());

    assert_eq!(list.append("alpha"), 0);
    assert_eq!(list.append_optional::<&str>(None), 1);
    assert_eq!(list.append("gamma"), 2);
    assert_eq!(list.len(), 3);
    assert_eq!(list.item(0), Some("alpha"));
    assert_eq!(list.item(1), Some(""));
    assert_eq!(list.item(3), None);

    assert!(list.set_item(1, "beta"));
    assert!(list.set_item(3, "delta"));
    assert!(!list.set_item(5, "out-of-range"));
    assert_eq!(
        list.iter().collect::<Vec<_>>(),
        ["alpha", "beta", "gamma", "delta"]
    );

    assert_eq!(list.join(Some(",")), "alpha,beta,gamma,delta");
    assert_eq!(list.join(None), "alphabetagammadelta");
    assert_eq!(list.remove_item(1).as_deref(), Some("beta"));
    assert_eq!(list.iter().collect::<Vec<_>>(), ["alpha", "gamma", "delta"]);
}

#[test]
fn strlist_split_preserves_empty_fields_and_does_not_modify_input() {
    let split = StrList::split("a,b,,c,", Some(","));
    assert_eq!(split.iter().collect::<Vec<_>>(), ["a", "b", "", "c", ""]);

    let unsplit = StrList::split("a,b", Some(""));
    assert_eq!(unsplit.iter().collect::<Vec<_>>(), ["a,b"]);
    let unsplit = StrList::split("a,b", None);
    assert_eq!(unsplit.iter().collect::<Vec<_>>(), ["a,b"]);

    let input = "a,b";
    let _ = StrList::split(input, Some(","));
    assert_eq!(input, "a,b");

    // Embedded NULs terminate strings as they would in C.
    let split = StrList::split("a,b\0ignored", Some(","));
    assert_eq!(split.iter().collect::<Vec<_>>(), ["a", "b"]);
}
