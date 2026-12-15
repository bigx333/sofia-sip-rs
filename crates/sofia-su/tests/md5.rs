//! Ported MD5 vectors from upstream `torture_su.c:test_md5()`.

use sofia_su::md5::{md5_bytes, md5_hex, SuMd5};

fn rfc1321_vectors() -> [(&'static str, &'static str); 7] {
    [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("a", "0cc175b9c0f1b6a831c399e269772661"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            "abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
        (
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ]
}

#[test]
fn rfc1321_vectors_match_upstream_suite() {
    for (input, expected) in rfc1321_vectors() {
        assert_eq!(md5_hex(input.as_bytes()), expected, "input={input:?}");
        assert_eq!(hex::encode(md5_bytes(input.as_bytes())), expected);
    }
}

#[test]
fn streaming_update_variants_match_upstream_suite() {
    let vectors = rfc1321_vectors();

    // su_md5_strupdate("a")
    let mut digest = SuMd5::new();
    digest.update_str(Some(vectors[1].0));
    assert_eq!(digest.hexdigest(), vectors[1].1);

    // su_md5_iupdate("abc", 3) (case-insensitive update; input already lower)
    let mut digest = SuMd5::new();
    digest.update_stri(Some(vectors[2].0));
    assert_eq!(digest.hexdigest(), vectors[2].1);

    // su_md5_iupdate(first half) + su_md5_striupdate(second half)
    let mut digest = SuMd5::new();
    digest.update_stri(Some(&vectors[4].0[..13]));
    digest.update_stri(Some(&vectors[4].0[13..]));
    assert_eq!(digest.hexdigest(), vectors[4].1);

    // Binary and ordinary string chunks preserve case.
    let mut digest = SuMd5::new();
    digest.update(&vectors[5].0.as_bytes()[..13]);
    digest.update_str(Some(&vectors[5].0[13..]));
    assert_eq!(digest.hexdigest(), vectors[5].1);

    let mut digest = SuMd5::new();
    digest.update(&vectors[6].0.as_bytes()[..13]);
    digest.update_str(Some(&vectors[6].0[13..]));
    assert_eq!(digest.hexdigest(), vectors[6].1);
}

#[test]
fn nul_terminated_string_vectors_match_upstream() {
    // su_md5_str0update(NULL) hashes exactly one NUL byte.
    let mut digest = SuMd5::new();
    digest.update_str0(None);
    assert_eq!(digest.hexdigest(), "93b885adfe0da089cdf634904fd59f71");

    // su_md5_stri0update(NULL); su_md5_stri0update("ABBADABBADOO")
    // hashes "\0abbadabbadoo\0" after ASCII lower-casing.
    let mut insensitive = SuMd5::new();
    insensitive.update_stri0(None);
    insensitive.update_stri0(Some("ABBADABBADOO"));
    assert_eq!(insensitive.hexdigest(), "101e6dd7cfabdb5c74f44b4c545c05cc");

    let mut binary = SuMd5::new();
    binary.update(b"\0abbadabbadoo\0");
    assert_eq!(binary.hexdigest(), "101e6dd7cfabdb5c74f44b4c545c05cc");
}

#[test]
fn string_updates_stop_at_embedded_nul_like_c_strings() {
    let mut digest = SuMd5::new();
    digest.update_str(Some("abc\0ignored"));
    assert_eq!(digest.hexdigest(), md5_hex(b"abc"));

    let mut nul_terminated = SuMd5::new();
    nul_terminated.update_str0(Some("abc\0ignored"));
    assert_eq!(nul_terminated.hexdigest(), md5_hex(b"abc\0"));

    let mut insensitive = SuMd5::new();
    insensitive.update_stri(Some("ABC\0ignored"));
    assert_eq!(insensitive.hexdigest(), md5_hex(b"abc"));
}

#[test]
fn digest_is_non_destructive_and_state_can_continue() {
    let mut digest = SuMd5::new();
    digest.update(b"ab");
    let after_ab = digest.hexdigest();
    assert_eq!(after_ab, md5_hex(b"ab"));

    digest.update(b"c");
    assert_eq!(digest.hexdigest(), md5_hex(b"abc"));

    let cloned = digest.clone();
    assert_eq!(cloned.hexdigest(), digest.hexdigest());
}
