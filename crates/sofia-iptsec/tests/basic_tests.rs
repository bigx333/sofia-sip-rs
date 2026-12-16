use sofia_iptsec::{auth_basic_credentials, auth_basic_decode, auth_basic_verify};
use sofia_msg::MsgAuth;

#[test]
fn basic_credentials_round_trip_with_padding() {
    let encoded = auth_basic_credentials("user1", "secret");
    assert_eq!(encoded, "Basic dXNlcjE6c2VjcmV0");
    let auth = MsgAuth::parse(encoded.as_bytes()).unwrap();
    assert_eq!(
        auth_basic_decode(&auth).unwrap(),
        ("user1".to_owned(), "secret".to_owned())
    );
    assert!(auth_basic_verify(&auth, "user1", "secret").unwrap());
    assert!(!auth_basic_verify(&auth, "user1", "wrong").unwrap());
    assert!(!auth_basic_verify(&auth, "wrong", "secret").unwrap());
}

#[test]
fn basic_credentials_support_long_upstream_values() {
    let user = "very-long-user-name-that-surely-exceeds-the-static-buffer";
    let pass = "at-least-when-used-with-the-even-longer-password";
    let auth = MsgAuth::parse(auth_basic_credentials(user, pass).as_bytes()).unwrap();
    assert_eq!(
        auth_basic_decode(&auth).unwrap(),
        (user.to_owned(), pass.to_owned())
    );
    assert!(auth_basic_verify(&auth, user, pass).unwrap());
}

#[test]
fn basic_password_may_contain_colons() {
    let auth = MsgAuth::parse(auth_basic_credentials("user", "pass:word").as_bytes()).unwrap();
    assert_eq!(
        auth_basic_decode(&auth).unwrap(),
        ("user".to_owned(), "pass:word".to_owned())
    );
}

#[test]
fn basic_rejects_wrong_scheme_or_missing_colon() {
    let digest = MsgAuth::parse(b"Digest realm=\"r\"").unwrap();
    assert!(auth_basic_verify(&digest, "u", "p").is_err());

    let no_colon = MsgAuth::parse(b"Basic dXNlcg").unwrap();
    assert!(auth_basic_decode(&no_colon).is_err());
}
