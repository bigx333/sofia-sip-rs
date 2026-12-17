//! RFC 2617/RFC 7616 Digest authentication primitives.
//!
//! The wire-parameter extraction mirrors upstream `auth_digest.c`, while the
//! hash implementation is generalized to both MD5 and SHA-256 algorithm
//! families. All digest values are lowercase hexadecimal strings.

use sofia_msg::parser_util::MsgParam;
use sofia_msg::MsgAuth;

use crate::error::{IptsecError, Result};
use crate::util::{
    constant_time_eq_ignore_ascii_case, param_bytes, param_value, quote_string, unquote_string,
};

/// Digest hash algorithm and session variant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DigestAlgorithm {
    /// MD5 as defined by RFC 2617.
    #[default]
    Md5,
    /// MD5-sess as defined by RFC 2617.
    Md5Sess,
    /// SHA-256 as defined by RFC 7616.
    Sha256,
    /// SHA-256-sess as defined by RFC 7616.
    Sha256Sess,
}

impl DigestAlgorithm {
    /// Parses an algorithm token case-insensitively.
    pub fn parse(input: impl AsRef<str>) -> Result<Self> {
        let input = input.as_ref();
        if input.eq_ignore_ascii_case("md5") {
            Ok(Self::Md5)
        } else if input.eq_ignore_ascii_case("md5-sess") {
            Ok(Self::Md5Sess)
        } else if input.eq_ignore_ascii_case("sha-256") {
            Ok(Self::Sha256)
        } else if input.eq_ignore_ascii_case("sha-256-sess") {
            Ok(Self::Sha256Sess)
        } else {
            Err(IptsecError::UnsupportedAlgorithm(input.to_owned()))
        }
    }

    /// Canonical algorithm token for an Authorization or challenge header.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Md5Sess => "MD5-sess",
            Self::Sha256 => "SHA-256",
            Self::Sha256Sess => "SHA-256-sess",
        }
    }

    /// Returns true for `-sess` variants.
    #[must_use]
    pub fn is_sess(self) -> bool {
        matches!(self, Self::Md5Sess | Self::Sha256Sess)
    }

    /// Length of the lowercase hexadecimal digest.
    #[must_use]
    pub fn hex_len(self) -> usize {
        match self {
            Self::Md5 | Self::Md5Sess => 32,
            Self::Sha256 | Self::Sha256Sess => 64,
        }
    }

    fn is_sha256(self) -> bool {
        matches!(self, Self::Sha256 | Self::Sha256Sess)
    }
}

impl std::fmt::Display for DigestAlgorithm {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Quality of protection for digest authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Qop {
    /// Authentication without entity-body integrity protection.
    Auth,
    /// Authentication with entity-body integrity protection.
    AuthInt,
}

impl Qop {
    /// Parses one qop token case-insensitively.
    pub fn parse(input: impl AsRef<str>) -> Result<Self> {
        let input = input.as_ref();
        if input.eq_ignore_ascii_case("auth") {
            Ok(Self::Auth)
        } else if input.eq_ignore_ascii_case("auth-int") {
            Ok(Self::AuthInt)
        } else {
            Err(IptsecError::UnsupportedQop(input.to_owned()))
        }
    }

    /// Canonical qop token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::AuthInt => "auth-int",
        }
    }
}

impl std::fmt::Display for Qop {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Parsed Digest challenge parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthChallenge {
    /// Protection realm.
    pub realm: Option<String>,
    /// Optional protection-domain URI list.
    pub domain: Option<String>,
    /// Server nonce.
    pub nonce: Option<String>,
    /// Opaque server state echoed by the client.
    pub opaque: Option<String>,
    /// Challenge hash algorithm. Missing `algorithm` means MD5.
    pub algorithm: DigestAlgorithm,
    /// Preferred qop selected with Sofia's auth-int-before-auth ordering.
    pub qop: Option<Qop>,
    /// All supported qop options present in the challenge.
    pub qop_options: Vec<Qop>,
    /// Whether the server marked the nonce as stale.
    pub stale: bool,
}

impl AuthChallenge {
    /// Encodes this challenge as a `Digest` authentication header body.
    #[must_use]
    pub fn to_msg_auth(&self) -> MsgAuth {
        let mut params = Vec::new();
        if let Some(realm) = &self.realm {
            params.push(format!("realm={}", quote_string(realm)).into_bytes().into());
        }
        if let Some(domain) = &self.domain {
            params.push(
                format!("domain={}", quote_string(domain))
                    .into_bytes()
                    .into(),
            );
        }
        if let Some(nonce) = &self.nonce {
            params.push(format!("nonce={}", quote_string(nonce)).into_bytes().into());
        }
        if let Some(opaque) = &self.opaque {
            params.push(
                format!("opaque={}", quote_string(opaque))
                    .into_bytes()
                    .into(),
            );
        }
        if self.stale {
            params.push(sofia_msg::parser_util::MsgParam::from_slice(b"stale=true"));
        }
        params.push(format!("algorithm={}", self.algorithm).into_bytes().into());
        if !self.qop_options.is_empty() {
            let qops = self
                .qop_options
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            params.push(format!("qop={}", quote_string(&qops)).into_bytes().into());
        } else if let Some(qop) = self.qop {
            params.push(
                format!("qop={}", quote_string(&qop.to_string()))
                    .into_bytes()
                    .into(),
            );
        }
        MsgAuth::new(b"Digest".to_vec(), params)
    }
}

/// Parsed Digest response credentials.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthResponse {
    /// User name.
    pub username: Option<String>,
    /// Protection realm.
    pub realm: Option<String>,
    /// Server nonce.
    pub nonce: Option<String>,
    /// Request URI protected by the digest.
    pub uri: Option<String>,
    /// Hexadecimal request digest.
    pub response: Option<String>,
    /// Hash algorithm. Missing `algorithm` means MD5.
    pub algorithm: DigestAlgorithm,
    /// Client nonce used with qop.
    pub cnonce: Option<String>,
    /// Opaque server state echoed by the client.
    pub opaque: Option<String>,
    /// Quality of protection selected by the client.
    pub qop: Option<Qop>,
    /// Hexadecimal nonce-count value, canonically eight digits.
    pub nc: Option<String>,
}

impl AuthResponse {
    /// Encodes these credentials as a `Digest` authorization header body.
    #[must_use]
    pub fn to_msg_auth(&self) -> MsgAuth {
        let mut params = Vec::new();
        if let Some(username) = &self.username {
            params.push(
                format!("username={}", quote_string(username))
                    .into_bytes()
                    .into(),
            );
        }
        if let Some(realm) = &self.realm {
            params.push(format!("realm={}", quote_string(realm)).into_bytes().into());
        }
        if let Some(nonce) = &self.nonce {
            params.push(format!("nonce={}", quote_string(nonce)).into_bytes().into());
        }
        if let Some(cnonce) = &self.cnonce {
            params.push(
                format!("cnonce={}", quote_string(cnonce))
                    .into_bytes()
                    .into(),
            );
        }
        if let Some(opaque) = &self.opaque {
            params.push(
                format!("opaque={}", quote_string(opaque))
                    .into_bytes()
                    .into(),
            );
        }
        params.push(format!("algorithm={}", self.algorithm).into_bytes().into());
        if let Some(uri) = &self.uri {
            params.push(format!("uri={}", quote_string(uri)).into_bytes().into());
        }
        if let Some(response) = &self.response {
            params.push(
                format!("response={}", quote_string(response))
                    .into_bytes()
                    .into(),
            );
        }
        if let Some(qop) = self.qop {
            params.push(format!("qop={qop}").into_bytes().into());
        }
        if let Some(nc) = &self.nc {
            params.push(format!("nc={nc}").into_bytes().into());
        }
        MsgAuth::new(b"Digest".to_vec(), params)
    }
}

fn required<'a>(value: Option<&'a String>, name: &'static str) -> Result<&'a str> {
    value
        .map(String::as_str)
        .ok_or(IptsecError::MissingParameter(name))
}

fn canonical_hex_digest<'a>(
    value: &'a str,
    algorithm: DigestAlgorithm,
    name: &'static str,
) -> Result<std::borrow::Cow<'a, str>> {
    if value.len() == algorithm.hex_len() && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
            value.to_ascii_lowercase().into()
        } else {
            value.into()
        })
    } else {
        Err(IptsecError::InvalidParameter { name })
    }
}

fn parse_qop_options(value: &str) -> Result<Vec<Qop>> {
    let mut options = Vec::new();
    let mut first_unsupported = None;
    for token in value
        .split(|character: char| character == ',' || character.is_whitespace())
        .filter(|token| !token.is_empty())
    {
        match Qop::parse(token) {
            Ok(qop) if !options.contains(&qop) => options.push(qop),
            Ok(_) => {}
            Err(_) if first_unsupported.is_none() => first_unsupported = Some(token.to_owned()),
            Err(_) => {}
        }
    }

    if options.is_empty() {
        return Err(IptsecError::UnsupportedQop(
            first_unsupported.unwrap_or_else(|| value.to_owned()),
        ));
    }
    options.sort_unstable();
    Ok(options)
}

fn preferred_qop(options: &[Qop]) -> Option<Qop> {
    if options.contains(&Qop::AuthInt) {
        Some(Qop::AuthInt)
    } else {
        options.first().copied()
    }
}

/// Extracts Digest challenge parameters from a `MsgAuth` parameter list.
///
/// This is the safe Rust counterpart to upstream `auth_digest_challenge_get()`.
/// Unlike the C API it returns the populated structure directly instead of a
/// count of both real and synthetic flag matches.
pub fn auth_digest_challenge_get(params: &[MsgParam]) -> Result<AuthChallenge> {
    let algorithm = match param_value(params, "algorithm") {
        Some(algorithm) => DigestAlgorithm::parse(algorithm)?,
        None => DigestAlgorithm::Md5,
    };
    let qop_options = match param_value(params, "qop") {
        Some(qop) => parse_qop_options(&qop)?,
        None => Vec::new(),
    };
    let stale =
        param_value(params, "stale").is_some_and(|stale| stale.eq_ignore_ascii_case("true"));

    Ok(AuthChallenge {
        realm: param_value(params, "realm"),
        domain: param_value(params, "domain"),
        nonce: param_value(params, "nonce"),
        opaque: param_value(params, "opaque"),
        algorithm,
        qop: preferred_qop(&qop_options),
        qop_options,
        stale,
    })
}

/// Extracts Digest response parameters from a `MsgAuth` parameter list.
///
/// This is the safe Rust counterpart to upstream `auth_digest_response_get()`.
pub fn auth_digest_response_get(params: &[MsgParam]) -> Result<AuthResponse> {
    let algorithm = match param_value(params, "algorithm") {
        Some(algorithm) => DigestAlgorithm::parse(algorithm)?,
        None => DigestAlgorithm::Md5,
    };
    let qop = match param_value(params, "qop") {
        Some(qop) => Some(Qop::parse(qop)?),
        None => None,
    };

    Ok(AuthResponse {
        username: param_value(params, "username"),
        realm: param_value(params, "realm"),
        nonce: param_value(params, "nonce"),
        uri: param_value(params, "uri"),
        response: param_value(params, "response"),
        algorithm,
        cnonce: param_value(params, "cnonce"),
        opaque: param_value(params, "opaque"),
        qop,
        nc: param_value(params, "nc"),
    })
}

/// Parses a `Digest` challenge header.
pub fn auth_digest_challenge_from_msg_auth(auth: &MsgAuth) -> Result<AuthChallenge> {
    if !auth.scheme.eq_ignore_ascii_case(b"Digest") {
        return Err(IptsecError::InvalidAuthHeader(format!(
            "expected Digest challenge, got {}",
            String::from_utf8_lossy(&auth.scheme)
        )));
    }
    auth_digest_challenge_get(&auth.params)
}

/// Parses a `Digest` authorization header.
pub fn auth_digest_response_from_msg_auth(auth: &MsgAuth) -> Result<AuthResponse> {
    if !auth.scheme.eq_ignore_ascii_case(b"Digest") {
        return Err(IptsecError::InvalidAuthHeader(format!(
            "expected Digest credentials, got {}",
            String::from_utf8_lossy(&auth.scheme)
        )));
    }
    auth_digest_response_get(&auth.params)
}

fn hex_digest_with<D>(parts: &[&[u8]]) -> String
where
    D: md5::Digest + Default,
{
    let mut digest = D::default();
    for part in parts {
        md5::Digest::update(&mut digest, part);
    }
    hex::encode(md5::Digest::finalize(digest))
}

fn hex_digest_parts(algorithm: DigestAlgorithm, parts: &[&[u8]]) -> String {
    if algorithm.is_sha256() {
        hex_digest_with::<sha2::Sha256>(parts)
    } else {
        hex_digest_with::<md5::Md5>(parts)
    }
}

/// Computes the base A1 digest `H(username:realm:password)`.
///
/// This is the generalized RFC 7616 form of upstream `auth_digest_a1()`.
pub fn auth_digest_a1(ar: &AuthResponse, secret: impl AsRef<[u8]>) -> Result<String> {
    let username = required(ar.username.as_ref(), "username")?;
    let realm = required(ar.realm.as_ref(), "realm")?;
    Ok(hex_digest_parts(
        ar.algorithm,
        &[
            username.as_bytes(),
            b":",
            realm.as_bytes(),
            b":",
            secret.as_ref(),
        ],
    ))
}

/// Computes the session A1 digest `H(H(username:realm:password):nonce:cnonce)`.
pub fn auth_digest_a1sess(ar: &AuthResponse, ha1: impl AsRef<str>) -> Result<String> {
    let ha1 = canonical_hex_digest(ha1.as_ref(), ar.algorithm, "ha1")?;
    let nonce = required(ar.nonce.as_ref(), "nonce")?;
    let cnonce = required(ar.cnonce.as_ref(), "cnonce")?;
    Ok(hex_digest_parts(
        ar.algorithm,
        &[
            ha1.as_bytes(),
            b":",
            nonce.as_bytes(),
            b":",
            cnonce.as_bytes(),
        ],
    ))
}

/// Computes the digest session key, applying the `-sess` transform when needed.
///
/// This is the Rust counterpart to upstream `auth_digest_sessionkey()`.
pub fn auth_digest_sessionkey(ar: &AuthResponse, secret: impl AsRef<[u8]>) -> Result<String> {
    let ha1 = auth_digest_a1(ar, secret)?;
    if ar.algorithm.is_sess() {
        auth_digest_a1sess(ar, ha1)
    } else {
        Ok(ha1)
    }
}

/// Computes the Digest request-response value.
///
/// `data` is the entity body used by `qop=auth-int`; pass an empty slice when
/// the message has no body or when qop is absent/`auth`.
pub fn auth_digest_response(
    ar: &AuthResponse,
    ha1: impl AsRef<str>,
    method_name: impl AsRef<str>,
    data: impl AsRef<[u8]>,
) -> Result<String> {
    let ha1 = canonical_hex_digest(ha1.as_ref(), ar.algorithm, "ha1")?;
    let nonce = required(ar.nonce.as_ref(), "nonce")?;
    let uri = required(ar.uri.as_ref(), "uri")?;

    let entity_hash;
    let mut a2_parts = vec![method_name.as_ref().as_bytes(), b":", uri.as_bytes()];
    if ar.qop == Some(Qop::AuthInt) {
        entity_hash = hex_digest_parts(ar.algorithm, &[data.as_ref()]);
        a2_parts.push(b":");
        a2_parts.push(entity_hash.as_bytes());
    }
    let ha2 = hex_digest_parts(ar.algorithm, &a2_parts);

    let mut response_parts = vec![ha1.as_bytes(), b":", nonce.as_bytes()];
    if let Some(qop) = ar.qop {
        let nc = required(ar.nc.as_ref(), "nc")?;
        let cnonce = required(ar.cnonce.as_ref(), "cnonce")?;
        response_parts.push(b":");
        response_parts.push(nc.as_bytes());
        response_parts.push(b":");
        response_parts.push(cnonce.as_bytes());
        response_parts.push(b":");
        response_parts.push(qop.as_str().as_bytes());
    }
    response_parts.push(b":");
    response_parts.push(ha2.as_bytes());

    Ok(hex_digest_parts(ar.algorithm, &response_parts))
}

/// Compares digest strings in constant time and ASCII-case-insensitively.
#[must_use]
pub fn digest_eq_constant_time(expected: &str, actual: &str) -> bool {
    constant_time_eq_ignore_ascii_case(expected, actual)
}

/// Verifies a digest response using a plaintext password.
///
/// The comparison itself is constant-time with respect to the digest bytes.
pub fn auth_digest_verify(
    ar: &AuthResponse,
    secret: impl AsRef<[u8]>,
    method_name: impl AsRef<str>,
    data: impl AsRef<[u8]>,
) -> Result<bool> {
    let sessionkey = auth_digest_sessionkey(ar, secret)?;
    auth_digest_verify_with_a1(ar, sessionkey, method_name, data)
}

/// Verifies a digest response using an already computed session key.
pub fn auth_digest_verify_with_a1(
    ar: &AuthResponse,
    sessionkey: impl AsRef<str>,
    method_name: impl AsRef<str>,
    data: impl AsRef<[u8]>,
) -> Result<bool> {
    let expected = auth_digest_response(ar, sessionkey, method_name, data)?;
    let actual = required(ar.response.as_ref(), "response")?;
    Ok(digest_eq_constant_time(&expected, actual))
}

/// Finds the first Digest credential header matching `realm` and, when given,
/// `opaque`.
///
/// This is the safe Rust counterpart to upstream `auth_digest_credentials()`.
pub fn auth_digest_credentials<'a, I>(
    headers: I,
    realm: &str,
    opaque: Option<&str>,
) -> Option<&'a MsgAuth>
where
    I: IntoIterator<Item = &'a MsgAuth>,
{
    headers.into_iter().find(|auth| {
        if !auth.scheme.eq_ignore_ascii_case(b"Digest") {
            return false;
        }
        let realm_matches =
            param_bytes(&auth.params, "realm").is_some_and(|value| value == realm.as_bytes());
        if !realm_matches {
            return false;
        }
        opaque.is_none_or(|opaque| {
            param_bytes(&auth.params, "opaque").is_some_and(|value| value == opaque.as_bytes())
        })
    })
}

/// Unquotes a parameter value using the same backslash rules as upstream.
#[must_use]
pub fn auth_unquote(value: &str) -> String {
    unquote_string(value.as_bytes())
}
