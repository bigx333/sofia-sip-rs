//! Server-side SIP and HTTP authentication module.
//!
//! The module supports Basic and Digest verification, plaintext or HA1
//! password databases, stateless HMAC-protected nonces, expiration and
//! nonce-count replay validation, and 401/407 challenge generation. Replay
//! validation applies to qop responses carrying `cnonce`/`nc`; legacy Digest
//! responses without qop do not have a replay counter in the protocol.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use md5::Digest as _;
use sofia_http::{HttpHeader, HttpMessage};
use sofia_msg::parser_util::MsgParam;
use sofia_msg::MsgAuth;
use sofia_sip::{SipHeaderValue, SipMessage};
use sofia_url::Url;

use crate::basic::auth_basic_decode;
use crate::digest::{
    auth_digest_a1, auth_digest_a1sess, auth_digest_credentials,
    auth_digest_response_from_msg_auth, auth_digest_verify_with_a1, AuthChallenge, AuthResponse,
    DigestAlgorithm, Qop,
};
use crate::error::{IptsecError, Result};
use crate::util::{constant_time_eq_bytes, quote_string, random_bytes};

/// Server authentication scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthScheme {
    /// HTTP/SIP Basic authentication.
    Basic,
    /// RFC 2617/RFC 7616 Digest authentication.
    Digest,
}

impl AuthScheme {
    /// Canonical scheme token.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "Basic",
            Self::Digest => "Digest",
        }
    }
}

/// One password-database entry.
///
/// Digest entries may carry either a plaintext password or a precomputed HA1
/// value. Basic authentication can use only plaintext passwords.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthPasswd {
    /// User name.
    pub user: String,
    /// Realm. An empty realm acts as a wildcard, as in upstream.
    pub realm: String,
    /// Plaintext password.
    pub password: Option<String>,
    /// Precomputed `H(username:realm:password)` digest.
    pub ha1: Option<String>,
    /// Optional identity/free-form data after the fourth database field.
    pub ident: Option<String>,
}

impl std::fmt::Debug for AuthPasswd {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthPasswd")
            .field("user", &self.user)
            .field("realm", &self.realm)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("ha1", &self.ha1.as_ref().map(|_| "<redacted>"))
            .field("ident", &self.ident)
            .finish()
    }
}

#[derive(Clone, Debug)]
struct StoredPasswd {
    passwd: AuthPasswd,
    from_file: bool,
}

/// In-memory user database, optionally backed by an upstream-format passwd file.
///
/// The file format is the format accepted by upstream `auth_module.c`:
/// `user:password:realm[:identity]` for plaintext entries and
/// `user:realm:ha1` for htdigest-style entries whose third field is a hex digest.
#[derive(Clone, Debug, Default)]
pub struct AuthPasswdStore {
    entries: Vec<StoredPasswd>,
    path: Option<PathBuf>,
    file_stamp: Option<(SystemTime, u64)>,
}

impl AuthPasswdStore {
    /// Creates an empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an in-memory store from plaintext `(user, realm, password)` tuples.
    #[must_use]
    pub fn from_users<I, U, R, P>(users: I) -> Self
    where
        I: IntoIterator<Item = (U, R, P)>,
        U: Into<String>,
        R: Into<String>,
        P: Into<String>,
    {
        let mut store = Self::new();
        for (user, realm, password) in users {
            store.add_user(user, realm, password);
        }
        store
    }

    /// Loads an upstream-format passwd/htdigest file.
    pub fn load_htpasswd(path: impl AsRef<Path>) -> Result<Self> {
        let mut store = Self {
            entries: Vec::new(),
            path: Some(path.as_ref().to_path_buf()),
            file_stamp: None,
        };
        store.reload()?;
        Ok(store)
    }

    /// Adds or replaces a plaintext-password entry.
    pub fn add_user(
        &mut self,
        user: impl Into<String>,
        realm: impl Into<String>,
        password: impl Into<String>,
    ) {
        self.add_entry(AuthPasswd {
            user: user.into(),
            realm: realm.into(),
            password: Some(password.into()),
            ha1: None,
            ident: None,
        });
    }

    /// Adds or replaces a precomputed HA1 entry.
    pub fn add_ha1(
        &mut self,
        user: impl Into<String>,
        realm: impl Into<String>,
        ha1: impl Into<String>,
    ) {
        self.add_entry(AuthPasswd {
            user: user.into(),
            realm: realm.into(),
            password: None,
            ha1: Some(ha1.into()),
            ident: None,
        });
    }

    /// Adds or replaces a complete manually managed password entry.
    ///
    /// File-backed entries with the same key still take precedence while the
    /// backing file contains them, matching upstream's local-file override.
    pub fn add_passwd(&mut self, passwd: AuthPasswd) {
        self.add_entry(passwd);
    }

    fn add_entry(&mut self, passwd: AuthPasswd) {
        if let Some(existing) = self.entries.iter_mut().find(|existing| {
            !existing.from_file
                && existing.passwd.user == passwd.user
                && existing.passwd.realm == passwd.realm
        }) {
            *existing = StoredPasswd {
                passwd,
                from_file: false,
            };
        } else {
            self.entries.push(StoredPasswd {
                passwd,
                from_file: false,
            });
        }
    }

    /// Returns the number of stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over stored entries.
    pub fn iter(&self) -> impl Iterator<Item = &AuthPasswd> {
        self.entries.iter().map(|entry| &entry.passwd)
    }

    /// Finds a user.
    ///
    /// Exact realm matches win over wildcard entries with an empty realm, and
    /// file-backed entries win over manually added entries with the same key.
    /// This mirrors upstream's passwd-file override behavior.
    #[must_use]
    pub fn get(&self, user: &str, realm: &str) -> Option<&AuthPasswd> {
        let matches_user = |entry: &&StoredPasswd| entry.passwd.user == user;
        let exact = self
            .entries
            .iter()
            .filter(matches_user)
            .filter(|entry| entry.passwd.realm == realm)
            .max_by_key(|entry| entry.from_file);
        if exact.is_some() {
            return exact.map(|entry| &entry.passwd);
        }
        self.entries
            .iter()
            .filter(matches_user)
            .filter(|entry| entry.passwd.realm.is_empty())
            .max_by_key(|entry| entry.from_file)
            .map(|entry| &entry.passwd)
    }

    fn parse_line(line: &str) -> Option<AuthPasswd> {
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let fields = line.split(':').collect::<Vec<_>>();
        if fields.len() < 2 || fields[0].is_empty() || fields[1].is_empty() {
            return None;
        }
        let ident = fields
            .get(3)
            .map(|_| fields[3..].join(":"))
            .filter(|ident| !ident.is_empty());
        if fields.len() >= 3
            && matches!(fields[2].len(), 32 | 64)
            && fields[2].bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            Some(AuthPasswd {
                user: fields[0].to_owned(),
                realm: fields[1].to_owned(),
                password: None,
                ha1: Some(fields[2].to_owned()),
                ident,
            })
        } else {
            Some(AuthPasswd {
                user: fields[0].to_owned(),
                realm: fields.get(2).copied().unwrap_or_default().to_owned(),
                password: Some(fields[1].to_owned()),
                ha1: None,
                ident,
            })
        }
    }

    /// Reloads the backing file and replaces only file-backed entries.
    pub fn reload(&mut self) -> Result<bool> {
        let Some(path) = self.path.clone() else {
            return Ok(false);
        };
        let metadata =
            std::fs::metadata(&path).map_err(|source| IptsecError::PasswordDatabaseIo {
                path: path.display().to_string(),
                source,
            })?;
        let data =
            std::fs::read_to_string(&path).map_err(|source| IptsecError::PasswordDatabaseIo {
                path: path.display().to_string(),
                source,
            })?;

        self.entries.retain(|entry| !entry.from_file);
        for line in data.lines() {
            if let Some(passwd) = Self::parse_line(line) {
                self.entries.push(StoredPasswd {
                    passwd,
                    from_file: true,
                });
            }
        }
        self.file_stamp = Some((metadata.modified().unwrap_or(UNIX_EPOCH), metadata.len()));
        Ok(true)
    }

    /// Reloads the backing file when its modification time or size changed.
    ///
    /// Removing the backing file revokes its file-backed entries while keeping
    /// manually added entries. If the file reappears, it is loaded again.
    pub fn reload_if_needed(&mut self) -> Result<bool> {
        let Some(path) = self.path.clone() else {
            return Ok(false);
        };
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let had_file_entries = self.entries.iter().any(|entry| entry.from_file);
                self.entries.retain(|entry| !entry.from_file);
                self.file_stamp = None;
                return Ok(had_file_entries);
            }
            Err(_) => return Ok(false),
        };
        let stamp = (metadata.modified().unwrap_or(UNIX_EPOCH), metadata.len());
        if self.file_stamp == Some(stamp) {
            return Ok(false);
        }
        self.reload()
    }
}

/// Result of a server-side authentication operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthStatus {
    /// Zero on success; otherwise the SIP/HTTP status code to return.
    pub status: u16,
    /// Reason phrase associated with `status`.
    pub phrase: String,
    /// Authenticated username on success.
    pub user: Option<String>,
    /// Challenge value for `WWW-Authenticate` or `Proxy-Authenticate`.
    pub challenge: Option<MsgAuth>,
    /// Parameters for `Authentication-Info` or `Proxy-Authentication-Info`.
    pub authentication_info: Option<Vec<MsgParam>>,
    /// Whether the failure used a stale nonce.
    pub stale: bool,
    /// nonce issue time in seconds since the Unix epoch.
    pub nonce_issued: Option<u64>,
    /// Whether the validated nonce was issued as a `nextnonce`.
    pub nextnonce: bool,
    /// Whether the successful user was the anonymous user.
    pub anonymous: bool,
    /// Credential header that matched, when one was present.
    pub matched: Option<MsgAuth>,
    /// Optional identity/free-form data associated with the password entry.
    pub ident: Option<String>,
}

impl AuthStatus {
    fn success(user: String, anonymous: bool, matched: Option<MsgAuth>) -> Self {
        Self {
            status: 0,
            phrase: String::new(),
            user: Some(user),
            challenge: None,
            authentication_info: None,
            stale: false,
            nonce_issued: None,
            nextnonce: false,
            anonymous,
            matched,
            ident: None,
        }
    }

    fn failure(status: u16, phrase: impl Into<String>) -> Self {
        Self {
            status,
            phrase: phrase.into(),
            user: None,
            challenge: None,
            authentication_info: None,
            stale: false,
            nonce_issued: None,
            nextnonce: false,
            anonymous: false,
            matched: None,
            ident: None,
        }
    }

    /// Returns true when authentication succeeded.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.status == 0
    }
}

#[derive(Clone, Debug)]
struct NonceValidation {
    issued: u64,
    nextnonce: bool,
    stale: bool,
    replay_insert: Option<((String, String), ReplayUse)>,
}

/// Server/proxy authentication module.
///
/// The module is deliberately not `Clone`: cloning the nonce counter or replay
/// cache would split anti-replay state across independent copies. Share one
/// module behind synchronization instead when it is used by multiple workers.
pub struct AuthModule {
    scheme: AuthScheme,
    realm: String,
    opaque: Option<String>,
    algorithm: DigestAlgorithm,
    qop_options: Vec<Qop>,
    store: AuthPasswdStore,
    expires_secs: u64,
    next_expires_secs: u64,
    max_ncount: Option<u32>,
    forbidden: bool,
    anonymous: bool,
    send_nextnonce: bool,
    nextnonce_explicit: bool,
    master_key: [u8; 16],
    nonce_counter: u32,
    replay_counts: HashMap<(String, String), ReplayUse>,
}

impl std::fmt::Debug for AuthModule {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthModule")
            .field("scheme", &self.scheme)
            .field("realm", &self.realm)
            .field("opaque", &self.opaque)
            .field("algorithm", &self.algorithm)
            .field("qop_options", &self.qop_options)
            .field("store", &self.store)
            .field("expires_secs", &self.expires_secs)
            .field("next_expires_secs", &self.next_expires_secs)
            .field("max_ncount", &self.max_ncount)
            .field("forbidden", &self.forbidden)
            .field("anonymous", &self.anonymous)
            .field("send_nextnonce", &self.send_nextnonce)
            .field("master_key", &"<redacted>")
            .field("nonce_counter", &self.nonce_counter)
            .field("replay_counts", &self.replay_counts)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReplayUse {
    highest_nc: u32,
    valid_until: u64,
}

fn unix_time_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn md5_parts(parts: &[&[u8]]) -> [u8; 16] {
    let mut digest = md5::Md5::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().into()
}

fn derive_master_key(secret: &str) -> [u8; 16] {
    md5_parts(&[secret.as_bytes(), b"70P 53KR37"])
}

fn hmac_md5(key: &[u8; 16], data: &[u8]) -> [u8; 16] {
    use hmac::{Hmac, Mac};

    type HmacMd5 = Hmac<md5::Md5>;

    let mut mac = HmacMd5::new_from_slice(key).expect("HMAC-MD5 accepts keys of any size");
    mac.update(data);
    let output = mac.finalize().into_bytes();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&output);
    tag
}

impl AuthModule {
    /// Creates a Digest authentication module with MD5 and one-hour nonces.
    #[must_use]
    pub fn digest(realm: impl Into<String>) -> Self {
        Self::new(AuthScheme::Digest, realm, AuthPasswdStore::new())
    }

    /// Creates a Basic authentication module.
    #[must_use]
    pub fn basic(realm: impl Into<String>) -> Self {
        Self::new(AuthScheme::Basic, realm, AuthPasswdStore::new())
    }

    /// Creates a module with an explicit scheme and password store.
    #[must_use]
    pub fn new(scheme: AuthScheme, realm: impl Into<String>, store: AuthPasswdStore) -> Self {
        Self {
            scheme,
            realm: realm.into(),
            opaque: None,
            algorithm: DigestAlgorithm::Md5,
            qop_options: Vec::new(),
            store,
            expires_secs: 60 * 60,
            next_expires_secs: 5 * 60,
            max_ncount: None,
            forbidden: false,
            anonymous: false,
            send_nextnonce: true,
            nextnonce_explicit: false,
            // Upstream's fixed default key ("fish") would let anyone forge
            // its stateless nonces. Use a random per-module key unless a
            // deployment explicitly configures a shared key.
            master_key: random_bytes::<16>(),
            nonce_counter: 0,
            replay_counts: HashMap::new(),
        }
    }

    /// Uses an upstream-format passwd/htdigest file.
    pub fn with_htpasswd(mut self, path: impl AsRef<Path>) -> Result<Self> {
        self.store = AuthPasswdStore::load_htpasswd(path)?;
        Ok(self)
    }

    /// Replaces the password store.
    #[must_use]
    pub fn with_store(mut self, store: AuthPasswdStore) -> Self {
        self.store = store;
        self
    }

    /// Adds a plaintext user to the in-memory store.
    #[must_use]
    pub fn with_user(
        mut self,
        user: impl Into<String>,
        realm: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.store.add_user(user, realm, password);
        self
    }

    /// Sets the opaque value required in Digest credentials.
    #[must_use]
    pub fn with_opaque(mut self, opaque: impl Into<String>) -> Self {
        self.opaque = Some(opaque.into());
        self
    }

    /// Sets the Digest algorithm offered in challenges and required in responses.
    #[must_use]
    pub fn with_algorithm(mut self, algorithm: DigestAlgorithm) -> Self {
        self.algorithm = algorithm;
        if !self.nextnonce_explicit {
            self.send_nextnonce = algorithm == DigestAlgorithm::Md5;
        }
        self
    }

    /// Sets one offered qop. Call repeatedly or use [`Self::with_qop_options`].
    #[must_use]
    pub fn with_qop(mut self, qop: Qop) -> Self {
        if !self.qop_options.contains(&qop) {
            self.qop_options.push(qop);
        }
        self
    }

    /// Sets all offered qop values.
    #[must_use]
    pub fn with_qop_options(mut self, options: impl Into<Vec<Qop>>) -> Self {
        let mut deduplicated = Vec::new();
        for qop in options.into() {
            if !deduplicated.contains(&qop) {
                deduplicated.push(qop);
            }
        }
        self.qop_options = deduplicated;
        self
    }

    /// Sets nonce lifetime in seconds.
    #[must_use]
    pub fn with_expires(mut self, seconds: u64) -> Self {
        self.expires_secs = seconds;
        self
    }

    /// Sets nextnonce lifetime in seconds.
    #[must_use]
    pub fn with_next_expires(mut self, seconds: u64) -> Self {
        self.next_expires_secs = seconds;
        self
    }

    /// Sets the maximum accepted nonce count.
    #[must_use]
    pub fn with_max_ncount(mut self, max_ncount: u32) -> Self {
        self.max_ncount = Some(max_ncount);
        self
    }

    /// Returns 403 rather than a fresh challenge for a bad digest response.
    #[must_use]
    pub fn with_forbidden(mut self, forbidden: bool) -> Self {
        self.forbidden = forbidden;
        self
    }

    /// Allows the `anonymous` user with an empty password.
    #[must_use]
    pub fn with_anonymous(mut self, anonymous: bool) -> Self {
        self.anonymous = anonymous;
        self
    }

    /// Controls whether successful MD5 authentication includes nextnonce info.
    #[must_use]
    pub fn with_nextnonce(mut self, enabled: bool) -> Self {
        self.send_nextnonce = enabled;
        self.nextnonce_explicit = true;
        self
    }

    /// Sets the private nonce-signing secret.
    ///
    /// Use a high-entropy secret when sharing one key across a cluster. The
    /// default constructor already generates a random per-module key.
    #[must_use]
    pub fn with_master_key(mut self, secret: &str) -> Self {
        self.master_key = derive_master_key(secret);
        self
    }

    /// Returns the configured realm.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// Returns the authentication scheme.
    #[must_use]
    pub fn scheme(&self) -> AuthScheme {
        self.scheme
    }

    /// Returns the password store.
    #[must_use]
    pub fn password_store(&self) -> &AuthPasswdStore {
        &self.store
    }

    /// Returns a mutable password store.
    pub fn password_store_mut(&mut self) -> &mut AuthPasswdStore {
        &mut self.store
    }

    /// Generates a stateless nonce at `now` for tests or deterministic deployment.
    pub fn generate_nonce_at(&mut self, nextnonce: bool, now: u64) -> String {
        self.nonce_counter = self.nonce_counter.wrapping_add(3_730_029_547);
        // Nonces are private to this implementation rather than a C ABI
        // structure: u64 issue time, u32 counter, one-byte flags, and a full
        // 128-bit HMAC-MD5 tag. Keeping the whole tag avoids upstream's
        // unnecessarily weak 48-bit truncation.
        let mut payload = [0u8; 29];
        payload[..8].copy_from_slice(&now.to_be_bytes());
        payload[8..12].copy_from_slice(&self.nonce_counter.to_be_bytes());
        payload[12] = u8::from(nextnonce);
        let hmac = hmac_md5(&self.master_key, &payload[..13]);
        payload[13..29].copy_from_slice(&hmac);
        sofia_ipt::base64::encode(&payload)
    }

    fn validate_nonce(
        &mut self,
        response: &AuthResponse,
        now: u64,
    ) -> std::result::Result<NonceValidation, ()> {
        let Some(nonce) = &response.nonce else {
            return Err(());
        };
        let decoded = sofia_ipt::base64::decode(nonce.as_bytes());
        if decoded.len() != 29 {
            return Err(());
        }
        let hmac = hmac_md5(&self.master_key, &decoded[..13]);
        if !constant_time_eq_bytes(&decoded[13..29], &hmac) {
            return Err(());
        }

        let issued = u64::from_be_bytes([
            decoded[0], decoded[1], decoded[2], decoded[3], decoded[4], decoded[5], decoded[6],
            decoded[7],
        ]);
        let nextnonce = decoded[12] != 0;
        let expires = if nextnonce {
            self.next_expires_secs
        } else {
            self.expires_secs
        };
        let valid_until = if expires == 0 {
            u64::MAX
        } else {
            issued.saturating_add(expires)
        };
        let mut stale = issued > now || (expires != 0 && valid_until < now);
        self.replay_counts
            .retain(|_, usage| usage.valid_until >= now);

        let mut replay_insert = None;
        if response.qop.is_some() {
            if let (Some(nc), Some(cnonce)) = (&response.nc, &response.cnonce) {
                if let Ok(nc_value) = u32::from_str_radix(nc, 16) {
                    if self
                        .max_ncount
                        .is_some_and(|max| nc_value == 0 || nc_value > max)
                    {
                        stale = true;
                    }
                    let key = (nonce.clone(), cnonce.clone());
                    if self
                        .replay_counts
                        .get(&key)
                        .is_some_and(|usage| nc_value <= usage.highest_nc)
                    {
                        stale = true;
                    } else {
                        replay_insert = Some((
                            key,
                            ReplayUse {
                                highest_nc: nc_value,
                                valid_until,
                            },
                        ));
                    }
                }
            }
        }

        Ok(NonceValidation {
            issued,
            nextnonce,
            stale,
            replay_insert,
        })
    }

    fn challenge_value(&mut self, stale: bool, now: u64) -> MsgAuth {
        match self.scheme {
            AuthScheme::Basic => MsgAuth::new(
                b"Basic".to_vec(),
                vec![format!("realm={}", quote_string(&self.realm))
                    .into_bytes()
                    .into()],
            ),
            AuthScheme::Digest => {
                let nonce = self.generate_nonce_at(false, now);
                AuthChallenge {
                    realm: Some(self.realm.clone()),
                    domain: None,
                    nonce: Some(nonce),
                    opaque: self.opaque.clone(),
                    algorithm: self.algorithm,
                    qop: self.qop_options.first().copied(),
                    qop_options: self.qop_options.clone(),
                    stale,
                }
                .to_msg_auth()
            }
        }
    }

    /// Generates a 401/407 challenge using the current time.
    pub fn challenge(&mut self, proxy: bool) -> AuthStatus {
        self.challenge_at(proxy, unix_time_now(), false)
    }

    /// Generates a 401/407 challenge at an explicit Unix timestamp.
    pub fn challenge_at(&mut self, proxy: bool, now: u64, stale: bool) -> AuthStatus {
        let (status, phrase) = if proxy {
            (407, "Proxy Authentication Required")
        } else {
            (401, "Unauthorized")
        };
        let mut result = AuthStatus::failure(status, phrase);
        result.stale = stale;
        result.challenge = Some(self.challenge_value(stale, now));
        result
    }

    fn password_for(&mut self, user: &str, realm: &str) -> Option<AuthPasswd> {
        let _ = self.store.reload_if_needed();
        if self.anonymous && user == "anonymous" {
            return Some(AuthPasswd {
                user: user.to_owned(),
                realm: realm.to_owned(),
                password: Some(String::new()),
                ha1: None,
                ident: None,
            });
        }
        self.store.get(user, realm).cloned()
    }

    fn check_basic(&mut self, credentials: &[&MsgAuth], proxy: bool, now: u64) -> AuthStatus {
        let realm = self.realm.clone();
        for auth in credentials
            .iter()
            .copied()
            .filter(|auth| auth.scheme.eq_ignore_ascii_case(b"Basic"))
        {
            let Ok((user, password)) = auth_basic_decode(auth) else {
                continue;
            };
            let Some(passwd) = self.password_for(&user, &realm) else {
                continue;
            };
            let Some(expected) = passwd.password else {
                continue;
            };
            if constant_time_eq_bytes(password.as_bytes(), expected.as_bytes()) {
                let anonymous = self.anonymous && passwd.user == "anonymous";
                let mut status = AuthStatus::success(passwd.user, anonymous, Some(auth.clone()));
                status.ident = passwd.ident.clone();
                return status;
            }
        }
        self.challenge_at(proxy, now, false)
    }

    fn bad_request(phrase: impl Into<String>) -> AuthStatus {
        AuthStatus::failure(400, phrase)
    }

    fn valid_nc(response: &AuthResponse) -> bool {
        response.nc.as_ref().is_some_and(|nc| {
            nc.len() == 8
                && nc.bytes().all(|byte| byte.is_ascii_hexdigit())
                && u32::from_str_radix(nc, 16).is_ok_and(|value| value > 0)
        })
    }

    fn digest_uri_matches(response_uri: &str, request_url: &Url) -> bool {
        if response_uri == request_url.to_string() {
            return true;
        }
        // The typed URL representation canonicalizes harmless percent escapes
        // (for example `%69` to `i`). Compare the credential URI through the
        // same representation so clients that signed the exact wire target are
        // not rejected merely because the server parser canonicalized it.
        Url::parse(response_uri).is_ok_and(|candidate| candidate.eq(request_url))
    }

    fn check_digest(
        &mut self,
        credentials: &[&MsgAuth],
        proxy: bool,
        method: &str,
        request_url: &Url,
        body: &[u8],
        now: u64,
    ) -> AuthStatus {
        let Some(auth) = auth_digest_credentials(
            credentials.iter().copied(),
            &self.realm,
            self.opaque.as_deref(),
        ) else {
            return self.challenge_at(proxy, now, false);
        };
        let matched = auth.clone();
        let response = match auth_digest_response_from_msg_auth(auth) {
            Ok(response) => response,
            Err(_) => return Self::bad_request("Authorization has invalid parameters"),
        };

        if response.username.is_none() {
            return Self::bad_request("Authorization missing username");
        }
        if response.nonce.is_none() {
            return Self::bad_request("Authorization missing nonce");
        }
        if response.uri.is_none() {
            return Self::bad_request("Authorization missing URI");
        }
        // RFC 2617 requires the digest URI to be the same URI as the
        // request target. Without this check, a credential minted for one
        // resource could be replayed against another with the same method.
        if response
            .uri
            .as_deref()
            .is_none_or(|uri| !Self::digest_uri_matches(uri, request_url))
        {
            return Self::bad_request("Authorization URI does not match request URI");
        }
        if response.response.is_none() {
            return Self::bad_request("Authorization missing response");
        }
        if response.algorithm != self.algorithm {
            return Self::bad_request("Authorization has invalid algorithm");
        }
        if let Some(qop) = response.qop {
            if response.cnonce.is_none() || response.nc.is_none() || !Self::valid_nc(&response) {
                return Self::bad_request("Authorization has invalid qop");
            }
            // RFC 2617/7616 require the client to select one of the qop
            // options offered by the server. Enforcing that choice prevents
            // a silent downgrade from auth-int to auth.
            if !self.qop_options.contains(&qop) {
                return Self::bad_request("Authorization has invalid qop");
            }
        } else if !self.qop_options.is_empty() {
            // A server that offers qop has opted out of legacy RFC 2069
            // operation. Otherwise a client could bypass auth-int entity
            // protection and nonce-count replay validation by omitting qop.
            return Self::bad_request("Authorization has invalid qop");
        }
        if response.response.as_deref().is_some_and(|value| {
            value.len() != response.algorithm.hex_len()
                || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) {
            return Self::bad_request("Authorization has invalid response");
        }

        let validation = match self.validate_nonce(&response, now) {
            Ok(validation) => validation,
            Err(()) => return self.challenge_at(proxy, now, false),
        };
        if validation.stale {
            return self.challenge_at(proxy, now, true);
        }

        let username = response.username.clone().unwrap_or_default();
        let realm = response.realm.clone().unwrap_or_else(|| self.realm.clone());
        let passwd = self.password_for(&username, &realm);

        // Like upstream, calculate a dummy digest for an unknown user. This
        // keeps unknown-user and wrong-password failures on the same path and
        // avoids making account existence obvious from verification timing.
        let base_ha1 = if let Some(passwd) = &passwd {
            if let Some(ha1) = passwd.ha1.clone() {
                ha1
            } else if let Some(password) = passwd.password.clone() {
                match auth_digest_a1(&response, password) {
                    Ok(ha1) => ha1,
                    Err(_) => return self.challenge_at(proxy, now, false),
                }
            } else {
                return self.challenge_at(proxy, now, false);
            }
        } else {
            match auth_digest_a1(&response, "xyzzy") {
                Ok(ha1) => ha1,
                Err(_) => return self.challenge_at(proxy, now, false),
            }
        };
        let sessionkey = if response.algorithm.is_sess() {
            match auth_digest_a1sess(&response, base_ha1) {
                Ok(sessionkey) => sessionkey,
                Err(_) => return self.challenge_at(proxy, now, false),
            }
        } else {
            base_ha1
        };

        let verified =
            auth_digest_verify_with_a1(&response, sessionkey, method, body).unwrap_or(false);
        let Some(passwd) = passwd.filter(|_| verified) else {
            if self.forbidden {
                return AuthStatus::failure(403, "Forbidden");
            }
            return self.challenge_at(proxy, now, false);
        };

        if let Some((key, nc)) = validation.replay_insert {
            self.replay_counts.insert(key, nc);
        }

        let anonymous = self.anonymous && passwd.user == "anonymous";
        let mut status = AuthStatus::success(passwd.user, anonymous, Some(matched));
        status.ident = passwd.ident.clone();
        status.nonce_issued = Some(validation.issued);
        status.nextnonce = validation.nextnonce;
        if self.scheme == AuthScheme::Digest && self.send_nextnonce {
            let nextnonce = self.generate_nonce_at(true, now);
            status.authentication_info =
                Some(vec![format!("nextnonce={}", quote_string(&nextnonce))
                    .into_bytes()
                    .into()]);
        }
        status
    }

    /// Verifies a SIP request using the current time.
    pub fn check_sip(&mut self, message: &SipMessage, proxy: bool) -> AuthStatus {
        self.check_sip_at(message, proxy, unix_time_now())
    }

    /// Verifies a SIP request at an explicit Unix timestamp.
    pub fn check_sip_at(&mut self, message: &SipMessage, proxy: bool, now: u64) -> AuthStatus {
        let Some(request) = message.request_line() else {
            return Self::bad_request("Bad Request");
        };
        let method = request.method.as_str();
        let credentials = message
            .headers
            .iter()
            .filter_map(|header| match (&header.value, proxy) {
                (SipHeaderValue::Authorization(auth), false) => Some(auth),
                (SipHeaderValue::ProxyAuthorization(auth), true) => Some(auth),
                _ => None,
            })
            .collect::<Vec<_>>();
        match self.scheme {
            AuthScheme::Basic => self.check_basic(&credentials, proxy, now),
            AuthScheme::Digest => self.check_digest(
                &credentials,
                proxy,
                method,
                &request.uri,
                &message.body,
                now,
            ),
        }
    }

    /// Verifies an HTTP request using the current time.
    pub fn check_http(&mut self, message: &HttpMessage, proxy: bool) -> AuthStatus {
        self.check_http_at(message, proxy, unix_time_now())
    }

    /// Verifies an HTTP request at an explicit Unix timestamp.
    pub fn check_http_at(&mut self, message: &HttpMessage, proxy: bool, now: u64) -> AuthStatus {
        let Some(request) = message.start_line.request() else {
            return Self::bad_request("Bad Request");
        };
        let method = request.method.as_str();
        let credentials = message
            .headers
            .iter()
            .filter_map(|header| match (header, proxy) {
                (HttpHeader::Authorization(auth), false) => Some(auth),
                (HttpHeader::ProxyAuthorization(auth), true) => Some(auth),
                _ => None,
            })
            .collect::<Vec<_>>();
        match self.scheme {
            AuthScheme::Basic => self.check_basic(&credentials, proxy, now),
            AuthScheme::Digest => self.check_digest(
                &credentials,
                proxy,
                method,
                &request.url,
                &message.body,
                now,
            ),
        }
    }
}

/// Generates a 401/407 challenge using an [`AuthModule`].
pub fn auth_mod_challenge(module: &mut AuthModule, proxy: bool) -> AuthStatus {
    module.challenge(proxy)
}

/// Generates a 401/407 challenge at an explicit Unix timestamp.
pub fn auth_mod_challenge_at(module: &mut AuthModule, proxy: bool, now: u64) -> AuthStatus {
    module.challenge_at(proxy, now, false)
}

/// Verifies a SIP request using an [`AuthModule`].
pub fn auth_mod_check_sip(
    module: &mut AuthModule,
    message: &SipMessage,
    proxy: bool,
) -> AuthStatus {
    module.check_sip(message, proxy)
}

/// Verifies a SIP request at an explicit Unix timestamp.
pub fn auth_mod_check_sip_at(
    module: &mut AuthModule,
    message: &SipMessage,
    proxy: bool,
    now: u64,
) -> AuthStatus {
    module.check_sip_at(message, proxy, now)
}

/// Verifies an HTTP request using an [`AuthModule`].
pub fn auth_mod_check_http(
    module: &mut AuthModule,
    message: &HttpMessage,
    proxy: bool,
) -> AuthStatus {
    module.check_http(message, proxy)
}

/// Verifies an HTTP request at an explicit Unix timestamp.
pub fn auth_mod_check_http_at(
    module: &mut AuthModule,
    message: &HttpMessage,
    proxy: bool,
    now: u64,
) -> AuthStatus {
    module.check_http_at(message, proxy, now)
}
