//! Client-side SIP and HTTP authentication.
//!
//! The authenticator tracks independent server (`Authorization`) and proxy
//! (`Proxy-Authorization`) challenges, keeps per-nonce counts, and generates
//! new client nonces whenever a Digest nonce changes or is marked stale.

use sofia_http::{HttpHeader, HttpMessage};
use sofia_msg::parser_util::MsgParam;
use sofia_msg::MsgAuth;
use sofia_sip::{SipHeader, SipHeaderValue, SipMessage};

use crate::basic::auth_basic_credentials;
use crate::digest::{
    auth_digest_challenge_from_msg_auth, auth_digest_response, auth_digest_sessionkey,
    AuthChallenge,
};
use crate::error::{IptsecError, Result};
use crate::util::{param_value, random_bytes, unquote_bytes};

/// Whether a challenge came from a server or a proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthTarget {
    /// `WWW-Authenticate` / `Authorization` (401).
    Server,
    /// `Proxy-Authenticate` / `Proxy-Authorization` (407).
    Proxy,
}

impl AuthTarget {
    fn from_proxy(proxy: bool) -> Self {
        if proxy {
            Self::Proxy
        } else {
            Self::Server
        }
    }
}

/// User credentials for one authentication scheme and realm.
///
/// `realm` may be written with or without quoted-string quoting; matching
/// normalizes both forms. Realm matching is exact so credentials for one
/// protection space are never replayed into another.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthCredentials {
    /// Authentication scheme, normally `Digest` or `Basic`.
    pub scheme: String,
    /// Protection realm.
    pub realm: String,
    /// User name.
    pub user: String,
    /// Password or shared secret.
    pub pass: String,
}

impl std::fmt::Debug for AuthCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthCredentials")
            .field("scheme", &self.scheme)
            .field("realm", &self.realm)
            .field("user", &self.user)
            .field("pass", &"<redacted>")
            .finish()
    }
}

impl AuthCredentials {
    /// Creates a credential tuple.
    #[must_use]
    pub fn new(
        scheme: impl Into<String>,
        realm: impl Into<String>,
        user: impl Into<String>,
        pass: impl Into<String>,
    ) -> Self {
        Self {
            scheme: scheme.into(),
            realm: realm.into(),
            user: user.into(),
            pass: pass.into(),
        }
    }
}

#[derive(Clone, Debug)]
struct ClientEntry {
    target: AuthTarget,
    scheme: String,
    realm: String,
    digest: Option<AuthChallenge>,
    cnonce: Option<String>,
    nonce_count: u32,
    /// Whether this server challenge was present in the latest response that
    /// carried server challenges. Proxy entries are cumulative, so this flag
    /// is meaningful only for `AuthTarget::Server`.
    in_latest_server_response: bool,
    /// Whether the challenge uses a Digest algorithm/qop this client cannot
    /// answer. Retaining the entry prevents partial retries when the realm is
    /// required rather than merely one server-side alternative.
    unsupported: bool,
}

impl ClientEntry {
    fn has_same_identity(&self, target: AuthTarget, scheme: &str, realm: &str) -> bool {
        self.target == target && self.scheme.eq_ignore_ascii_case(scheme) && self.realm == realm
    }
}

/// Client-side authenticator.
///
/// Add credentials with [`AuthClient::add_credentials`], feed challenges with
/// [`AuthClient::add_challenge`] or the message-level helpers, and then call
/// [`AuthClient::authenticate_sip`] or [`AuthClient::authenticate_http`] on
/// the request being retried.
#[derive(Clone, Debug, Default)]
pub struct AuthClient {
    entries: Vec<ClientEntry>,
    credentials: Vec<AuthCredentials>,
}

fn normalized(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes.first() == Some(&b'"') && bytes.last() == Some(&b'"') {
        unquote_bytes(bytes)
    } else {
        bytes.to_vec()
    }
}

impl AuthClient {
    /// Creates an empty authenticator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an authenticator with initial credentials.
    #[must_use]
    pub fn with_credentials(credentials: AuthCredentials) -> Self {
        let mut client = Self::new();
        client.add_credentials(credentials);
        client
    }

    /// Adds or replaces credentials and returns how many known challenges they match.
    pub fn add_credentials(&mut self, credentials: AuthCredentials) -> usize {
        if let Some(existing) = self.credentials.iter_mut().find(|existing| {
            existing.scheme.eq_ignore_ascii_case(&credentials.scheme)
                && normalized(&existing.realm) == normalized(&credentials.realm)
        }) {
            *existing = credentials;
        } else {
            self.credentials.push(credentials);
        }

        self.entries
            .iter()
            .filter(|entry| self.credentials_for(&entry.scheme, &entry.realm).is_some())
            .count()
    }

    /// Removes matching credentials. Empty scheme/realm strings are wildcards.
    pub fn clear_credentials(&mut self, scheme: &str, realm: &str) -> usize {
        let before = self.credentials.len();
        self.credentials.retain(|credentials| {
            let scheme_matches =
                scheme.is_empty() || credentials.scheme.eq_ignore_ascii_case(scheme);
            let realm_matches =
                realm.is_empty() || normalized(&credentials.realm) == normalized(realm);
            !(scheme_matches && realm_matches)
        });
        before - self.credentials.len()
    }

    /// Returns true when the stored challenges can be answered.
    ///
    /// Server (`401`/WWW-Authenticate) realms are alternatives: credentials
    /// for one offered protection space are enough. Proxy (`407`) realms are
    /// treated as cumulative because they can belong to distinct proxies in
    /// the path, so every offered proxy protection space needs credentials
    /// for at least one challenged scheme.
    #[must_use]
    pub fn has_authorization(&self) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        let has_server_challenges = self
            .entries
            .iter()
            .any(|entry| entry.target == AuthTarget::Server && entry.in_latest_server_response);
        let server_ok = !has_server_challenges
            || self.entries.iter().any(|entry| {
                entry.target == AuthTarget::Server
                    && entry.in_latest_server_response
                    && self.realm_has_credentials(entry.target, &entry.realm)
            });
        let proxy_ok = self
            .entries
            .iter()
            .filter(|entry| entry.target == AuthTarget::Proxy)
            .all(|entry| self.realm_has_credentials(entry.target, &entry.realm));
        server_ok && proxy_ok
    }

    fn realm_has_credentials(&self, target: AuthTarget, realm: &str) -> bool {
        self.entries.iter().any(|entry| {
            entry.target == target
                && (target != AuthTarget::Server || entry.in_latest_server_response)
                && entry.realm == realm
                && !entry.unsupported
                && self.credentials_for(&entry.scheme, &entry.realm).is_some()
        })
    }

    fn credentials_for(&self, scheme: &str, realm: &str) -> Option<&AuthCredentials> {
        self.credentials.iter().rev().find(|credentials| {
            credentials.scheme.eq_ignore_ascii_case(scheme)
                && normalized(&credentials.realm) == normalized(realm)
        })
    }

    /// Adds or updates one `WWW-Authenticate` or `Proxy-Authenticate` value.
    ///
    /// `proxy` selects the 407/proxy credential namespace. The return value is
    /// true when the challenge is new or credentials must be re-sent because
    /// it is stale. A fresh nonce without `stale=true` is still stored and
    /// resets the nonce count internally, but returns false like upstream.
    /// Unknown schemes are ignored and return false.
    ///
    /// Direct calls are cumulative. Prefer [`AuthClient::add_sip_challenges`]
    /// or [`AuthClient::add_http_challenges`] when processing complete responses
    /// so server challenges absent from the latest response stop being used.
    pub fn add_challenge(&mut self, challenge: &MsgAuth, proxy: bool) -> Result<bool> {
        let target = AuthTarget::from_proxy(proxy);
        let (scheme, realm, digest) = if challenge.scheme.eq_ignore_ascii_case(b"Digest") {
            let digest = auth_digest_challenge_from_msg_auth(challenge)?;
            let Some(realm) = digest.realm.clone() else {
                return Ok(false);
            };
            ("Digest".to_owned(), realm, Some(digest))
        } else if challenge.scheme.eq_ignore_ascii_case(b"Basic") {
            let Some(realm) = param_value(&challenge.params, "realm") else {
                return Ok(false);
            };
            ("Basic".to_owned(), realm, None)
        } else {
            return Ok(false);
        };

        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.has_same_identity(target, &scheme, &realm))
        {
            let nonce_changed = match (&entry.digest, &digest) {
                (Some(old), Some(new)) => old.nonce != new.nonce,
                (None, None) => false,
                _ => true,
            };
            let stale = digest.as_ref().is_some_and(|digest| digest.stale);
            let old_nonce_missing = match (&entry.digest, &digest) {
                (Some(old), Some(_)) => old.nonce.is_none(),
                (None, None) => false,
                _ => true,
            };
            if nonce_changed || stale {
                entry.cnonce = None;
                entry.nonce_count = 0;
            }
            if target == AuthTarget::Server {
                entry.in_latest_server_response = true;
            }
            entry.unsupported = false;
            entry.digest = digest;
            Ok(stale || old_nonce_missing)
        } else {
            self.entries.push(ClientEntry {
                target,
                scheme,
                realm,
                digest,
                cnonce: None,
                nonce_count: 0,
                in_latest_server_response: target == AuthTarget::Server,
                unsupported: false,
            });
            Ok(true)
        }
    }

    /// Feeds an `Authentication-Info` parameter list into the matching authenticator.
    ///
    /// Only the RFC 2617 `nextnonce` parameter is consumed. Because that
    /// parameter does not identify a protection realm, it is applied only when
    /// exactly one Digest challenge exists for the server/proxy target;
    /// otherwise there is no safe way to tell which realm it belongs to. The
    /// return value is the number of challenge entries updated.
    pub fn add_authentication_info(&mut self, params: &[MsgParam], proxy: bool) -> usize {
        let Some(nextnonce) = param_value(params, "nextnonce") else {
            return 0;
        };
        let target = AuthTarget::from_proxy(proxy);
        let matching = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                (entry.target == target && entry.digest.is_some()).then_some(index)
            })
            .collect::<Vec<_>>();
        let [index] = matching.as_slice() else {
            return 0;
        };
        let entry = &mut self.entries[*index];
        if let Some(digest) = &mut entry.digest {
            digest.nonce = Some(nextnonce);
            entry.nonce_count = 0;
        }
        1
    }

    fn add_unsupported_challenge(&mut self, challenge: &MsgAuth, proxy: bool) {
        if !challenge.scheme.eq_ignore_ascii_case(b"Digest") {
            return;
        }
        let Some(realm) = param_value(&challenge.params, "realm") else {
            return;
        };
        let target = AuthTarget::from_proxy(proxy);
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.has_same_identity(target, "Digest", &realm))
        {
            if !entry.unsupported
                && (target != AuthTarget::Server || entry.in_latest_server_response)
            {
                // Multiple challenges in one protection space are alternatives.
                // Keep an offer this client can answer instead of erasing it
                // merely because an unsupported alternative was listed later.
                return;
            }
            entry.digest = None;
            entry.cnonce = None;
            entry.nonce_count = 0;
            entry.unsupported = true;
            if target == AuthTarget::Server {
                entry.in_latest_server_response = true;
            }
        } else {
            self.entries.push(ClientEntry {
                target,
                scheme: "Digest".to_owned(),
                realm,
                digest: None,
                cnonce: None,
                nonce_count: 0,
                in_latest_server_response: target == AuthTarget::Server,
                unsupported: true,
            });
        }
    }

    fn add_challenge_or_skip_unsupported(
        &mut self,
        challenge: &MsgAuth,
        proxy: bool,
    ) -> Result<bool> {
        match self.add_challenge(challenge, proxy) {
            Ok(updated) => Ok(updated),
            Err(IptsecError::UnsupportedAlgorithm(_) | IptsecError::UnsupportedQop(_)) => {
                self.add_unsupported_challenge(challenge, proxy);
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Reads all server and proxy challenges from a SIP response.
    pub fn add_sip_challenges(&mut self, response: &SipMessage) -> Result<usize> {
        if response
            .headers
            .iter()
            .any(|header| matches!(header.value, SipHeaderValue::WwwAuthenticate(_)))
        {
            for entry in &mut self.entries {
                if entry.target == AuthTarget::Server {
                    entry.in_latest_server_response = false;
                }
            }
        }
        let mut updated = 0;
        for header in &response.headers {
            let (auth, proxy) = match &header.value {
                SipHeaderValue::WwwAuthenticate(auth) => (auth, false),
                SipHeaderValue::ProxyAuthenticate(auth) => (auth, true),
                _ => continue,
            };
            updated += usize::from(self.add_challenge_or_skip_unsupported(auth, proxy)?);
        }
        Ok(updated)
    }

    /// Reads all server and proxy challenges from an HTTP response.
    pub fn add_http_challenges(&mut self, response: &HttpMessage) -> Result<usize> {
        if response
            .headers
            .iter()
            .any(|header| matches!(header, HttpHeader::WwwAuthenticate(_)))
        {
            for entry in &mut self.entries {
                if entry.target == AuthTarget::Server {
                    entry.in_latest_server_response = false;
                }
            }
        }
        let mut updated = 0;
        for header in &response.headers {
            let (auth, proxy) = match header {
                HttpHeader::WwwAuthenticate(auth) => (auth, false),
                HttpHeader::ProxyAuthenticate(auth) => (auth, true),
                _ => continue,
            };
            updated += usize::from(self.add_challenge_or_skip_unsupported(auth, proxy)?);
        }
        Ok(updated)
    }

    fn generate_cnonce() -> String {
        sofia_ipt::base64::encode(&random_bytes::<16>())
    }

    fn build_authorization(
        entry: &mut ClientEntry,
        credentials: &AuthCredentials,
        method: &str,
        uri: &str,
        body: &[u8],
    ) -> Result<MsgAuth> {
        if entry.scheme.eq_ignore_ascii_case("Basic") {
            return MsgAuth::parse(
                auth_basic_credentials(&credentials.user, &credentials.pass).as_bytes(),
            )
            .map_err(|error| IptsecError::InvalidAuthHeader(error.to_string()));
        }

        let Some(challenge) = &entry.digest else {
            return Err(IptsecError::InvalidAuthHeader(
                "Digest challenge is missing".to_owned(),
            ));
        };
        if challenge.nonce.is_none() {
            return Err(IptsecError::MissingParameter("nonce"));
        }

        let qop = challenge.qop;
        let needs_cnonce = qop.is_some() || challenge.algorithm.is_sess();
        if needs_cnonce && entry.cnonce.is_none() {
            entry.cnonce = Some(Self::generate_cnonce());
            entry.nonce_count = 0;
        }

        let (cnonce, nc) = if qop.is_some() {
            entry.nonce_count = entry.nonce_count.wrapping_add(1);
            (
                entry.cnonce.clone(),
                Some(format!("{:08x}", entry.nonce_count)),
            )
        } else if challenge.algorithm.is_sess() {
            // The -sess transform is undefined without a cnonce. Include one
            // even though legacy RFC 2617 no-qop operation does not use nc.
            (entry.cnonce.clone(), None)
        } else {
            (None, None)
        };

        let mut response = crate::digest::AuthResponse {
            username: Some(credentials.user.clone()),
            realm: challenge.realm.clone(),
            nonce: challenge.nonce.clone(),
            uri: Some(uri.to_owned()),
            response: None,
            algorithm: challenge.algorithm,
            cnonce,
            opaque: challenge.opaque.clone(),
            qop,
            nc,
        };
        let sessionkey = auth_digest_sessionkey(&response, &credentials.pass)?;
        response.response = Some(auth_digest_response(&response, sessionkey, method, body)?);
        Ok(response.to_msg_auth())
    }

    fn build_all(
        &mut self,
        method: &str,
        uri: &str,
        body: &[u8],
    ) -> Result<Vec<(AuthTarget, MsgAuth)>> {
        let mut output = Vec::new();
        for index in 0..self.entries.len() {
            let (target, scheme, realm) = {
                let entry = &self.entries[index];
                (entry.target, entry.scheme.clone(), entry.realm.clone())
            };
            if target == AuthTarget::Server && !self.entries[index].in_latest_server_response {
                continue;
            }
            if self.entries[index].unsupported {
                continue;
            }
            let Some(credentials) = self.credentials_for(&scheme, &realm).cloned() else {
                // A server can offer several schemes in one protection space.
                // Like upstream, use the schemes for which credentials exist
                // and skip the rest.
                continue;
            };
            let auth = Self::build_authorization(
                &mut self.entries[index],
                &credentials,
                method,
                uri,
                body,
            )?;
            output.push((target, auth));
        }
        Ok(output)
    }

    /// Adds authorization credentials to a SIP request.
    ///
    /// Existing `Authorization` and `Proxy-Authorization` headers belonging to
    /// tracked challenge namespaces are replaced. Returns false when the message
    /// is not a request or no challenges have been stored.
    pub fn authenticate_sip(&mut self, message: &mut SipMessage) -> Result<bool> {
        let Some(request) = message.request_line() else {
            return Ok(false);
        };
        if self.entries.is_empty() || !self.has_authorization() {
            return Ok(false);
        }
        let method = request.method.as_str().to_owned();
        let uri = request.uri.to_string();
        let authorizations = self.build_all(&method, &uri, &message.body)?;
        if authorizations.is_empty() {
            return Ok(false);
        }

        if authorizations
            .iter()
            .any(|(target, _)| *target == AuthTarget::Server)
        {
            message.remove_headers("Authorization");
        }
        if authorizations
            .iter()
            .any(|(target, _)| *target == AuthTarget::Proxy)
        {
            message.remove_headers("Proxy-Authorization");
        }
        for (target, auth) in authorizations {
            let header = match target {
                AuthTarget::Server => {
                    SipHeader::new("Authorization", SipHeaderValue::Authorization(auth))
                }
                AuthTarget::Proxy => SipHeader::new(
                    "Proxy-Authorization",
                    SipHeaderValue::ProxyAuthorization(auth),
                ),
            };
            message.add_header(header);
        }
        Ok(true)
    }

    /// Adds authorization credentials to an HTTP request.
    ///
    /// Existing `Authorization` and `Proxy-Authorization` headers belonging to
    /// tracked challenge namespaces are replaced. Returns false when the message
    /// is not a request or no challenges have been stored.
    pub fn authenticate_http(&mut self, message: &mut HttpMessage) -> Result<bool> {
        let Some(request) = message.start_line.request() else {
            return Ok(false);
        };
        if self.entries.is_empty() || !self.has_authorization() {
            return Ok(false);
        }
        let method = request.method.as_str().to_owned();
        let uri = request.url.to_string();
        let authorizations = self.build_all(&method, &uri, &message.body)?;
        if authorizations.is_empty() {
            return Ok(false);
        }

        let has_server = authorizations
            .iter()
            .any(|(target, _)| *target == AuthTarget::Server);
        let has_proxy = authorizations
            .iter()
            .any(|(target, _)| *target == AuthTarget::Proxy);
        message.headers.retain(|header| {
            !(has_server && matches!(header, HttpHeader::Authorization(_)))
                && !(has_proxy && matches!(header, HttpHeader::ProxyAuthorization(_)))
        });
        for (target, auth) in authorizations {
            message.push_header(match target {
                AuthTarget::Server => HttpHeader::Authorization(auth),
                AuthTarget::Proxy => HttpHeader::ProxyAuthorization(auth),
            });
        }
        Ok(true)
    }
}

/// Adds or updates one challenge in an [`AuthClient`].
pub fn auth_client_add_challenge(
    client: &mut AuthClient,
    challenge: &MsgAuth,
    proxy: bool,
) -> Result<bool> {
    client.add_challenge(challenge, proxy)
}

/// Adds authorization credentials to a SIP request using an [`AuthClient`].
pub fn auth_client_authenticate_sip(
    client: &mut AuthClient,
    message: &mut SipMessage,
) -> Result<bool> {
    client.authenticate_sip(message)
}

/// Adds authorization credentials to an HTTP request using an [`AuthClient`].
pub fn auth_client_authenticate_http(
    client: &mut AuthClient,
    message: &mut HttpMessage,
) -> Result<bool> {
    client.authenticate_http(message)
}
