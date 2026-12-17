//! Branch generation and RFC 3261/RFC 2543 transaction matching keys.

use sofia_msg::{msg_random_token, msg_random_token_from_bytes};
use sofia_sip::{SipMessage, SipMethod, Via};
use sofia_su::SuMd5;
use sofia_url::url_cmp;

/// RFC 3261 magic cookie prefix for Via branch parameters.
pub const MAGIC_COOKIE: &str = "z9hG4bK";

/// Generates a globally unique RFC 3261 branch parameter value.
///
/// Sofia encodes a pseudorandom bit string with its 32-character token
/// alphabet. This implementation uses the same alphabet and the same
/// `z9hG4bK` prefix, with 16 bytes of randomness as input rather than
/// upstream's original eight bytes.
#[must_use]
pub fn generate_branch() -> String {
    let token = msg_random_token(25);
    format!("{MAGIC_COOKIE}{}", String::from_utf8_lossy(&token))
}

/// Generates a random SIP `tag` parameter token using Sofia's token alphabet.
#[must_use]
pub fn generate_tag() -> String {
    String::from_utf8_lossy(&msg_random_token(13)).into_owned()
}

/// Returns true when `branch` starts with the RFC 3261 magic cookie.
#[must_use]
pub fn is_magic_branch(branch: impl AsRef<[u8]>) -> bool {
    branch
        .as_ref()
        .get(..MAGIC_COOKIE.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(MAGIC_COOKIE.as_bytes()))
}

/// Strips an optional leading `branch=` and returns the branch parameter value.
#[must_use]
pub fn branch_value(branch: &[u8]) -> &[u8] {
    branch
        .strip_prefix(b"branch=")
        .or_else(|| branch.strip_prefix(b"BRANCH="))
        .unwrap_or(branch)
}

fn normalized_branch(branch: &[u8]) -> Vec<u8> {
    branch
        .iter()
        .map(|byte| byte.to_ascii_lowercase())
        .collect()
}

fn update_url_digest(md5: &mut SuMd5, url: &sofia_url::Url) {
    md5.update(url.to_string().as_bytes());
    md5.update(&[0]);
}

/// Generates Sofia's deterministic branch for stateless forwarding.
///
/// The digest input mirrors upstream `stateless_branch()`: target host and
/// port, Request-URI, Call-ID, From URI/tag, To URI, CSeq number, and Route
/// URIs. The sender's existing top Via branch is also mixed in. This keeps a
/// proxied end-to-end ACK distinct from the INVITE when the UAC correctly
/// minted a fresh ACK branch, while a CANCEL that copies the INVITE branch
/// continues to hash to the same downstream transaction key. The resulting
/// value uses the `z9hG4bK.` form used by upstream for stateless operation.
#[must_use]
pub fn generate_stateless_branch(
    message: &SipMessage,
    target_host: Option<&str>,
    target_port: Option<&str>,
) -> String {
    let mut md5 = SuMd5::new();
    md5.update_str0(target_host);
    md5.update_str0(target_port);
    if let Some(via) = message.vias().first() {
        md5.update_str0(
            via.branch
                .as_deref()
                .map(|branch| std::str::from_utf8(branch).unwrap_or_default()),
        );
    }

    if let Some(request) = message.request_line() {
        update_url_digest(&mut md5, &request.uri);
    }
    if let Some(call_id) = message.call_id() {
        md5.update_str0(Some(&String::from_utf8_lossy(&call_id.id)));
    }
    if let Some(from) = message.from() {
        update_url_digest(&mut md5, &from.url);
        md5.update_stri0(
            from.tag
                .as_deref()
                .map(|tag| std::str::from_utf8(tag).unwrap_or_default()),
        );
    }
    if let Some(to) = message.to() {
        update_url_digest(&mut md5, &to.url);
    }
    if let Some(cseq) = message.cseq() {
        md5.update(&cseq.sequence.to_be_bytes());
    }
    for route in message.routes() {
        update_url_digest(&mut md5, &route.url);
    }

    let digest = md5.digest();
    let token = msg_random_token_from_bytes(26, &digest);
    format!("{MAGIC_COOKIE}.{}", String::from_utf8_lossy(&token))
}

/// Sent-by part of a Via header normalized for transaction matching.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct SentBy {
    /// Host with ASCII case folded and IPv6 brackets retained as written.
    pub host: Vec<u8>,
    /// Explicit port as written. RFC 3261 compares the sent-by value rather
    /// than substituting a default port here.
    pub port: Option<Vec<u8>>,
}

impl SentBy {
    /// Builds a normalized value from a Via header.
    #[must_use]
    pub fn from_via(via: &Via) -> Self {
        Self {
            host: via
                .host
                .iter()
                .map(|byte| byte.to_ascii_lowercase())
                .collect(),
            port: via.port.as_ref().map(|port| port.to_vec()),
        }
    }
}

/// RFC 3261 Section 17.2.3 server-transaction matching key.
///
/// For requests carrying the magic cookie, a transaction matches when the
/// branch, sent-by, and method match. ACK is matched against the INVITE
/// transaction by passing [`SipMethod::Invite`] as `method`.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct TransactionMatchKey {
    /// Complete branch parameter value including the magic cookie.
    pub branch: Vec<u8>,
    /// Normalized Via sent-by host and port.
    pub sent_by: SentBy,
    /// Method that created the transaction (INVITE for ACK matching).
    pub method: SipMethod,
}

impl TransactionMatchKey {
    /// Builds an RFC 3261 server-transaction key from a request.
    ///
    /// `method_override` is normally the CSeq method. Use INVITE when matching
    /// an ACK to its INVITE server transaction.
    #[must_use]
    pub fn from_request(message: &SipMessage, method_override: Option<SipMethod>) -> Option<Self> {
        let via = message.vias().first().copied()?;
        let branch = via.branch.clone()?;
        if !is_magic_branch(&branch) {
            return None;
        }
        let method = method_override.or_else(|| message.cseq().map(|cseq| cseq.method.clone()))?;
        Some(Self {
            branch: normalized_branch(&branch),
            sent_by: SentBy::from_via(via),
            method,
        })
    }

    /// Returns true if this key matches a request with the same interpretation.
    #[must_use]
    pub fn matches_request(&self, message: &SipMessage) -> bool {
        Self::from_request(message, Some(self.method.clone())).is_some_and(|key| key == *self)
    }
}

/// RFC 3261 client-transaction key used for response dispatch.
///
/// RFC 3261 Section 17.1.3 relies on the branch being globally unique and the
/// CSeq method. The additional Call-ID, sequence, and From-tag fields are kept
/// for defensive validation and for interoperability with implementations that
/// improperly reuse branch values.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ClientTransactionKey {
    /// Complete branch parameter value.
    pub branch: Vec<u8>,
    /// Method that created the client transaction.
    pub method: SipMethod,
    /// CSeq sequence number.
    pub cseq: u32,
    /// Call-ID bytes.
    pub call_id: Vec<u8>,
    /// From tag, when present.
    pub from_tag: Option<Vec<u8>>,
}

impl ClientTransactionKey {
    /// Builds a key from a request that is about to be sent.
    #[must_use]
    pub fn from_request(message: &SipMessage) -> Option<Self> {
        let via = message.vias().first().copied()?;
        let cseq = message.cseq()?;
        let call_id = message.call_id()?;
        Some(Self {
            branch: normalized_branch(&via.branch.clone()?),
            method: cseq.method.clone(),
            cseq: cseq.sequence,
            call_id: call_id.id.clone().into(),
            from_tag: message
                .from()
                .and_then(|from| from.tag.as_ref().map(|tag| tag.to_vec())),
        })
    }

    /// Builds the response-side key from an incoming response.
    #[must_use]
    pub fn from_response(message: &SipMessage) -> Option<Self> {
        if !message.is_response() {
            return None;
        }
        Self::from_request(message)
    }

    /// Returns true when a response matches this transaction under RFC 3261.
    /// The branch and CSeq method are authoritative; the additional identity
    /// fields must also agree when present.
    #[must_use]
    pub fn matches_response(&self, response: &SipMessage) -> bool {
        let Some(other) = Self::from_response(response) else {
            return false;
        };
        self.branch == other.branch
            && self.method == other.method
            && self.cseq == other.cseq
            && self.call_id == other.call_id
            && self.from_tag == other.from_tag
    }
}

/// RFC 2543 legacy transaction matching key used when the top Via branch does
/// not carry the RFC 3261 magic cookie.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct LegacyTransactionKey {
    /// Request-URI. Responses do not carry one, so response-side callers
    /// compare against the original request key.
    pub request_uri: Option<sofia_url::Url>,
    /// To tag.
    pub to_tag: Option<Vec<u8>>,
    /// From tag.
    pub from_tag: Option<Vec<u8>>,
    /// Call-ID bytes.
    pub call_id: Vec<u8>,
    /// CSeq sequence number.
    pub cseq: u32,
    /// CSeq method.
    pub method: SipMethod,
    /// Top Via branch, even when it is not magic-cookie branch.
    pub via_branch: Option<Vec<u8>>,
    /// Top Via sent-by host, normalized to lowercase.
    pub via_host: Vec<u8>,
    /// Top Via sent-by port.
    pub via_port: Option<Vec<u8>>,
}

impl LegacyTransactionKey {
    /// Compares two legacy keys using SIP URI equivalence rather than string
    /// identity for the Request-URI component.
    #[must_use]
    pub fn equivalent(&self, other: &Self) -> bool {
        optional_uri_equal(&self.request_uri, &other.request_uri)
            && self.to_tag == other.to_tag
            && self.from_tag == other.from_tag
            && self.call_id == other.call_id
            && self.cseq == other.cseq
            && self.method == other.method
            && self.via_branch == other.via_branch
            && self.via_host == other.via_host
            && self.via_port == other.via_port
    }

    /// Builds a legacy key from a request message.
    #[must_use]
    pub fn from_request(message: &SipMessage) -> Option<Self> {
        let via = message.vias().first().copied()?;
        let cseq = message.cseq()?;
        let call_id = message.call_id()?;
        Some(Self {
            request_uri: message.request_line().map(|line| line.uri.clone()),
            to_tag: message
                .to()
                .and_then(|to| to.tag.as_ref().map(|tag| tag.to_vec())),
            from_tag: message
                .from()
                .and_then(|from| from.tag.as_ref().map(|tag| tag.to_vec())),
            call_id: call_id.id.clone().into(),
            cseq: cseq.sequence,
            method: cseq.method.clone(),
            via_branch: via.branch.as_ref().map(|branch| normalized_branch(branch)),
            via_host: via
                .host
                .iter()
                .map(|byte| byte.to_ascii_lowercase())
                .collect(),
            via_port: via.port.as_ref().map(|port| port.to_vec()),
        })
    }
}

pub(crate) fn optional_uri_equal(a: &Option<sofia_url::Url>, b: &Option<sofia_url::Url>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => url_cmp(a, b) == std::cmp::Ordering::Equal,
        _ => false,
    }
}

/// Returns the first Via branch parameter in a message.
#[must_use]
pub fn top_branch(message: &SipMessage) -> Option<Vec<u8>> {
    message
        .vias()
        .first()
        .and_then(|via| via.branch.as_ref().map(|branch| branch.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_branch_has_cookie_and_is_unique() {
        let first = generate_branch();
        let second = generate_branch();
        assert!(is_magic_branch(&first));
        assert_ne!(first, second);
    }

    #[test]
    fn rfc3261_server_key_uses_branch_sent_by_and_method() {
        let message = SipMessage::parse(
            "OPTIONS sip:example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP Example.COM:5060;branch=z9hG4bKabc\r\n\
             From: <sip:a@example.com>;tag=1\r\n\
             To: <sip:b@example.com>\r\n\
             Call-ID: c\r\n\
             CSeq: 9 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        let key = TransactionMatchKey::from_request(&message, None).unwrap();
        assert_eq!(key.branch, b"z9hg4bkabc");
        assert_eq!(key.sent_by.host, b"example.com");
        assert_eq!(key.sent_by.port, Some(b"5060".to_vec()));
        assert_eq!(key.method, SipMethod::Options);
        assert!(key.matches_request(&message));

        // Sofia compares branch values case-insensitively when matching
        // retransmissions, even though the magic cookie itself is generated
        // in its canonical mixed-case form.
        let changed_case = SipMessage::parse(
            "OPTIONS sip:example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP Example.COM:5060;branch=Z9Hg4BkABC\r\n\
             From: <sip:a@example.com>;tag=1\r\n\
             To: <sip:b@example.com>\r\n\
             Call-ID: c\r\n\
             CSeq: 9 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        assert!(key.matches_request(&changed_case));
    }

    #[test]
    fn legacy_key_retains_uri_tags_cseq_and_via() {
        let message = SipMessage::parse(
            "INVITE sip:b@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP host.example;branch=old\r\n\
             From: <sip:a@example.com>;tag=f\r\n\
             To: <sip:b@example.com>;tag=t\r\n\
             Call-ID: call\r\n\
             CSeq: 42 INVITE\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        let key = LegacyTransactionKey::from_request(&message).unwrap();
        assert_eq!(
            key.request_uri.as_ref().map(ToString::to_string).as_deref(),
            Some("sip:b@example.com")
        );
        assert_eq!(key.to_tag, Some(b"t".to_vec()));
        assert_eq!(key.from_tag, Some(b"f".to_vec()));
        assert_eq!(key.cseq, 42);
        assert_eq!(key.via_branch, Some(b"old".to_vec()));
    }

    #[test]
    fn stateless_branch_is_deterministic() {
        let message = SipMessage::parse(
            "INVITE sip:b@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP host.example;branch=z9hG4bKx\r\n\
             From: <sip:a@example.com>;tag=f\r\n\
             To: <sip:b@example.com>\r\n\
             Call-ID: call\r\n\
             CSeq: 42 INVITE\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        let first = generate_stateless_branch(&message, Some("example.com"), Some("5060"));
        let second = generate_stateless_branch(&message, Some("example.com"), Some("5060"));
        assert_eq!(first, second);
        assert!(first.starts_with("z9hG4bK."));
    }

    #[test]
    fn stateless_branch_distinguishes_end_to_end_ack_but_not_cancel() {
        let invite = SipMessage::parse(
            "INVITE sip:b@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP host.example;branch=z9hG4bKinvite\r\n\
             From: <sip:a@example.com>;tag=f\r\n\
             To: <sip:b@example.com>;tag=t\r\n\
             Call-ID: call\r\n\
             CSeq: 42 INVITE\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        let ack = SipMessage::parse(
            "ACK sip:b@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP host.example;branch=z9hG4bKack\r\n\
             From: <sip:a@example.com>;tag=f\r\n\
             To: <sip:b@example.com>;tag=t\r\n\
             Call-ID: call\r\n\
             CSeq: 42 ACK\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        let cancel = SipMessage::parse(
            "CANCEL sip:b@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP host.example;branch=z9hG4bKinvite\r\n\
             From: <sip:a@example.com>;tag=f\r\n\
             To: <sip:b@example.com>;tag=t\r\n\
             Call-ID: call\r\n\
             CSeq: 42 CANCEL\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();

        let invite_branch = generate_stateless_branch(&invite, Some("example.com"), Some("5060"));
        assert_ne!(
            invite_branch,
            generate_stateless_branch(&ack, Some("example.com"), Some("5060")),
            "a fresh end-to-end ACK branch must remain distinct behind a stateless proxy"
        );
        assert_eq!(
            invite_branch,
            generate_stateless_branch(&cancel, Some("example.com"), Some("5060")),
            "CANCEL copies the INVITE branch and must still match its transaction"
        );
    }
}
