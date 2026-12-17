//! State for SIMPLE methods, event packages, publications, and referrals.

use sofia_nea::{SubState, SubscriptionState};
use sofia_sip::{SipHeaderValue, SipMessage};

/// Client-side subscription state. The substate deliberately uses
/// `sofia-nea`'s RFC 3265/6665 state machine type so the high-level user
/// agent and the event architecture share one vocabulary.
#[derive(Clone, Debug)]
pub struct SubscriptionClientState {
    /// Event package token.
    pub event: String,
    /// Requested subscription lifetime.
    pub requested_expires: u32,
    /// Lifetime granted by the 2xx response or a NOTIFY.
    pub granted_expires: Option<u32>,
    /// Current RFC 6665 subscription state.
    pub state: SubState,
    /// Whether the dialog-creating SUBSCRIBE has been accepted.
    pub established: bool,
    /// Whether this is the implicit subscription created by REFER.
    pub implicit_refer: bool,
    /// CSeq for the next SUBSCRIBE refresh or unsubscribe.
    pub next_cseq: u32,
    /// Most recent outgoing SUBSCRIBE transaction, used to construct the
    /// dialog when a 2xx arrives.
    pub outgoing_subscribe: Option<std::sync::Arc<sofia_nta::OutgoingHandle>>,
    /// Generation invalidating older refresh timers.
    pub refresh_generation: u64,
}

impl SubscriptionClientState {
    /// Creates a client subscription.
    #[must_use]
    pub fn new(event: String, expires: u32, implicit_refer: bool) -> Self {
        Self {
            event,
            requested_expires: expires,
            granted_expires: None,
            state: SubState::Embryonic,
            established: false,
            implicit_refer,
            next_cseq: 1,
            outgoing_subscribe: None,
            refresh_generation: 0,
        }
    }
}

/// Server-side notifier state for an accepted incoming SUBSCRIBE.
#[derive(Clone, Debug)]
pub struct NotifierState {
    /// Event package token.
    pub event: String,
    /// Subscription lifetime granted to the watcher.
    pub expires: u32,
    /// Current state sent in NOTIFY.
    pub state: SubState,
    /// Number of NOTIFY requests sent.
    pub notify_count: u32,
    /// Generation invalidating older expiration timers.
    pub generation: u64,
    /// Whether a NOTIFY transaction is in flight. Notifications are
    /// serialized per subscription because concurrent transmission can
    /// reorder them on the wire; the subscriber then legitimately rejects
    /// the overtaken request as a stale CSeq and the state update is lost.
    pub notify_in_flight: bool,
    /// Notifications waiting for the in-flight transaction to finish:
    /// (state, content type, body, shutdown flag).
    pub notify_queue: std::collections::VecDeque<(String, String, bytes::Bytes, bool)>,
    /// The subscription is being terminated; once the queued terminating
    /// notification is on the wire the notifier state must be dropped.
    /// Tearing down earlier would destroy the queue before the subscriber
    /// ever learns about the termination.
    pub teardown_pending: bool,
}

/// Client-side RFC 3903 publication state.
#[derive(Clone, Debug)]
pub struct PublicationState {
    /// Event package token.
    pub event: String,
    /// Entity tag returned in SIP-ETag.
    pub etag: Option<String>,
    /// Requested expiration.
    pub expires: u32,
    /// Whether the publication is active at the server.
    pub active: bool,
    /// Last published document body, retained for automatic refresh.
    pub body: bytes::Bytes,
    /// Generation invalidating older automatic refresh timers.
    pub refresh_generation: u64,
    /// Bounded automatic restarts after 412 or an immediately-expiring grant.
    pub restart_attempts: u8,
}

/// Server-side publication document retained by the integrated event server.
#[derive(Clone, Debug)]
pub struct PublicationServerState {
    /// Event package token.
    pub event: String,
    /// Current entity tag.
    pub etag: String,
    /// Current document body.
    pub body: bytes::Bytes,
    /// Publication expiration in seconds.
    pub expires: u32,
    /// Publisher identity (normally the Contact or From URI).
    pub publisher: String,
}

/// Parsed `Subscription-State` values: state, lifetime, reason token, and retry-after.
pub(crate) type ParsedSubscriptionState = (SubState, Option<u32>, Option<String>, Option<u32>);

/// Parses the first Subscription-State header into the shared NEA substate,
/// lifetime, reason token, and retry-after values.
#[must_use]
pub fn parse_subscription_state(message: &SipMessage) -> Option<ParsedSubscriptionState> {
    message
        .headers_named("Subscription-State")
        .find_map(|header| {
            let SipHeaderValue::SubscriptionState(value) = &header.value else {
                return None;
            };
            let parsed = SubscriptionState::from_sip(value).ok()?;
            let reason = parsed.reason.map(|reason| reason.as_str().to_owned());
            Some((parsed.state, parsed.expires, reason, parsed.retry_after))
        })
}

/// Extracts the first SIP-ETag value as text.
#[must_use]
pub fn response_sip_etag(message: &SipMessage) -> Option<String> {
    message
        .headers_named("SIP-ETag")
        .find_map(|header| match &header.value {
            SipHeaderValue::SipETag(value) => Some(String::from_utf8_lossy(&value.0).into_owned()),
            _ => None,
        })
}

/// Extracts the first SIP-If-Match value as text.
#[must_use]
pub fn request_sip_if_match(message: &SipMessage) -> Option<String> {
    message
        .headers_named("SIP-If-Match")
        .find_map(|header| match &header.value {
            SipHeaderValue::SipIfMatch(value) => {
                Some(String::from_utf8_lossy(&value.0).into_owned())
            }
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sofia_sip::{EntityTag, SipMessage};

    #[test]
    fn subscription_state_uses_nea_parser() {
        let mut notify =
            SipMessage::request_str(sofia_sip::SipMethod::Notify, "sip:alice@example.com").unwrap();
        let wire = sofia_sip::SubscriptionState::parse(
            b"terminated;expires=0;reason=timeout;retry-after=12",
        )
        .expect("wire subscription state");
        notify.set_typed_header(
            "Subscription-State",
            SipHeaderValue::SubscriptionState(Box::new(wire)),
        );
        let (state, expires, reason, retry) = parse_subscription_state(&notify).expect("parsed");
        assert_eq!(state, SubState::Terminated);
        assert_eq!(expires, Some(0));
        assert_eq!(reason.as_deref(), Some("timeout"));
        assert_eq!(retry, Some(12));
    }

    #[test]
    fn malformed_subscription_state_is_absent() {
        let notify =
            SipMessage::request_str(sofia_sip::SipMethod::Notify, "sip:alice@example.com").unwrap();
        assert!(parse_subscription_state(&notify).is_none());
    }

    #[test]
    fn publish_entity_tags_are_extracted() {
        let mut response = SipMessage::response(200, Some("OK"));
        response.set_typed_header(
            "SIP-ETag",
            SipHeaderValue::SipETag(EntityTag(b"abc".to_vec())),
        );
        assert_eq!(response_sip_etag(&response).as_deref(), Some("abc"));

        let mut request =
            SipMessage::request_str(sofia_sip::SipMethod::Publish, "sip:example.com").unwrap();
        request.set_typed_header(
            "SIP-If-Match",
            SipHeaderValue::SipIfMatch(EntityTag(b"abc".to_vec())),
        );
        assert_eq!(request_sip_if_match(&request).as_deref(), Some("abc"));
    }
}
