//! Dialog and destination routing legs.
//!
//! Sofia uses one `nta_leg_t` object for both full dialogs and simple local
//! destinations. Rust keeps that unified model while making ownership and
//! mutation explicit: a [`Leg`] is cheap to clone, and clones share the same
//! synchronized dialog state.

use std::sync::{Arc, Mutex};

use sofia_msg::{ContentLength, MsgParam};
use sofia_sip::{
    Addr, CSeq, CallId, MaxForwards, NameAddr, RouteEntry, SipHeaderValue, SipMessage, SipMethod,
    TextValue,
};
use sofia_url::{url_cmp, Url};

use crate::config::NtaConfig;
use crate::error::{NtaError, Result};

/// Dialog identity used for request routing.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct LegId {
    /// Call-ID bytes.
    pub call_id: Vec<u8>,
    /// Local endpoint tag.
    pub local_tag: Option<MsgParam>,
    /// Remote endpoint tag.
    pub remote_tag: Option<MsgParam>,
}

impl LegId {
    /// Builds a leg identity.
    #[must_use]
    pub fn new(
        call_id: impl Into<Vec<u8>>,
        local_tag: Option<MsgParam>,
        remote_tag: Option<MsgParam>,
    ) -> Self {
        Self {
            call_id: call_id.into(),
            local_tag,
            remote_tag,
        }
    }
}

#[derive(Debug)]
struct LegState {
    local: Option<Addr>,
    remote: Option<Addr>,
    local_cseq: u32,
    remote_cseq: Option<u32>,
    route_set: Vec<RouteEntry>,
    remote_target: Option<Url>,
    target_update_cseq: Option<u32>,
    loose_route: bool,
    match_url: Option<Url>,
    match_method: Option<SipMethod>,
}

/// A dialog or destination routing leg.
#[derive(Clone, Debug)]
pub struct Leg {
    id: Arc<Mutex<LegId>>,
    state: Arc<Mutex<LegState>>,
}

impl Leg {
    /// Creates a dialog leg. `local` corresponds to the endpoint owned by
    /// this agent (From for a UAC, To for a UAS), while `remote` corresponds
    /// to the peer.
    #[must_use]
    pub fn new_dialog(local: Addr, remote: Addr, call_id: impl Into<Vec<u8>>) -> Self {
        let id = LegId::new(call_id.into(), local.tag.clone(), remote.tag.clone());
        Self {
            id: Arc::new(Mutex::new(id)),
            state: Arc::new(Mutex::new(LegState {
                local: Some(local),
                remote: Some(remote),
                local_cseq: initial_cseq(),
                remote_cseq: None,
                route_set: Vec::new(),
                remote_target: None,
                target_update_cseq: None,
                loose_route: true,
                match_url: None,
                match_method: None,
            })),
        }
    }

    /// Creates a no-dialog destination leg matched by Request-URI and,
    /// optionally, method.
    #[must_use]
    pub fn new_destination(url: Url, method: Option<SipMethod>) -> Self {
        Self {
            id: Arc::new(Mutex::new(LegId::new(Vec::new(), None, None))),
            state: Arc::new(Mutex::new(LegState {
                local: None,
                remote: None,
                local_cseq: initial_cseq(),
                remote_cseq: None,
                route_set: Vec::new(),
                remote_target: Some(url.clone()),
                target_update_cseq: None,
                loose_route: true,
                match_url: Some(url),
                match_method: method,
            })),
        }
    }

    /// Returns a snapshot of the current dialog identity. Leg tags can be
    /// established after construction, so the identity is synchronized rather
    /// than immutable.
    #[must_use]
    pub fn id(&self) -> LegId {
        self.id.lock().expect("leg mutex poisoned").clone()
    }

    /// Returns the local address, if this is a dialog leg.
    #[must_use]
    pub fn local(&self) -> Option<Addr> {
        self.state.lock().expect("leg mutex poisoned").local.clone()
    }

    /// Returns the remote address, if known.
    #[must_use]
    pub fn remote(&self) -> Option<Addr> {
        self.state
            .lock()
            .expect("leg mutex poisoned")
            .remote
            .clone()
    }

    /// Returns the current local CSeq number.
    #[must_use]
    pub fn local_cseq(&self) -> u32 {
        self.state.lock().expect("leg mutex poisoned").local_cseq
    }

    /// Sets the local dialog sequence base. This is primarily used when a
    /// leg is created from an existing INVITE transaction: the next normal
    /// in-dialog request then receives exactly the INVITE CSeq plus one, as
    /// RFC 3261 dialog sequencing expects. ACK and CANCEL construction still
    /// reuses the supplied base unchanged.
    pub fn set_local_cseq(&self, cseq: u32) {
        self.state.lock().expect("leg mutex poisoned").local_cseq = cseq;
    }

    /// Raises the local sequence base without moving it backwards. This is
    /// used when a confirmed dialog is derived from a transaction whose early
    /// leg may already have advanced through PRACK or another in-dialog
    /// request.
    pub(crate) fn raise_local_cseq_floor(&self, cseq: u32) {
        let mut state = self.state.lock().expect("leg mutex poisoned");
        if state.local_cseq < cseq {
            state.local_cseq = cseq;
        }
    }

    /// Returns the latest observed remote CSeq number.
    #[must_use]
    pub fn remote_cseq(&self) -> Option<u32> {
        self.state.lock().expect("leg mutex poisoned").remote_cseq
    }

    /// Returns a copy of the dialog route set in request-routing order.
    #[must_use]
    pub fn route_set(&self) -> Vec<RouteEntry> {
        self.state
            .lock()
            .expect("leg mutex poisoned")
            .route_set
            .clone()
    }

    /// Returns whether the installed route set uses loose routing. Legs with
    /// no route set are treated as loose-routing legs.
    #[must_use]
    pub fn uses_loose_route(&self) -> bool {
        self.state.lock().expect("leg mutex poisoned").loose_route
    }

    /// Returns the remote target used for the Request-URI of in-dialog
    /// requests when loose routing applies.
    #[must_use]
    pub fn remote_target(&self) -> Option<Url> {
        self.state
            .lock()
            .expect("leg mutex poisoned")
            .remote_target
            .clone()
    }

    /// Sets or replaces the local tag in both the identity-relevant local
    /// address and subsequent request construction. This is used when a leg
    /// is created before a final response assigns a tag.
    pub fn set_local_tag(&self, tag: impl Into<Vec<u8>>) {
        let tag = tag.into();
        let mut state = self.state.lock().expect("leg mutex poisoned");
        if let Some(local) = &mut state.local {
            set_tag(local, &tag);
        }
        self.id.lock().expect("leg mutex poisoned").local_tag = Some(MsgParam::from_slice(&tag));
    }

    /// Updates the remote address/tag after dialog establishment.
    pub fn set_remote(&self, remote: Addr) {
        let remote_tag = remote.tag.clone();
        self.state.lock().expect("leg mutex poisoned").remote = Some(remote);
        self.id.lock().expect("leg mutex poisoned").remote_tag = remote_tag;
    }

    /// Updates the remote target from a Contact header entry.
    pub fn set_remote_target(&self, contact: &sofia_sip::Contact) {
        self.state.lock().expect("leg mutex poisoned").remote_target = Some((*contact.url).clone());
    }

    /// Updates the remote target only when the response's request sequence is
    /// at least as new as the sequence that produced the current target. This
    /// keeps a retransmitted 2xx to an older INVITE from rolling back a newer
    /// target refresh.
    pub(crate) fn set_remote_target_ordered(
        &self,
        contact: &sofia_sip::Contact,
        cseq: Option<u32>,
    ) {
        let mut state = self.state.lock().expect("leg mutex poisoned");
        if target_update_is_fresh(state.target_update_cseq, cseq) {
            state.remote_target = Some((*contact.url).clone());
            if let Some(cseq) = cseq {
                state.target_update_cseq = Some(cseq);
            }
        }
    }

    /// Installs a route set learned by a UAC from Record-Route headers in a
    /// response. RFC 3261 Section 12.1.2 reverses the response order for the
    /// client route set.
    pub fn client_route(&self, record_route: &[RouteEntry], target: Option<Url>) {
        let mut state = self.state.lock().expect("leg mutex poisoned");
        state.route_set = record_route.iter().rev().cloned().collect();
        state.loose_route = state.route_set.first().is_none_or(route_is_loose);
        if target.is_some() {
            state.remote_target = target;
        }
    }

    /// Applies a dialog-creating response's route set while ordering its
    /// remote-target update against target refreshes already applied to this
    /// leg.
    pub(crate) fn client_route_ordered(
        &self,
        record_route: &[RouteEntry],
        target: Option<Url>,
        cseq: Option<u32>,
    ) {
        let mut state = self.state.lock().expect("leg mutex poisoned");
        state.route_set = record_route.iter().rev().cloned().collect();
        state.loose_route = state.route_set.first().is_none_or(route_is_loose);
        if let Some(target) = target {
            if target_update_is_fresh(state.target_update_cseq, cseq) {
                state.remote_target = Some(target);
                if let Some(cseq) = cseq {
                    state.target_update_cseq = Some(cseq);
                }
            }
        }
    }

    /// Installs a route set learned by a UAS from Record-Route headers in the
    /// request. RFC 3261 Section 12.1.1 preserves the request order for the
    /// server route set.
    pub fn server_route(&self, record_route: &[RouteEntry], target: Option<Url>) {
        let mut state = self.state.lock().expect("leg mutex poisoned");
        state.route_set = record_route.to_vec();
        state.loose_route = state.route_set.first().is_none_or(route_is_loose);
        if target.is_some() {
            state.remote_target = target;
        }
    }

    /// Records the CSeq of an incoming in-dialog request. Lower/equal values
    /// are retained by the caller as out-of-order or retransmitted requests.
    pub fn observe_remote_cseq(&self, cseq: u32) {
        let mut state = self.state.lock().expect("leg mutex poisoned");
        state.remote_cseq = Some(state.remote_cseq.map_or(cseq, |old| old.max(cseq)));
    }

    /// Returns whether `cseq` is a fresh in-dialog peer sequence number.
    #[must_use]
    pub fn is_fresh_remote_cseq(&self, cseq: u32) -> bool {
        self.state
            .lock()
            .expect("leg mutex poisoned")
            .remote_cseq
            .is_none_or(|old| cseq > old)
    }

    /// Builds a complete in-dialog request, including From, To, Call-ID,
    /// CSeq, Max-Forwards, and Route headers.
    ///
    /// ACK and CANCEL reuse the current leg sequence number; all other methods
    /// increment it. With loose routing the Request-URI is the remote target
    /// and the whole route set is emitted in Route headers. Strict routing
    /// uses the first route as Request-URI, moves the remaining route set
    /// forward, and appends the remote target as the final Route entry.
    pub fn build_request(&self, method: SipMethod, config: &NtaConfig) -> Result<SipMessage> {
        let mut state = self.state.lock().expect("leg mutex poisoned");
        let local = state.local.clone().ok_or(NtaError::InvalidMessage(
            "leg has no local address".to_owned(),
        ))?;
        let remote = state.remote.clone().ok_or(NtaError::InvalidMessage(
            "leg has no remote address".to_owned(),
        ))?;

        let mut routes = if config.preload_route {
            state.route_set.clone()
        } else {
            Vec::new()
        };
        let target = state
            .remote_target
            .clone()
            .unwrap_or_else(|| (*remote.url).clone());
        let request_uri;
        if routes.is_empty() || state.loose_route {
            request_uri = target;
        } else {
            let first = routes.remove(0);
            request_uri = *first.url;
            if !target.host.as_deref().unwrap_or_default().is_empty() {
                routes.push(NameAddr {
                    display: None,
                    url: Box::new(target),
                    params: Vec::new(),
                    comment: None,
                });
            }
        }

        let sequence = match method {
            SipMethod::Ack | SipMethod::Cancel => state.local_cseq,
            _ => {
                state.local_cseq = state.local_cseq.wrapping_add(1).max(1);
                state.local_cseq
            }
        };

        let mut message = SipMessage::request(method.clone(), request_uri);
        message.set_typed_header("From", SipHeaderValue::From(Box::new(local)));
        message.set_typed_header("To", SipHeaderValue::To(Box::new(remote)));
        message.set_typed_header(
            "Call-ID",
            SipHeaderValue::CallId(CallId {
                id: self
                    .id
                    .lock()
                    .expect("leg mutex poisoned")
                    .call_id
                    .as_slice()
                    .into(),
            }),
        );
        message.set_typed_header("CSeq", SipHeaderValue::CSeq(CSeq { sequence, method }));
        message.set_typed_header(
            "Max-Forwards",
            SipHeaderValue::MaxForwards(MaxForwards(config.max_forwards)),
        );
        if !routes.is_empty() {
            message.set_typed_header("Route", SipHeaderValue::Route(routes));
        }
        if let Some(user_agent) = &config.user_agent {
            message.set_typed_header(
                "User-Agent",
                SipHeaderValue::UserAgent(TextValue(user_agent.as_bytes().into())),
            );
        }
        message.set_typed_header(
            "Content-Length",
            SipHeaderValue::ContentLength(ContentLength(0)),
        );
        Ok(message)
    }
}

fn initial_cseq() -> u32 {
    let mut random = [0_u8; 4];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut random);
    (u32::from_be_bytes(random) & 0x7fff_ffff).max(1)
}

fn set_tag(addr: &mut Addr, tag: &[u8]) {
    addr.params.retain(|param| {
        !param
            .iter()
            .take_while(|byte| **byte != b'=')
            .copied()
            .collect::<Vec<u8>>()
            .eq_ignore_ascii_case(b"tag")
    });
    let mut param = MsgParam::from_slice(b"tag=");
    param.extend_from_slice(tag);
    addr.params.push(param);
    addr.tag = Some(MsgParam::from_slice(tag));
}

fn route_is_loose(entry: &RouteEntry) -> bool {
    entry.url.params.as_deref().is_some_and(|params| {
        params
            .split(';')
            .any(|param| param.eq_ignore_ascii_case("lr"))
    })
}

fn target_update_is_fresh(current: Option<u32>, incoming: Option<u32>) -> bool {
    match (current, incoming) {
        (_, None) | (None, Some(_)) => true,
        (Some(current), Some(incoming)) => incoming >= current,
    }
}

fn tags_match(expected: &Option<MsgParam>, actual: Option<&MsgParam>) -> bool {
    expected.as_ref().map(|tag| tag.as_slice()) == actual.map(|tag| tag.as_slice())
}

/// A synchronized table of dialog and destination legs.
#[derive(Debug, Default)]
pub struct LegTable {
    exact: Mutex<Vec<Leg>>,
    destinations: Mutex<Vec<Leg>>,
}

impl LegTable {
    /// Creates an empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a dialog leg. No-dialog destination legs are stored in the
    /// URI fallback list.
    pub fn insert(&self, leg: Leg) {
        if leg.id().call_id.is_empty() {
            self.destinations
                .lock()
                .expect("leg table mutex poisoned")
                .push(leg);
        } else {
            let mut exact = self.exact.lock().expect("leg table mutex poisoned");
            let id = leg.id();
            exact.retain(|existing| existing.id() != id);
            exact.push(leg);
        }
    }

    pub(crate) fn find_dialog_identity(
        &self,
        call_id: &[u8],
        local_tag: Option<&[u8]>,
        remote_tag: Option<&[u8]>,
    ) -> Option<Leg> {
        let exact = self.exact.lock().expect("leg table mutex poisoned");
        let exact_id = LegId::new(
            call_id.to_vec(),
            local_tag.map(MsgParam::from_slice),
            remote_tag.map(MsgParam::from_slice),
        );
        if let Some(leg) = exact.iter().find(|leg| leg.id() == exact_id) {
            return Some(leg.clone());
        }
        exact
            .iter()
            .find(|leg| {
                let id = leg.id();
                id.call_id == call_id
                    && id.local_tag.as_deref() == local_tag
                    && id.remote_tag.is_none()
            })
            .cloned()
    }

    /// Removes a leg by exact identity.
    pub fn remove(&self, id: &LegId) -> Option<Leg> {
        let mut exact = self.exact.lock().expect("leg table mutex poisoned");
        let index = exact.iter().position(|leg| leg.id() == *id)?;
        Some(exact.remove(index))
    }

    /// Finds an exact or transitional dialog leg for an incoming request,
    /// without considering no-dialog destination legs.
    ///
    /// Exact `(Call-ID, local-tag, remote-tag)` matching is preferred. As a
    /// transitional early-dialog fallback, a leg with the same local tag and
    /// no remote tag also matches.
    #[must_use]
    pub fn match_dialog(&self, request: &SipMessage) -> Option<Leg> {
        let call_id = request.call_id().map(|call_id| call_id.id.clone())?;
        let remote_tag = request.from().and_then(|from| from.tag.clone());
        let local_tag = request.to().and_then(|to| to.tag.clone());
        let exact_id = LegId::new(call_id.clone(), local_tag.clone(), remote_tag.clone());
        if let Some(leg) = self
            .exact
            .lock()
            .expect("leg table mutex poisoned")
            .iter()
            .find(|leg| leg.id() == exact_id)
            .cloned()
        {
            return Some(leg);
        }

        let early_id = LegId::new(call_id.clone(), local_tag.clone(), None);
        if let Some(leg) = self
            .exact
            .lock()
            .expect("leg table mutex poisoned")
            .iter()
            .find(|leg| leg.id() == early_id)
            .cloned()
        {
            return Some(leg);
        }

        // Be liberal for peers that reverse or omit one tag while keeping
        // the dialog-identifying local tag intact.
        for leg in self.exact.lock().expect("leg table mutex poisoned").iter() {
            let leg_id = leg.id();
            if leg_id.call_id == call_id
                && tags_match(&leg_id.local_tag, local_tag.as_ref())
                && (leg_id.remote_tag.is_none() || leg_id.remote_tag == remote_tag)
            {
                return Some(leg.clone());
            }
        }
        None
    }

    /// Finds the best leg for an incoming request.
    ///
    /// Dialog matching is preferred. If no dialog key matches, destination
    /// legs are matched by Request-URI and optional method.
    #[must_use]
    pub fn match_request(&self, request: &SipMessage) -> Option<Leg> {
        if let Some(leg) = self.match_dialog(request) {
            return Some(leg);
        }
        let uri = request.request_line().map(|line| line.uri.clone());
        let method = request.cseq().map(|cseq| cseq.method.clone());
        self.destinations
            .lock()
            .expect("leg table mutex poisoned")
            .iter()
            .find(|leg| {
                let state = leg.state.lock().expect("leg mutex poisoned");
                let url_matches =
                    state
                        .match_url
                        .as_ref()
                        .zip(uri.as_ref())
                        .is_some_and(|(expected, actual)| {
                            url_cmp(expected, actual) == std::cmp::Ordering::Equal
                        });
                let method_matches = state
                    .match_method
                    .as_ref()
                    .is_none_or(|expected| Some(expected) == method.as_ref());
                url_matches && method_matches
            })
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> Addr {
        Addr::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn dialog_leg_builds_in_dialog_request_and_increments_cseq() {
        let local = addr("<sip:a@example.com>;tag=local");
        let remote = addr("<sip:b@example.com>;tag=remote");
        let leg = Leg::new_dialog(local, remote, b"call".to_vec());
        let config = NtaConfig::fast_test();
        let first = leg.build_request(SipMethod::Invite, &config).unwrap();
        let second = leg.build_request(SipMethod::Bye, &config).unwrap();
        assert_eq!(
            first.cseq().unwrap().sequence + 1,
            second.cseq().unwrap().sequence
        );
        assert_eq!(first.from().unwrap().tag.as_deref(), Some(&b"local"[..]));
        assert_eq!(first.to().unwrap().tag.as_deref(), Some(&b"remote"[..]));
    }

    #[test]
    fn client_reverses_response_record_route_and_server_preserves_request_order() {
        let first = NameAddr::parse(b"<sip:p2.example;lr>").unwrap();
        let second = NameAddr::parse(b"<sip:p1.example;lr>").unwrap();
        let wire_order = vec![first, second];
        let local = addr("<sip:b@example.com>;tag=local");
        let remote = addr("<sip:a@example.com>;tag=remote");
        let client = Leg::new_dialog(local.clone(), remote.clone(), b"client-call".to_vec());
        client.client_route(&wire_order, None);
        assert_eq!(
            client
                .route_set()
                .iter()
                .map(|route| route.url.to_string())
                .collect::<Vec<_>>(),
            vec!["sip:p1.example;lr", "sip:p2.example;lr"]
        );
        let server = Leg::new_dialog(local, remote, b"server-call".to_vec());
        server.server_route(&wire_order, None);
        assert_eq!(
            server
                .route_set()
                .iter()
                .map(|route| route.url.to_string())
                .collect::<Vec<_>>(),
            vec!["sip:p2.example;lr", "sip:p1.example;lr"]
        );
    }

    #[test]
    fn strict_route_moves_first_route_to_request_uri() {
        let local = addr("<sip:a@example.com>;tag=local");
        let remote = addr("<sip:b@example.com>;tag=remote");
        let leg = Leg::new_dialog(local, remote, b"call".to_vec());
        let route = NameAddr::parse(b"<sip:strict.example>").unwrap();
        let target = Url::parse("sip:b@client.example").unwrap();
        leg.client_route(std::slice::from_ref(&route), Some(target));
        let strict = leg.clone();
        strict.state.lock().expect("leg mutex poisoned").loose_route = false;
        let request = strict
            .build_request(SipMethod::Bye, &NtaConfig::fast_test())
            .unwrap();
        assert_eq!(
            request.request_line().unwrap().uri.to_string(),
            "sip:strict.example"
        );
        assert!(!request.routes().is_empty());
    }

    #[test]
    fn setting_tags_updates_dialog_matching_identity() {
        let table = LegTable::new();
        let mut local = addr("<sip:b@example.com>");
        local.tag = None;
        local.params.retain(|param| !param.starts_with(b"tag="));
        let mut remote = addr("<sip:a@example.com>");
        remote.tag = None;
        remote.params.retain(|param| !param.starts_with(b"tag="));
        let leg = Leg::new_dialog(local, remote, b"tagless-call".to_vec());
        table.insert(leg.clone());
        leg.set_local_tag(b"local".to_vec());
        leg.set_remote(addr("<sip:a@example.com>;tag=remote"));

        let request = SipMessage::parse(
            "BYE sip:b@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP h;branch=z9hG4bKx\r\n\
             From: <sip:a@example.com>;tag=remote\r\n\
             To: <sip:b@example.com>;tag=local\r\n\
             Call-ID: tagless-call\r\n\
             CSeq: 5 BYE\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(table.match_request(&request).unwrap().id(), leg.id());
    }

    #[test]
    fn table_matches_exact_dialog_and_uri_destination() {
        let table = LegTable::new();
        let local = addr("<sip:b@example.com>;tag=local");
        let remote = addr("<sip:a@example.com>;tag=remote");
        let leg = Leg::new_dialog(local, remote, b"call".to_vec());
        table.insert(leg.clone());

        let request = SipMessage::parse(
            "BYE sip:b@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP h;branch=z9hG4bKx\r\n\
             From: <sip:a@example.com>;tag=remote\r\n\
             To: <sip:b@example.com>;tag=local\r\n\
             Call-ID: call\r\n\
             CSeq: 5 BYE\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(table.match_request(&request).unwrap().id(), leg.id());

        let destination =
            Leg::new_destination(Url::parse("sip:service@example.com").unwrap(), None);
        table.insert(destination.clone());
        let options = SipMessage::parse(
            "OPTIONS sip:service@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP h;branch=z9hG4bKx\r\n\
             From: <sip:a@example.com>;tag=x\r\n\
             To: <sip:service@example.com>\r\n\
             Call-ID: other\r\n\
             CSeq: 1 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        assert!(table.match_request(&options).is_some());
    }
}
