//! Event package and payload-view state.
//!
//! Upstream NEA separates an event into primary content-type views and fake
//! or private views. The Rust port keeps that distinction explicit with
//! [`PayloadAudience`]: authorized watchers use `Authorized` views, while
//! pending or politely blocked watchers can receive a separate `Pending`
//! view. When only one audience has a view for a negotiated format, the
//! available view is used as upstream does for incomplete fake/view chains.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;

use crate::error::{NeaError, Result};

/// Audience for a payload view.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum PayloadAudience {
    /// Full payload for authorized/active watchers.
    Authorized,
    /// Restricted or placeholder payload for pending watchers.
    Pending,
}

/// Event-package configuration used to register an event on a server.
///
/// Expiration values are delta seconds. `throttle` is the default minimum
/// interval between notifications, and `min_throttle` is the lowest subscriber
/// proposal the server accepts without clamping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventPackage {
    /// Event package or template-package name, for example `presence` or
    /// `presence.winfo`.
    pub name: String,
    /// Default payload media type.
    pub content_type: String,
    /// Additional supported media types. The default content type is always
    /// considered supported even when omitted here.
    pub accept: Vec<String>,
    /// Default subscription lifetime when SUBSCRIBE has no `Expires` header.
    pub default_expires: u32,
    /// Minimum nonzero accepted subscription lifetime.
    pub min_expires: u32,
    /// Maximum granted subscription lifetime.
    pub max_expires: u32,
    /// Whether overlapping payload updates are queued so every revision is
    /// eventually notified rather than collapsed to the newest revision.
    pub reliable: bool,
    /// Default minimum interval between notifications.
    pub throttle: Duration,
    /// Minimum accepted subscriber throttle.
    pub min_throttle: Duration,
    /// Initial authorized payload.
    pub payload: Option<Bytes>,
    /// Initial application-visible payload version.
    pub version: u32,
    /// Optional entity tag for the initial payload.
    pub etag: Option<String>,
    /// Optional initial pending/fake payload. When present it uses the default
    /// content type and starts with the same application version.
    pub pending_payload: Option<Bytes>,
}

impl EventPackage {
    /// Creates a package using Sofia-SIP's default expiration and throttle
    /// values: 15 minutes minimum, one hour default, 24 hours maximum, and a
    /// five-second throttle.
    #[must_use]
    pub fn new(name: impl Into<String>, content_type: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            content_type: content_type.into(),
            accept: Vec::new(),
            default_expires: 3600,
            min_expires: 15 * 60,
            max_expires: 24 * 60 * 60,
            reliable: false,
            throttle: Duration::from_secs(5),
            min_throttle: Duration::from_secs(5),
            payload: None,
            version: 0,
            etag: None,
            pending_payload: None,
        }
    }

    /// Creates a package using event-package defaults appropriate for fast
    /// loopback tests: one second minimum, two seconds default, four seconds
    /// maximum, and a twenty-millisecond throttle.
    #[must_use]
    pub fn fast_test(name: impl Into<String>, content_type: impl Into<String>) -> Self {
        Self {
            default_expires: 2,
            min_expires: 1,
            max_expires: 4,
            throttle: Duration::from_millis(20),
            min_throttle: Duration::ZERO,
            ..Self::new(name, content_type)
        }
    }

    /// Sets expiration bounds.
    #[must_use]
    pub fn with_expires(mut self, min: u32, default: u32, max: u32) -> Self {
        self.min_expires = min;
        self.default_expires = default;
        self.max_expires = max;
        self
    }

    /// Sets throttle bounds.
    #[must_use]
    pub fn with_throttle(mut self, throttle: Duration, min_throttle: Duration) -> Self {
        self.throttle = throttle;
        self.min_throttle = min_throttle;
        self
    }

    /// Sets the initial authorized payload.
    #[must_use]
    pub fn with_payload(mut self, payload: impl Into<Bytes>) -> Self {
        self.payload = Some(payload.into());
        self
    }

    /// Sets the initial pending/fake payload.
    #[must_use]
    pub fn with_pending_payload(mut self, payload: impl Into<Bytes>) -> Self {
        self.pending_payload = Some(payload.into());
        self
    }

    /// Sets the application payload version.
    #[must_use]
    pub fn with_version(mut self, version: u32) -> Self {
        self.version = version;
        self
    }

    /// Sets the payload entity tag.
    #[must_use]
    pub fn with_etag(mut self, etag: impl Into<String>) -> Self {
        self.etag = Some(etag.into());
        self
    }

    /// Adds an accepted media type.
    #[must_use]
    pub fn with_accept(mut self, content_type: impl Into<String>) -> Self {
        self.accept.push(content_type.into());
        self
    }

    /// Enables reliable per-revision notification.
    #[must_use]
    pub fn reliable(mut self, reliable: bool) -> Self {
        self.reliable = reliable;
        self
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(NeaError::InvalidEventPackage(
                "event package name is empty".to_owned(),
            ));
        }
        if self.content_type.trim().is_empty() || !self.content_type.contains('/') {
            return Err(NeaError::InvalidEventPackage(format!(
                "default content type '{}' is not a media type",
                self.content_type
            )));
        }
        if self.min_expires > self.default_expires || self.default_expires > self.max_expires {
            return Err(NeaError::InvalidEventPackage(format!(
                "invalid expiration range {}..{}..{}",
                self.min_expires, self.default_expires, self.max_expires
            )));
        }
        if self.throttle < self.min_throttle {
            return Err(NeaError::InvalidEventPackage(
                "default throttle is below minimum throttle".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Immutable snapshot of one event payload view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventView {
    /// Payload media type.
    pub content_type: String,
    /// View audience.
    pub audience: PayloadAudience,
    /// Current payload, if one has been set.
    pub payload: Option<Bytes>,
    /// Application-visible payload version.
    pub version: u32,
    /// Optional payload entity tag.
    pub etag: Option<String>,
    /// Internal monotonically increasing event revision.
    pub revision: u64,
    /// Whether revisions are reliably queued.
    pub reliable: bool,
    /// Default notification throttle.
    pub throttle: Duration,
    /// Minimum notification throttle.
    pub min_throttle: Duration,
}

/// Payload update applied through `NeaServer::update_event`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventUpdate {
    /// Payload media type.
    pub content_type: String,
    /// New payload. `None` clears the payload while still creating a revision.
    pub payload: Option<Bytes>,
    /// Application-visible payload version. When absent the previous version
    /// is preserved, matching upstream NEA's application-controlled versions.
    pub version: Option<u32>,
    /// Optional entity tag replacing the previous tag.
    pub etag: Option<String>,
    /// Audience whose view is updated.
    pub audience: PayloadAudience,
    /// Optional reliable-flag override for this view.
    pub reliable: Option<bool>,
    /// Optional throttle override for this view.
    pub throttle: Option<Duration>,
    /// Optional minimum-throttle override for this view.
    pub min_throttle: Option<Duration>,
}

impl EventUpdate {
    /// Creates an authorized-view payload update.
    #[must_use]
    pub fn payload(content_type: impl Into<String>, payload: impl Into<Bytes>) -> Self {
        Self {
            content_type: content_type.into(),
            payload: Some(payload.into()),
            version: None,
            etag: None,
            audience: PayloadAudience::Authorized,
            reliable: None,
            throttle: None,
            min_throttle: None,
        }
    }

    /// Creates a pending/fake-view payload update.
    #[must_use]
    pub fn pending_payload(content_type: impl Into<String>, payload: impl Into<Bytes>) -> Self {
        Self {
            audience: PayloadAudience::Pending,
            ..Self::payload(content_type, payload)
        }
    }

    /// Sets the application version.
    #[must_use]
    pub fn with_version(mut self, version: u32) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets the entity tag.
    #[must_use]
    pub fn with_etag(mut self, etag: impl Into<String>) -> Self {
        self.etag = Some(etag.into());
        self
    }
}

#[derive(Clone, Debug)]
pub(crate) struct EventRevision {
    pub(crate) sequence: u64,
    pub(crate) content_type: String,
    pub(crate) payload: Option<Bytes>,
    pub(crate) version: u32,
    pub(crate) etag: Option<String>,
}

#[derive(Clone, Debug)]
struct EventViewState {
    audience: PayloadAudience,
    current: EventRevision,
    reliable: bool,
    throttle: Duration,
    min_throttle: Duration,
    revisions: VecDeque<EventRevision>,
}

impl EventViewState {
    fn new(
        audience: PayloadAudience,
        revision: EventRevision,
        reliable: bool,
        throttle: Duration,
        min_throttle: Duration,
    ) -> Self {
        let mut revisions = VecDeque::new();
        revisions.push_back(revision.clone());
        Self {
            audience,
            current: revision,
            reliable,
            throttle,
            min_throttle,
            revisions,
        }
    }

    fn snapshot(&self) -> EventView {
        EventView {
            content_type: self.current.content_type.clone(),
            audience: self.audience,
            payload: self.current.payload.clone(),
            version: self.current.version,
            etag: self.current.etag.clone(),
            revision: self.current.sequence,
            reliable: self.reliable,
            throttle: self.throttle,
            min_throttle: self.min_throttle,
        }
    }

    fn select_after(&self, sequence: u64) -> EventRevision {
        // A zero cursor belongs to a new subscription. Its initial NOTIFY
        // carries the current state rather than replaying revisions published
        // before the subscription existed.
        if self.reliable && sequence != 0 {
            self.revisions
                .iter()
                .find(|revision| revision.sequence > sequence)
                .cloned()
                .unwrap_or_else(|| self.current.clone())
        } else {
            self.current.clone()
        }
    }

    fn prune_reliable(&mut self, delivered_through: u64) {
        if !self.reliable {
            return;
        }
        while self
            .revisions
            .front()
            .is_some_and(|revision| revision.sequence <= delivered_through)
        {
            self.revisions.pop_front();
        }
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct ViewKey {
    content_type: String,
    audience: PayloadAudience,
}

impl ViewKey {
    fn new(content_type: &str, audience: PayloadAudience) -> Self {
        Self {
            content_type: content_type.to_ascii_lowercase(),
            audience,
        }
    }
}

#[derive(Debug)]
struct EventState {
    name: String,
    default_content_type: String,
    accept: Vec<String>,
    default_expires: u32,
    min_expires: u32,
    max_expires: u32,
    reliable: bool,
    throttle: Duration,
    min_throttle: Duration,
    update_sequence: u64,
    views: HashMap<ViewKey, EventViewState>,
}

/// Registered event package handle.
///
/// Cloning this handle is cheap; all clones refer to the same synchronized
/// event state owned by the server.
#[derive(Clone, Debug)]
pub struct NeaEvent {
    pub(crate) inner: Arc<EventStateHandle>,
}

#[derive(Debug)]
pub(crate) struct EventStateHandle {
    state: Mutex<EventState>,
}

impl NeaEvent {
    pub(crate) fn create(package: EventPackage) -> Result<Self> {
        package.validate()?;
        let mut views = HashMap::new();
        let mut update_sequence = 0;

        let authorized_revision = EventRevision {
            sequence: 1,
            content_type: package.content_type.clone(),
            payload: package.payload.clone(),
            version: package.version,
            etag: package.etag.clone(),
        };
        update_sequence = update_sequence.max(authorized_revision.sequence);
        views.insert(
            ViewKey::new(&package.content_type, PayloadAudience::Authorized),
            EventViewState::new(
                PayloadAudience::Authorized,
                authorized_revision,
                package.reliable,
                package.throttle,
                package.min_throttle,
            ),
        );

        if package.pending_payload.is_some() {
            let pending_revision = EventRevision {
                sequence: 1,
                content_type: package.content_type.clone(),
                payload: package.pending_payload.clone(),
                version: package.version,
                etag: package.etag.clone(),
            };
            views.insert(
                ViewKey::new(&package.content_type, PayloadAudience::Pending),
                EventViewState::new(
                    PayloadAudience::Pending,
                    pending_revision,
                    package.reliable,
                    package.throttle,
                    package.min_throttle,
                ),
            );
        }

        for content_type in &package.accept {
            if content_type.eq_ignore_ascii_case(&package.content_type) {
                continue;
            }
            let revision = EventRevision {
                sequence: 1,
                content_type: content_type.clone(),
                payload: None,
                version: package.version,
                etag: None,
            };
            views.insert(
                ViewKey::new(content_type, PayloadAudience::Authorized),
                EventViewState::new(
                    PayloadAudience::Authorized,
                    revision,
                    package.reliable,
                    package.throttle,
                    package.min_throttle,
                ),
            );
        }

        let mut accept = package.accept.clone();
        if !accept
            .iter()
            .any(|content_type| content_type.eq_ignore_ascii_case(&package.content_type))
        {
            accept.insert(0, package.content_type.clone());
        }

        Ok(Self {
            inner: Arc::new(EventStateHandle {
                state: Mutex::new(EventState {
                    name: package.name,
                    default_content_type: package.content_type,
                    accept,
                    default_expires: package.default_expires,
                    min_expires: package.min_expires,
                    max_expires: package.max_expires,
                    reliable: package.reliable,
                    throttle: package.throttle,
                    min_throttle: package.min_throttle,
                    update_sequence,
                    views,
                }),
            }),
        })
    }

    /// Event package name.
    #[must_use]
    pub fn name(&self) -> String {
        self.state().name.clone()
    }

    /// Default payload content type.
    #[must_use]
    pub fn content_type(&self) -> String {
        self.state().default_content_type.clone()
    }

    /// Supported payload content types used in `Accept`/`406` processing.
    #[must_use]
    pub fn accept(&self) -> Vec<String> {
        self.state().accept.clone()
    }

    /// Default subscription lifetime in seconds.
    #[must_use]
    pub fn default_expires(&self) -> u32 {
        self.state().default_expires
    }

    /// Minimum nonzero subscription lifetime in seconds.
    #[must_use]
    pub fn min_expires(&self) -> u32 {
        self.state().min_expires
    }

    /// Maximum subscription lifetime in seconds.
    #[must_use]
    pub fn max_expires(&self) -> u32 {
        self.state().max_expires
    }

    /// Default reliable-notification behavior.
    #[must_use]
    pub fn reliable(&self) -> bool {
        self.state().reliable
    }

    /// Default notification throttle.
    #[must_use]
    pub fn throttle(&self) -> Duration {
        self.state().throttle
    }

    /// Minimum subscriber-proposed notification throttle.
    #[must_use]
    pub fn min_throttle(&self) -> Duration {
        self.state().min_throttle
    }

    /// Returns a snapshot of the event package including the current default
    /// authorized payload, version, and entity tag.
    #[must_use]
    pub fn package(&self) -> EventPackage {
        let state = self.state();
        let key = ViewKey::new(&state.default_content_type, PayloadAudience::Authorized);
        let view = state.views.get(&key);
        EventPackage {
            name: state.name.clone(),
            content_type: state.default_content_type.clone(),
            accept: state.accept.clone(),
            default_expires: state.default_expires,
            min_expires: state.min_expires,
            max_expires: state.max_expires,
            reliable: state.reliable,
            throttle: state.throttle,
            min_throttle: state.min_throttle,
            payload: view.and_then(|view| view.current.payload.clone()),
            version: view.map_or(0, |view| view.current.version),
            etag: view.and_then(|view| view.current.etag.clone()),
            pending_payload: state
                .views
                .get(&ViewKey::new(
                    &state.default_content_type,
                    PayloadAudience::Pending,
                ))
                .and_then(|view| view.current.payload.clone()),
        }
    }

    /// Returns snapshots of all payload views.
    #[must_use]
    pub fn views(&self) -> Vec<EventView> {
        self.state()
            .views
            .values()
            .map(EventViewState::snapshot)
            .collect()
    }

    /// Returns the current payload for a view, falling back from a pending
    /// view to the authorized view for the same content type.
    #[must_use]
    pub fn payload(&self, content_type: Option<&str>, audience: PayloadAudience) -> Option<Bytes> {
        self.select_view_state(content_type, audience)
            .and_then(|view| view.current.payload.clone())
    }

    /// Returns the current application version for a view.
    #[must_use]
    pub fn version(&self, content_type: Option<&str>, audience: PayloadAudience) -> u32 {
        self.select_view_state(content_type, audience)
            .map_or(0, |view| view.current.version)
    }

    /// Returns the current entity tag for a view.
    #[must_use]
    pub fn etag(&self, content_type: Option<&str>, audience: PayloadAudience) -> Option<String> {
        self.select_view_state(content_type, audience)
            .and_then(|view| view.current.etag.clone())
    }

    pub(crate) fn update(&self, update: EventUpdate) -> Result<bool> {
        if update.content_type.trim().is_empty() || !update.content_type.contains('/') {
            return Err(NeaError::InvalidEventPackage(format!(
                "content type '{}' is not a media type",
                update.content_type
            )));
        }
        let mut state = self.locked_state();
        let key = ViewKey::new(&update.content_type, update.audience);
        if !state
            .accept
            .iter()
            .any(|content_type| content_type.eq_ignore_ascii_case(&update.content_type))
        {
            state.accept.push(update.content_type.clone());
        }

        if state.views.contains_key(&key) {
            let (next_version, unchanged) = {
                let view = state.views.get(&key).expect("view existence checked");
                let next_version = update.version.unwrap_or(view.current.version);
                let unchanged = view.current.payload == update.payload
                    && view.current.version == next_version
                    && view.current.etag == update.etag;
                (next_version, unchanged)
            };
            if unchanged {
                return Ok(false);
            }
            state.update_sequence = state.update_sequence.saturating_add(1);
            let sequence = state.update_sequence;
            let revision = EventRevision {
                sequence,
                content_type: update.content_type.clone(),
                payload: update.payload,
                version: next_version,
                etag: update.etag,
            };
            let view = state.views.get_mut(&key).expect("view existence checked");
            view.current = revision.clone();
            if let Some(reliable) = update.reliable {
                view.reliable = reliable;
            }
            if let Some(throttle) = update.throttle {
                view.throttle = throttle;
            }
            if let Some(min_throttle) = update.min_throttle {
                view.min_throttle = min_throttle;
            }
            if view.reliable {
                view.revisions.push_back(revision);
            } else {
                view.revisions.clear();
                view.revisions.push_back(revision);
            }
            Ok(true)
        } else {
            state.update_sequence = state.update_sequence.saturating_add(1);
            let sequence = state.update_sequence;
            let revision = EventRevision {
                sequence,
                content_type: update.content_type.clone(),
                payload: update.payload,
                version: update.version.unwrap_or(0),
                etag: update.etag,
            };
            let view = EventViewState::new(
                update.audience,
                revision,
                update.reliable.unwrap_or(state.reliable),
                update.throttle.unwrap_or(state.throttle),
                update.min_throttle.unwrap_or(state.min_throttle),
            );
            state.views.insert(key, view);
            Ok(true)
        }
    }

    pub(crate) fn select_revision(
        &self,
        content_type: &str,
        audience: PayloadAudience,
        after_sequence: u64,
    ) -> Option<(EventRevision, bool, Duration, Duration, PayloadAudience)> {
        let state = self.state();
        let view = select_view_in(&state, content_type, audience)?;
        Some((
            view.select_after(after_sequence),
            view.reliable,
            view.throttle,
            view.min_throttle,
            view.audience,
        ))
    }

    pub(crate) fn prune_reliable(&self, delivered: &[(String, PayloadAudience, u64)]) {
        let mut state = self.locked_state();
        for (key, view) in &mut state.views {
            let delivered_through = delivered
                .iter()
                .find(|(content_type, audience, _)| {
                    key.audience == *audience && key.content_type.eq_ignore_ascii_case(content_type)
                })
                .map(|(_, _, sequence)| *sequence)
                // Views without live subscribers do not need their history:
                // a future subscriber starts from the current revision rather
                // than replaying updates published before it subscribed.
                .unwrap_or(u64::MAX);
            view.prune_reliable(delivered_through);
        }
    }

    pub(crate) fn accepted_types(&self) -> Vec<String> {
        let state = self.state();
        let mut accepted = state.accept.clone();
        for key in state.views.keys() {
            if !accepted
                .iter()
                .any(|content_type| content_type.eq_ignore_ascii_case(&key.content_type))
            {
                accepted.push(key.content_type.clone());
            }
        }
        accepted
    }

    #[cfg(test)]
    pub(crate) fn latest_sequence(&self) -> u64 {
        self.state().update_sequence
    }

    fn select_view_state(
        &self,
        content_type: Option<&str>,
        audience: PayloadAudience,
    ) -> Option<EventViewState> {
        let state = self.state();
        let default = state.default_content_type.clone();
        select_view_in(&state, content_type.unwrap_or(&default), audience).cloned()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, EventState> {
        self.locked_state()
    }

    fn locked_state(&self) -> std::sync::MutexGuard<'_, EventState> {
        self.inner.state.lock().expect("nea event mutex poisoned")
    }
}

fn select_view_in<'a>(
    state: &'a EventState,
    content_type: &str,
    audience: PayloadAudience,
) -> Option<&'a EventViewState> {
    let requested = ViewKey::new(content_type, audience);
    if let Some(view) = state.views.get(&requested) {
        return Some(view);
    }
    let fallback_audience = match audience {
        PayloadAudience::Pending => PayloadAudience::Authorized,
        PayloadAudience::Authorized => PayloadAudience::Pending,
    };
    state
        .views
        .get(&ViewKey::new(content_type, fallback_audience))
}

/// Returns whether a concrete media type matches an Accept media range.
pub(crate) fn media_range_matches(content_type: &str, range: &str) -> bool {
    let content_type = content_type.split(';').next().unwrap_or("").trim();
    let range = range.split(';').next().unwrap_or("").trim();
    if range == "*/*" {
        return true;
    }
    let Some((range_type, range_subtype)) = range.split_once('/') else {
        return false;
    };
    let Some((main_type, subtype)) = content_type.split_once('/') else {
        return false;
    };
    main_type.eq_ignore_ascii_case(range_type)
        && (range_subtype == "*" || subtype.eq_ignore_ascii_case(range_subtype))
}

/// Returns Sofia-SIP's default MIME type for well-known event packages.
#[must_use]
pub fn default_content_type(event: &str) -> Option<&'static str> {
    let template = event.rsplit('.').next();
    if event == "presence" {
        Some("application/pidf+xml")
    } else if event == "cpl" {
        Some("application/cpl+xml")
    } else if event == "reg" {
        Some("application/reginfo+xml")
    } else if event == "presencelist" {
        Some("application/cpim-plidf+xml")
    } else if event == "message-summary" {
        Some("application/simple-message-summary")
    } else if template == Some("acl") {
        Some("application/vnd.nokia-acl+xml")
    } else if template == Some("winfo") {
        Some("application/watcherinfo+xml")
    } else if template == Some("list") || event == "rlmi" {
        Some("application/rlmi+xml")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_content_types_match_upstream() {
        assert_eq!(
            default_content_type("presence"),
            Some("application/pidf+xml")
        );
        assert_eq!(
            default_content_type("presence.winfo"),
            Some("application/watcherinfo+xml")
        );
        assert_eq!(
            default_content_type("message-summary"),
            Some("application/simple-message-summary")
        );
        assert_eq!(default_content_type("unknown"), None);
    }

    #[test]
    fn package_validation_checks_expiration_range() {
        let package = EventPackage::new("presence", "application/pidf+xml").with_expires(10, 1, 20);
        assert!(NeaEvent::create(package).is_err());
    }

    #[test]
    fn updates_create_revisions_and_pending_fallback() {
        let event = NeaEvent::create(
            EventPackage::fast_test("presence", "application/pidf+xml")
                .with_payload("open")
                .with_version(7),
        )
        .unwrap();
        assert_eq!(
            event.payload(None, PayloadAudience::Pending).as_deref(),
            Some(b"open".as_slice())
        );
        assert!(event
            .update(EventUpdate::pending_payload(
                "application/pidf+xml",
                "pending"
            ))
            .unwrap());
        assert_eq!(
            event.payload(None, PayloadAudience::Pending).as_deref(),
            Some(b"pending".as_slice())
        );
        assert_eq!(
            event.payload(None, PayloadAudience::Authorized).as_deref(),
            Some(b"open".as_slice())
        );
    }

    #[test]
    fn identical_payload_update_is_not_a_new_revision() {
        let event = NeaEvent::create(
            EventPackage::fast_test("presence", "application/pidf+xml")
                .with_payload("open")
                .with_version(1),
        )
        .unwrap();
        let before = event.latest_sequence();
        assert!(!event
            .update(EventUpdate::payload("application/pidf+xml", "open").with_version(1))
            .unwrap());
        assert_eq!(event.latest_sequence(), before);
    }

    #[test]
    fn unwatched_reliable_history_is_pruned() {
        let event = NeaEvent::create(
            EventPackage::fast_test("presence", "application/pidf+xml")
                .with_payload("initial")
                .reliable(true),
        )
        .unwrap();
        event
            .update(EventUpdate::payload("application/pidf+xml", "update-1"))
            .unwrap();
        event
            .update(EventUpdate::payload("application/pidf+xml", "update-2"))
            .unwrap();
        event.prune_reliable(&[]);
        let state = event.locked_state();
        assert!(state.views.values().all(|view| view.revisions.is_empty()));
    }

    #[test]
    fn pending_only_view_is_available_to_authorized_watchers() {
        let event =
            NeaEvent::create(EventPackage::fast_test("presence", "application/pidf+xml")).unwrap();
        event
            .update(EventUpdate::pending_payload(
                "application/x-test+xml",
                "pending-only",
            ))
            .unwrap();
        assert_eq!(
            event
                .payload(Some("application/x-test+xml"), PayloadAudience::Authorized)
                .as_deref(),
            Some(b"pending-only".as_slice())
        );
    }

    #[test]
    fn media_ranges_match_wildcards() {
        assert!(media_range_matches("application/pidf+xml", "*/*"));
        assert!(media_range_matches("application/pidf+xml", "application/*"));
        assert!(media_range_matches(
            "application/pidf+xml",
            "application/pidf+xml"
        ));
        assert!(!media_range_matches("text/plain", "application/*"));
    }
}
