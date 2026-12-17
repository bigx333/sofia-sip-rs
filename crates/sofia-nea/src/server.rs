//! SIP event notifier server built on `sofia-nta`.
//!
//! The server owns an [`NtaAgent`], consumes its incoming-request events, and
//! implements RFC 3265/RFC 6665 SUBSCRIBE processing, watcher authorization,
//! expiration, throttled payload notifications, and shutdown notification.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use sofia_msg::{Accept, ContentType, MsgParam};
use sofia_nta::{IncomingHandle, Leg, NtaAgent, NtaEvent, OutgoingHandle};
use sofia_sip::{
    Addr, Contact, EntityTag, Event, Expires, MinExpires, SipHeaderValue, SipMessage, SipMethod,
    TextValue, TokenList,
};
use tokio::sync::{mpsc, Mutex as TokioMutex};
use tokio::task::JoinHandle;
use tokio::time::{sleep, Instant};
use tracing::{debug, trace, warn};

use crate::error::{NeaError, Result};
use crate::event::{media_range_matches, EventPackage, EventUpdate, NeaEvent, PayloadAudience};
use crate::state::{SubState, SubscriptionState, TerminationReason};
use crate::util::{automatic_contact, parse_contact};

/// Authorization decision applied to a watcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authorization {
    /// Authorize the watcher and transition it to `active`.
    Active,
    /// Keep the watcher pending. `fake` selects the pending/fake payload view
    /// when one exists.
    Pending {
        /// Whether to use the pending/fake payload view.
        fake: bool,
    },
    /// Terminate the watcher with an optional RFC 6665 reason and retry hint.
    Terminated {
        /// Termination reason. `None` omits the reason parameter, as is
        /// normal for a subscriber-initiated unsubscribe.
        reason: Option<TerminationReason>,
        /// Optional retry interval in seconds.
        retry_after: Option<u32>,
    },
}

impl Authorization {
    /// Convenience constructor for `terminated;reason=rejected`.
    #[must_use]
    pub fn rejected() -> Self {
        Self::Terminated {
            reason: Some(TerminationReason::Rejected),
            retry_after: None,
        }
    }
}

/// Information passed to the synchronous watcher-authorization callback.
#[derive(Clone, Debug)]
pub struct WatcherInfo {
    /// Requested event package.
    pub event: String,
    /// Optional event `id` parameter.
    pub event_id: Option<String>,
    /// Subscriber identity from the `From` header.
    pub remote: Addr,
    /// Subscriber contact target, when supplied.
    pub contact: Option<Contact>,
    /// Granted subscription lifetime in seconds.
    pub expires: u32,
    /// Content type of the subscription filter/body.
    pub content_type: Option<String>,
    /// Subscription filter/body.
    pub payload: Bytes,
}

/// Synchronous authorization callback. Returning `None` falls back to
/// [`NeaServerConfig::authorization_policy`]. With the manual policy, the
/// subscription remains pending and can later be authorized through
/// [`NeaServer::authorize`] or [`NeaSubNode::authorize`].
pub type WatcherAuthorizer = Arc<dyn Fn(WatcherInfo) -> Option<Authorization> + Send + Sync>;

/// Built-in authorization policy used when no callback supplies a decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthorizationPolicy {
    /// Automatically activate every watcher.
    Automatic,
    /// Keep watchers pending. This mirrors upstream Sofia-SIP's no-callback
    /// behavior, which sends pending notifications using the fake view when
    /// one is available.
    #[default]
    Pending,
    /// Keep watchers pending and emit
    /// [`ServerEvent::AuthorizationRequired`] so the application can make an
    /// asynchronous decision.
    Manual,
}

/// Server configuration.
#[derive(Clone)]
pub struct NeaServerConfig {
    /// Maximum simultaneous non-terminated subscribers.
    pub max_subscribers: usize,
    /// Contact used in successful SUBSCRIBE responses and NOTIFY requests.
    /// When absent, the first bound transport is converted into a loopback-safe
    /// SIP contact.
    pub contact: Option<String>,
    /// Optional `Server`/`User-Agent` product token suffix.
    pub server_header: Option<String>,
    /// Fallback authorization policy.
    pub authorization_policy: AuthorizationPolicy,
    /// Optional synchronous watcher authorization callback.
    pub authorizer: Option<WatcherAuthorizer>,
    /// Application event channel capacity.
    pub event_channel_capacity: usize,
    /// Expiration/throttle timer granularity.
    pub timer_interval: Duration,
}

impl Default for NeaServerConfig {
    fn default() -> Self {
        Self {
            max_subscribers: 1024,
            contact: None,
            server_header: None,
            authorization_policy: AuthorizationPolicy::Pending,
            authorizer: None,
            event_channel_capacity: 128,
            timer_interval: Duration::from_millis(250),
        }
    }
}

impl NeaServerConfig {
    /// Configuration suitable for loopback tests with one-second expiry
    /// intervals and ten-millisecond expiration/throttle checks.
    #[must_use]
    pub fn fast_test() -> Self {
        Self {
            timer_interval: Duration::from_millis(10),
            ..Self::default()
        }
    }

    /// Sets the authorization policy.
    #[must_use]
    pub fn with_authorization_policy(mut self, policy: AuthorizationPolicy) -> Self {
        self.authorization_policy = policy;
        self
    }

    /// Sets the watcher authorization callback.
    #[must_use]
    pub fn with_authorizer<F>(mut self, authorizer: F) -> Self
    where
        F: Fn(WatcherInfo) -> Option<Authorization> + Send + Sync + 'static,
    {
        self.authorizer = Some(Arc::new(authorizer));
        self
    }

    /// Sets the server contact from a SIP Contact header value such as
    /// `<sip:notifier@127.0.0.1:5060;transport=udp>`.
    #[must_use]
    pub fn with_contact(mut self, contact: impl Into<String>) -> Self {
        self.contact = Some(contact.into());
        self
    }

    fn validate(&self) -> Result<()> {
        if self.max_subscribers == 0 {
            return Err(NeaError::InvalidEventPackage(
                "max_subscribers must be nonzero".to_owned(),
            ));
        }
        if self.timer_interval.is_zero() {
            return Err(NeaError::InvalidEventPackage(
                "timer_interval must be nonzero".to_owned(),
            ));
        }
        if let Some(contact) = &self.contact {
            parse_contact(contact)?;
        }
        Ok(())
    }
}

impl fmt::Debug for NeaServerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NeaServerConfig")
            .field("max_subscribers", &self.max_subscribers)
            .field("contact", &self.contact)
            .field("server_header", &self.server_header)
            .field("authorization_policy", &self.authorization_policy)
            .field(
                "authorizer",
                &self.authorizer.as_ref().map(|_| "<callback>"),
            )
            .field("event_channel_capacity", &self.event_channel_capacity)
            .field("timer_interval", &self.timer_interval)
            .finish()
    }
}

/// Application-visible server events.
#[derive(Clone, Debug)]
pub enum ServerEvent {
    /// A new subscription was created.
    SubscriptionStarted {
        /// Subscriber handle.
        subscription: NeaSubNode,
        /// Watcher details from the SUBSCRIBE request.
        watcher: WatcherInfo,
    },
    /// Manual authorization is required for a pending watcher.
    AuthorizationRequired {
        /// Subscriber handle.
        subscription: NeaSubNode,
        /// Watcher details from the SUBSCRIBE request.
        watcher: WatcherInfo,
    },
    /// A refresh SUBSCRIBE extended the subscription.
    SubscriptionRefreshed {
        /// Subscriber handle.
        subscription: NeaSubNode,
        /// New granted lifetime in seconds.
        expires: u32,
    },
    /// Subscription state changed.
    SubscriptionStateChanged {
        /// Subscriber handle.
        subscription: NeaSubNode,
        /// New state.
        state: SubscriptionState,
    },
    /// A final response arrived for a NOTIFY transaction.
    NotifyResponse {
        /// Subscriber handle.
        subscription: NeaSubNode,
        /// SIP response status.
        status: u16,
    },
    /// The subscription terminated. The handle remains inspectable until
    /// [`NeaServer::flush`] removes it.
    SubscriptionTerminated {
        /// Subscriber handle.
        subscription: NeaSubNode,
        /// Optional termination reason.
        reason: Option<TerminationReason>,
    },
}

#[derive(Debug)]
struct SubscriberState {
    substate: SubState,
    extension: Option<String>,
    reason: Option<TerminationReason>,
    retry_after: Option<u32>,
    expires_at: Instant,
    subscribed_at: Instant,
    throttle: Duration,
    content_type: String,
    fake: bool,
    view_audience: PayloadAudience,
    last_notified: Option<Instant>,
    last_sent_revision: u64,
    payload_dirty: bool,
    state_dirty: bool,
    notify_outstanding: bool,
    notify_final: bool,
    notify_transaction: Option<Arc<OutgoingHandle>>,
}

impl SubscriberState {
    fn subscription_state(&self) -> SubscriptionState {
        SubscriptionState {
            state: self.substate,
            extension: self.extension.clone(),
            expires: None,
            reason: self.reason.clone(),
            retry_after: self.retry_after,
            extension_params: Vec::new(),
        }
    }
}

#[derive(Debug)]
struct SubscriberMetadata {
    contact: Option<Contact>,
    filter_content_type: Option<String>,
    filter_body: Bytes,
}

#[derive(Debug)]
pub(crate) struct SubscriberInner {
    id: u64,
    leg: Leg,
    event: NeaEvent,
    event_id: Option<String>,
    remote: Addr,
    metadata: Mutex<SubscriberMetadata>,
    state: Mutex<SubscriberState>,
    notify_lock: TokioMutex<()>,
}

/// Public handle for one server-side subscription.
///
/// Handles are cloneable and remain valid for inspection after termination
/// until the server flushes terminated subscriptions.
#[derive(Clone, Debug)]
pub struct NeaSubNode {
    inner: Arc<SubscriberInner>,
    server: Weak<ServerInner>,
}

impl NeaSubNode {
    /// Stable server-local subscription identifier.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Event package handle for this subscriber.
    #[must_use]
    pub fn event(&self) -> NeaEvent {
        self.inner.event.clone()
    }

    /// Optional event `id` parameter.
    #[must_use]
    pub fn event_id(&self) -> Option<String> {
        self.inner.event_id.clone()
    }

    /// Subscriber identity from the original `From` header.
    #[must_use]
    pub fn remote(&self) -> Addr {
        self.inner.remote.clone()
    }

    /// Subscriber contact target most recently supplied in the subscription
    /// dialog, when present.
    #[must_use]
    pub fn contact(&self) -> Option<Contact> {
        self.inner
            .metadata
            .lock()
            .expect("subscriber metadata mutex poisoned")
            .contact
            .clone()
    }

    /// Content type of the most recent subscription filter/body, when supplied.
    #[must_use]
    pub fn filter_content_type(&self) -> Option<String> {
        self.inner
            .metadata
            .lock()
            .expect("subscriber metadata mutex poisoned")
            .filter_content_type
            .clone()
    }

    /// Most recent subscription filter/body bytes supplied with a content type.
    #[must_use]
    pub fn filter_body(&self) -> Bytes {
        self.inner
            .metadata
            .lock()
            .expect("subscriber metadata mutex poisoned")
            .filter_body
            .clone()
    }

    /// Dialog leg used for NOTIFY requests.
    #[must_use]
    pub fn leg(&self) -> Leg {
        self.inner.leg.clone()
    }

    /// Current high-level subscription state.
    #[must_use]
    pub fn state(&self) -> SubState {
        self.inner
            .state
            .lock()
            .expect("subscriber mutex poisoned")
            .substate
    }

    /// Current termination reason, when terminated.
    #[must_use]
    pub fn termination_reason(&self) -> Option<TerminationReason> {
        self.inner
            .state
            .lock()
            .expect("subscriber mutex poisoned")
            .reason
            .clone()
    }

    /// Whether this watcher receives the pending/fake payload view.
    #[must_use]
    pub fn uses_fake_view(&self) -> bool {
        self.inner
            .state
            .lock()
            .expect("subscriber mutex poisoned")
            .fake
    }

    /// Remaining subscription lifetime.
    #[must_use]
    pub fn expires_in(&self) -> Duration {
        self.inner
            .state
            .lock()
            .expect("subscriber mutex poisoned")
            .expires_at
            .saturating_duration_since(Instant::now())
    }

    /// Time since the first SUBSCRIBE created this subscription.
    #[must_use]
    pub fn subscribed_for(&self) -> Duration {
        self.inner
            .state
            .lock()
            .expect("subscriber mutex poisoned")
            .subscribed_at
            .elapsed()
    }

    /// Applies an authorization decision and sends the resulting NOTIFY when
    /// the state changes.
    pub async fn authorize(&self, authorization: Authorization) -> Result<()> {
        let server = self.server.upgrade().ok_or(NeaError::Closed)?;
        authorize_subscriber(&server, self.inner.clone(), authorization).await
    }
}

#[derive(Debug)]
struct ServerState {
    events: HashMap<String, NeaEvent>,
    subscribers: HashMap<u64, Arc<SubscriberInner>>,
    next_subscriber_id: u64,
}

impl Default for ServerState {
    fn default() -> Self {
        Self {
            events: HashMap::new(),
            subscribers: HashMap::new(),
            next_subscriber_id: 1,
        }
    }
}

#[derive(Debug)]
pub(crate) struct ServerInner {
    agent: Arc<NtaAgent>,
    config: NeaServerConfig,
    contact: Option<Contact>,
    state: Mutex<ServerState>,
    event_tx: mpsc::Sender<ServerEvent>,
    shutdown: AtomicBool,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl ServerInner {
    fn emit(&self, event: ServerEvent) {
        if let Err(error) = self.event_tx.try_send(event) {
            trace!(%error, "dropping NEA server event because application channel is full or closed");
        }
    }

    fn emit_state(self: &Arc<Self>, subscriber: &Arc<SubscriberInner>) {
        let node = self.node_with_server(subscriber);
        let state = subscriber
            .state
            .lock()
            .expect("subscriber mutex poisoned")
            .subscription_state();
        self.emit(ServerEvent::SubscriptionStateChanged {
            subscription: node,
            state,
        });
    }

    fn node_with_server(self: &Arc<Self>, subscriber: &Arc<SubscriberInner>) -> NeaSubNode {
        NeaSubNode {
            inner: subscriber.clone(),
            server: Arc::downgrade(self),
        }
    }
}

/// SIP event notifier server.
pub struct NeaServer {
    inner: Arc<ServerInner>,
    event_rx: TokioMutex<mpsc::Receiver<ServerEvent>>,
}

impl fmt::Debug for NeaServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NeaServer")
            .field("shutdown", &self.inner.shutdown.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl Drop for NeaServer {
    fn drop(&mut self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        let tasks = std::mem::take(
            &mut *self
                .inner
                .tasks
                .lock()
                .expect("endpoint task mutex poisoned"),
        );
        for task in tasks {
            task.abort();
        }
        let agent = self.inner.agent.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                agent.shutdown().await;
            });
        }
    }
}

impl NeaServer {
    /// Creates a notifier server around an existing transaction agent.
    ///
    /// The agent should normally have its transports bound before being
    /// passed here so automatic contacts contain the correct address.
    pub fn new(agent: NtaAgent, config: NeaServerConfig) -> Result<Self> {
        config.validate()?;
        let contact = config.contact.as_deref().map(parse_contact).transpose()?;
        let (event_tx, event_rx) = mpsc::channel(config.event_channel_capacity);
        let inner = Arc::new(ServerInner {
            agent: Arc::new(agent),
            config,
            contact,
            state: Mutex::new(ServerState::default()),
            event_tx,
            shutdown: AtomicBool::new(false),
            tasks: Mutex::new(Vec::new()),
        });

        let event_loop = tokio::spawn(agent_event_loop(Arc::downgrade(&inner)));
        let timer_loop = tokio::spawn(server_timer_loop(Arc::downgrade(&inner)));
        inner
            .tasks
            .lock()
            .expect("server task mutex poisoned")
            .extend([event_loop, timer_loop]);
        Ok(Self {
            inner,
            event_rx: TokioMutex::new(event_rx),
        })
    }

    /// Receives the next application-level server event.
    pub async fn next_event(&self) -> Option<ServerEvent> {
        self.event_rx.lock().await.recv().await
    }

    /// Registers an event package.
    pub fn create_event(&self, package: EventPackage) -> Result<NeaEvent> {
        let event = NeaEvent::create(package)?;
        let mut state = self.inner.state.lock().expect("server mutex poisoned");
        if state.events.contains_key(&event.name()) {
            return Err(NeaError::DuplicateEventPackage(event.name()));
        }
        state.events.insert(event.name(), event.clone());
        Ok(event)
    }

    /// Finds a registered event package by exact package name.
    #[must_use]
    pub fn get_event(&self, name: &str) -> Option<NeaEvent> {
        self.inner
            .state
            .lock()
            .expect("server mutex poisoned")
            .events
            .get(name)
            .cloned()
    }

    /// Updates an event payload view and notifies affected subscribers when
    /// the payload revision changed.
    pub async fn update_event(&self, event: &NeaEvent, update: EventUpdate) -> Result<bool> {
        self.ensure_event_registered(event)?;
        let changed = event.update(update)?;
        if changed {
            prune_reliable_queues(&self.inner);
            self.notify(event).await?;
        }
        Ok(changed)
    }

    /// Removes an event package and terminates its subscribers with
    /// `reason=deactivated`.
    pub async fn remove_event(&self, name: &str) -> Result<Option<NeaEvent>> {
        let removed = self
            .inner
            .state
            .lock()
            .expect("server mutex poisoned")
            .events
            .remove(name);
        if let Some(event) = &removed {
            let ids = subscriber_ids_for_event(&self.inner, &event.name());
            for id in ids {
                if let Some(subscriber) = get_subscriber(&self.inner, id) {
                    transition_subscriber(
                        &self.inner,
                        &subscriber,
                        Authorization::Terminated {
                            reason: Some(TerminationReason::Deactivated),
                            retry_after: None,
                        },
                    );
                    let _ = maybe_notify(&self.inner, id, true).await;
                }
            }
        }
        Ok(removed)
    }

    /// Sends due notifications for `event` to its non-terminated subscribers.
    /// Returns the number of subscribers for which a NOTIFY transaction was
    /// started immediately; throttled or already-transacting subscribers are
    /// marked pending instead.
    pub async fn notify(&self, event: &NeaEvent) -> Result<usize> {
        self.ensure_event_registered(event)?;
        let ids = subscriber_ids_for_event(&self.inner, &event.name());
        let mut sent = 0;
        let mut first_error = None;
        for id in ids {
            match maybe_notify(&self.inner, id, false).await {
                Ok(true) => sent += 1,
                Ok(false) => {}
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(sent)
        }
    }

    /// Applies an authorization decision to a subscriber.
    pub async fn authorize(
        &self,
        subscriber: &NeaSubNode,
        authorization: Authorization,
    ) -> Result<()> {
        authorize_subscriber(&self.inner, subscriber.inner.clone(), authorization).await
    }

    /// Number of active subscribers, optionally restricted to one event.
    #[must_use]
    pub fn active_count(&self, event: Option<&NeaEvent>) -> usize {
        count_subscribers(&self.inner, event, SubState::Active)
    }

    /// Number of pending, active, or terminated subscribers.
    #[must_use]
    pub fn non_embryonic_count(&self, event: Option<&NeaEvent>) -> usize {
        let state = self.inner.state.lock().expect("server mutex poisoned");
        state
            .subscribers
            .values()
            .filter(|subscriber| {
                matches_event_filter(event, subscriber)
                    && subscriber
                        .state
                        .lock()
                        .expect("subscriber mutex poisoned")
                        .substate
                        != SubState::Embryonic
            })
            .count()
    }

    /// Returns inspectable subscriber handles, optionally restricted to one event.
    #[must_use]
    pub fn subscribers(&self, event: Option<&NeaEvent>) -> Vec<NeaSubNode> {
        let state = self.inner.state.lock().expect("server mutex poisoned");
        state
            .subscribers
            .values()
            .filter(|subscriber| matches_event_filter(event, subscriber))
            .map(|subscriber| self.inner.node_with_server(subscriber))
            .collect()
    }

    /// Removes terminated subscriptions whose final NOTIFY transaction has
    /// completed, together with their dialog legs. Returns the number removed.
    pub fn flush(&self, event: Option<&NeaEvent>) -> usize {
        let mut state = self.inner.state.lock().expect("server mutex poisoned");
        let remove: Vec<u64> = state
            .subscribers
            .iter()
            .filter(|(_, subscriber)| {
                matches_event_filter(event, subscriber) && {
                    let subscriber_state =
                        subscriber.state.lock().expect("subscriber mutex poisoned");
                    subscriber_state.substate == SubState::Terminated
                        && !subscriber_state.notify_outstanding
                }
            })
            .map(|(id, _)| *id)
            .collect();
        let mut removed = 0;
        for id in remove {
            if let Some(subscriber) = state.subscribers.remove(&id) {
                let _ = self.inner.agent.remove_leg(&subscriber.leg.id());
                removed += 1;
            }
        }
        removed
    }

    /// Terminates every non-terminated subscriber. With `retry_after` greater
    /// than zero the reason is `probation`; otherwise it is `deactivated`.
    /// Returns the number of termination NOTIFY transactions started
    /// immediately. The server stops accepting new subscriptions but remains
    /// alive long enough for those NOTIFY transactions to complete.
    pub async fn shutdown(&self, retry_after: Option<u32>) -> Result<usize> {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        let ids: Vec<u64> = self
            .inner
            .state
            .lock()
            .expect("server mutex poisoned")
            .subscribers
            .keys()
            .copied()
            .collect();
        let retry_after = retry_after.filter(|value| *value != 0);
        let reason = if retry_after.is_some() {
            TerminationReason::Probation
        } else {
            TerminationReason::Deactivated
        };
        let mut sent = 0;
        let mut first_error = None;
        for id in ids {
            if let Some(subscriber) = get_subscriber(&self.inner, id) {
                if subscriber
                    .state
                    .lock()
                    .expect("subscriber mutex poisoned")
                    .substate
                    == SubState::Terminated
                {
                    continue;
                }
                transition_subscriber(
                    &self.inner,
                    &subscriber,
                    Authorization::Terminated {
                        reason: Some(reason.clone()),
                        retry_after,
                    },
                );
                match maybe_notify(&self.inner, id, true).await {
                    Ok(true) => sent += 1,
                    Ok(false) => {}
                    Err(error) => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
        }
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(sent)
        }
    }

    /// Shuts down the underlying transaction agent and stops server tasks.
    /// Call [`Self::shutdown`] first when subscribers should receive a final
    /// terminated NOTIFY.
    pub async fn close(&self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        self.inner.agent.shutdown().await;
        let tasks =
            std::mem::take(&mut *self.inner.tasks.lock().expect("server task mutex poisoned"));
        for task in tasks {
            task.abort();
        }
    }

    /// Provides access to the owned transaction agent for advanced tests and
    /// transport inspection. NEA remains the sole consumer of agent events.
    #[must_use]
    pub fn agent(&self) -> &NtaAgent {
        &self.inner.agent
    }

    fn ensure_event_registered(&self, event: &NeaEvent) -> Result<()> {
        let registered = self
            .inner
            .state
            .lock()
            .expect("server mutex poisoned")
            .events
            .get(&event.name())
            .is_some_and(|registered| Arc::ptr_eq(&registered.inner, &event.inner));
        if registered {
            Ok(())
        } else {
            Err(NeaError::UnknownEventPackage(event.name()))
        }
    }
}

async fn agent_event_loop(inner: Weak<ServerInner>) {
    loop {
        let Some(inner) = inner.upgrade() else {
            break;
        };
        let Some(event) = inner.agent.next_event().await else {
            break;
        };
        if let NtaEvent::IncomingRequest { transaction, leg } = event {
            if transaction.method() == SipMethod::Subscribe {
                if let Err(error) = process_subscribe(&inner, transaction, leg).await {
                    warn!(%error, "failed to process SUBSCRIBE");
                }
            } else if let Err(error) =
                reply_simple(&transaction, 405, Some("Method Not Allowed")).await
            {
                debug!(%error, "failed to reject non-SUBSCRIBE request");
            }
        }
    }
    debug!("NEA server agent event loop stopped");
}

async fn server_timer_loop(inner: Weak<ServerInner>) {
    loop {
        let Some(inner) = inner.upgrade() else {
            break;
        };
        sleep(inner.config.timer_interval).await;
        if inner.shutdown.load(Ordering::SeqCst) {
            // Termination notifications are handled synchronously by shutdown;
            // no further expiry work is needed.
            continue;
        }
        let ids: Vec<u64> = inner
            .state
            .lock()
            .expect("server mutex poisoned")
            .subscribers
            .keys()
            .copied()
            .collect();
        for id in ids {
            if let Err(error) = maybe_notify(&inner, id, false).await {
                debug!(%error, subscriber = id, "periodic NEA notification failed");
            }
        }
    }
}

async fn process_subscribe(
    inner: &Arc<ServerInner>,
    transaction: IncomingHandle,
    matched_leg: Option<Leg>,
) -> Result<()> {
    let request = transaction.request();
    if !request.body.is_empty() && request.header("Content-Type").is_none() {
        return reply_simple(&transaction, 400, Some("Missing Content-Type")).await;
    }
    if inner.shutdown.load(Ordering::SeqCst) && matched_leg.is_none() {
        return reply_simple(&transaction, 503, Some("Notifier Shutting Down")).await;
    }

    let Some(sip_event) = request.event() else {
        return reply_simple(&transaction, 489, Some("Bad Event")).await;
    };
    let event_name = String::from_utf8_lossy(&sip_event.event_type).into_owned();
    let event_id = sip_event
        .id
        .as_ref()
        .map(|id| String::from_utf8_lossy(id).into_owned());
    let Some(event) = inner
        .state
        .lock()
        .expect("server mutex poisoned")
        .events
        .get(&event_name)
        .cloned()
    else {
        return reply_with_event_headers(
            inner,
            &transaction,
            489,
            Some("Bad Event"),
            None,
            None,
            None,
        )
        .await;
    };

    let requested_expires = subscription_expires_delta(&request);
    let mut granted_expires = requested_expires.unwrap_or(event.default_expires());
    if granted_expires > 0 && granted_expires < event.min_expires() {
        return reply_with_event_headers(
            inner,
            &transaction,
            423,
            Some("Subscription Interval Too Small"),
            None,
            None,
            Some(event.min_expires()),
        )
        .await;
    }
    granted_expires = granted_expires.min(event.max_expires());

    let Some(content_type) = select_content_type(&event, &request) else {
        return reply_with_event_headers(
            inner,
            &transaction,
            406,
            Some("Not Acceptable"),
            Some(event.accepted_types()),
            None,
            None,
        )
        .await;
    };

    let throttle = requested_throttle(sip_event)
        .map(|seconds| Duration::from_secs(u64::from(seconds)))
        .map(|throttle| throttle.max(event.min_throttle()))
        .unwrap_or_else(|| event.throttle());

    let existing = matched_leg
        .as_ref()
        .and_then(|leg| find_subscriber_by_leg(inner, leg));
    if let Some(subscriber) = existing {
        return process_refresh(
            inner,
            transaction,
            subscriber,
            event,
            event_id,
            granted_expires,
            content_type,
            throttle,
        )
        .await;
    }

    let non_terminated = {
        let state = inner.state.lock().expect("server mutex poisoned");
        state
            .subscribers
            .values()
            .filter(|subscriber| {
                subscriber
                    .state
                    .lock()
                    .expect("subscriber mutex poisoned")
                    .substate
                    != SubState::Terminated
            })
            .count()
    };
    if non_terminated >= inner.config.max_subscribers {
        return reply_simple(&transaction, 480, Some("Too Many Subscriptions")).await;
    }

    let leg = inner.agent.leg_from_incoming(&transaction)?;
    let remote = request
        .from()
        .cloned()
        .ok_or(NeaError::InvalidMessage("missing From header".to_owned()))?;
    let contact = request.contacts().first().cloned().cloned();
    let filter_content_type = request_content_type(&request);
    let filter_body = request.body.clone();
    let now = Instant::now();
    let subscriber_id;
    let subscriber = {
        let mut server_state = inner.state.lock().expect("server mutex poisoned");
        subscriber_id = server_state.next_subscriber_id;
        server_state.next_subscriber_id = server_state.next_subscriber_id.saturating_add(1);
        Arc::new(SubscriberInner {
            id: subscriber_id,
            leg,
            event: event.clone(),
            event_id: event_id.clone(),
            remote: remote.clone(),
            metadata: Mutex::new(SubscriberMetadata {
                contact: contact.clone(),
                filter_content_type: filter_content_type.clone(),
                filter_body: filter_body.clone(),
            }),
            notify_lock: TokioMutex::new(()),
            state: Mutex::new(SubscriberState {
                substate: SubState::Embryonic,
                extension: None,
                reason: None,
                retry_after: None,
                expires_at: now + Duration::from_secs(u64::from(granted_expires)),
                subscribed_at: now,
                throttle,
                content_type,
                fake: false,
                view_audience: PayloadAudience::Authorized,
                last_notified: None,
                last_sent_revision: 0,
                payload_dirty: true,
                state_dirty: true,
                notify_outstanding: false,
                notify_final: false,
                notify_transaction: None,
            }),
        })
    };

    let watcher = WatcherInfo {
        event: event_name,
        event_id,
        remote,
        contact,
        expires: granted_expires,
        content_type: filter_content_type,
        payload: filter_body,
    };

    let (authorization, requires_manual_event) = decide_authorization(inner, &watcher);
    let initial_rejection = matches!(
        authorization,
        Authorization::Terminated {
            reason: Some(TerminationReason::Rejected),
            ..
        }
    );

    inner
        .state
        .lock()
        .expect("server mutex poisoned")
        .subscribers
        .insert(subscriber_id, subscriber.clone());

    let node = inner.node_with_server(&subscriber);
    inner.emit(ServerEvent::SubscriptionStarted {
        subscription: node.clone(),
        watcher: watcher.clone(),
    });
    if requires_manual_event {
        inner.emit(ServerEvent::AuthorizationRequired {
            subscription: node,
            watcher,
        });
    }

    transition_subscriber(inner, &subscriber, authorization);
    let status = if initial_rejection {
        403
    } else if subscriber
        .state
        .lock()
        .expect("subscriber mutex poisoned")
        .substate
        == SubState::Active
    {
        200
    } else {
        202
    };
    let expires_contact = if initial_rejection {
        None
    } else {
        Some((granted_expires, local_contact(inner).await?))
    };
    reply_with_event_headers(
        inner,
        &transaction,
        status,
        None,
        None,
        expires_contact,
        None,
    )
    .await?;

    if !initial_rejection {
        let _ = maybe_notify(inner, subscriber_id, true).await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn process_refresh(
    inner: &Arc<ServerInner>,
    transaction: IncomingHandle,
    subscriber: Arc<SubscriberInner>,
    event: NeaEvent,
    event_id: Option<String>,
    granted_expires: u32,
    content_type: String,
    throttle: Duration,
) -> Result<()> {
    if subscriber.event_id != event_id || subscriber.event.name() != event.name() {
        return reply_simple(
            &transaction,
            501,
            Some("Multiple Subscriptions Not Implemented"),
        )
        .await;
    }

    let request = transaction.request();
    let record_routes: Vec<_> = request.record_routes().into_iter().cloned().collect();
    let target = request
        .contacts()
        .first()
        .map(|contact| (*contact.url).clone());
    if !record_routes.is_empty() {
        subscriber.leg.server_route(&record_routes, target);
    } else if let Some(contact) = request.contacts().first() {
        // In-dialog requests normally carry Contact but not Record-Route.
        // That refreshes the remote target without erasing the route set
        // established when the dialog was created.
        subscriber.leg.set_remote_target(contact);
    }
    {
        let mut metadata = subscriber
            .metadata
            .lock()
            .expect("subscriber metadata mutex poisoned");
        metadata.contact = request.contacts().first().cloned().cloned();
        if let Some(content_type) = request_content_type(&request) {
            metadata.filter_content_type = Some(content_type);
            metadata.filter_body = request.body.clone();
        }
    }

    {
        let mut state = subscriber.state.lock().expect("subscriber mutex poisoned");
        state.expires_at = Instant::now() + Duration::from_secs(u64::from(granted_expires));
        state.throttle = throttle;
        state.content_type = content_type;
        state.payload_dirty = granted_expires != 0;
    }

    let contact_header = local_contact(inner).await?;
    let active = subscriber
        .state
        .lock()
        .expect("subscriber mutex poisoned")
        .substate
        == SubState::Active;
    reply_with_event_headers(
        inner,
        &transaction,
        if active { 200 } else { 202 },
        None,
        None,
        Some((granted_expires, contact_header)),
        None,
    )
    .await?;

    inner.emit(ServerEvent::SubscriptionRefreshed {
        subscription: inner.node_with_server(&subscriber),
        expires: granted_expires,
    });

    if granted_expires == 0 {
        transition_subscriber(
            inner,
            &subscriber,
            Authorization::Terminated {
                reason: None,
                retry_after: None,
            },
        );
    }
    let _ = maybe_notify(inner, subscriber.id, granted_expires == 0).await?;
    Ok(())
}

fn decide_authorization(inner: &Arc<ServerInner>, watcher: &WatcherInfo) -> (Authorization, bool) {
    if let Some(authorizer) = &inner.config.authorizer {
        if let Some(authorization) = authorizer(watcher.clone()) {
            return (authorization, false);
        }
    }
    match inner.config.authorization_policy {
        AuthorizationPolicy::Automatic => (Authorization::Active, false),
        AuthorizationPolicy::Pending => (Authorization::Pending { fake: true }, false),
        AuthorizationPolicy::Manual => (Authorization::Pending { fake: true }, true),
    }
}

fn transition_subscriber(
    inner: &Arc<ServerInner>,
    subscriber: &Arc<SubscriberInner>,
    authorization: Authorization,
) -> bool {
    let (became_terminated, applied) = {
        let mut state = subscriber.state.lock().expect("subscriber mutex poisoned");
        let was_terminated = state.substate == SubState::Terminated;
        let old_fake = state.fake;
        let requested = match &authorization {
            Authorization::Active => SubState::Active,
            Authorization::Pending { .. } => SubState::Pending,
            Authorization::Terminated { .. } => SubState::Terminated,
        };
        let allowed = state_rank(requested) >= state_rank(state.substate);
        if allowed {
            match authorization {
                Authorization::Active => {
                    state.substate = SubState::Active;
                    state.extension = None;
                    state.reason = None;
                    state.retry_after = None;
                    state.fake = false;
                }
                Authorization::Pending { fake } => {
                    state.substate = SubState::Pending;
                    state.fake = fake;
                }
                Authorization::Terminated {
                    reason,
                    retry_after,
                } => {
                    state.substate = SubState::Terminated;
                    state.extension = None;
                    state.reason = reason;
                    state.retry_after = retry_after;
                }
            }
            if state.fake != old_fake {
                // A view switch must carry the new view's payload even when both
                // views are currently at the same global update sequence.
                state.payload_dirty = true;
            }
            state.state_dirty = true;
        }
        (
            allowed && !was_terminated && state.substate == SubState::Terminated,
            allowed,
        )
    };
    if !applied {
        return false;
    }
    inner.emit_state(subscriber);
    if became_terminated {
        emit_terminated(inner, subscriber);
    }
    true
}

fn state_rank(state: SubState) -> u8 {
    match state {
        SubState::Extended => 0,
        SubState::Embryonic => 0,
        SubState::Pending => 1,
        SubState::Active => 2,
        SubState::Terminated => 3,
    }
}

async fn authorize_subscriber(
    inner: &Arc<ServerInner>,
    subscriber: Arc<SubscriberInner>,
    authorization: Authorization,
) -> Result<()> {
    let current = subscriber
        .state
        .lock()
        .expect("subscriber mutex poisoned")
        .substate;
    let requested = match &authorization {
        Authorization::Active => SubState::Active,
        Authorization::Pending { .. } => SubState::Pending,
        Authorization::Terminated { .. } => SubState::Terminated,
    };
    if state_rank(requested) < state_rank(current) {
        return Err(NeaError::InvalidState(format!(
            "cannot transition subscription from {current:?} to {requested:?}"
        )));
    }
    if !transition_subscriber(inner, &subscriber, authorization) {
        return Err(NeaError::InvalidState(format!(
            "cannot transition subscription from {current:?} to {requested:?}"
        )));
    }
    let _ = maybe_notify(inner, subscriber.id, true).await?;
    Ok(())
}

struct NotifyPreparation {
    subscriber: Arc<SubscriberInner>,
    state: SubscriptionState,
    event_name: String,
    event_id: Option<String>,
    revision: crate::event::EventRevision,
    include_payload: bool,
}

async fn maybe_notify(inner: &Arc<ServerInner>, subscriber_id: u64, force: bool) -> Result<bool> {
    let Some(subscriber) = get_subscriber(inner, subscriber_id) else {
        return Ok(false);
    };
    let _notify_guard = subscriber.notify_lock.lock().await;

    let mut expired_now = false;
    let mut cancelled_outstanding = None;
    let preparation = {
        let mut state = subscriber.state.lock().expect("subscriber mutex poisoned");
        if state.substate == SubState::Embryonic {
            return Ok(false);
        }

        let now = Instant::now();
        if state.substate != SubState::Terminated && now >= state.expires_at {
            state.substate = SubState::Terminated;
            state.reason = Some(TerminationReason::Timeout);
            state.retry_after = None;
            state.state_dirty = true;
            expired_now = true;
        }
        if state.notify_outstanding {
            if state.substate != SubState::Terminated || state.notify_final {
                return Ok(false);
            }
            // Final termination NOTIFYs are semantically more important than
            // an in-progress state/payload NOTIFY. Upstream destroys the old
            // transaction in this case; NTA exposes the same operation as an
            // explicit local transaction termination.
            state.notify_outstanding = false;
            state.notify_final = false;
            cancelled_outstanding = state.notify_transaction.take();
        }

        let audience = if state.fake {
            PayloadAudience::Pending
        } else {
            PayloadAudience::Authorized
        };
        let Some((revision, _reliable, _view_throttle, _min_throttle, view_audience)) = subscriber
            .event
            .select_revision(&state.content_type, audience, state.last_sent_revision)
        else {
            return Ok(false);
        };
        state.view_audience = view_audience;
        let include_payload = state.substate != SubState::Terminated
            && (state.payload_dirty || revision.sequence > state.last_sent_revision);
        let dirty = force || state.state_dirty || include_payload;
        if !dirty {
            return Ok(false);
        }
        if state.substate != SubState::Terminated {
            if let Some(last) = state.last_notified {
                let elapsed = last.elapsed();
                if elapsed < state.throttle {
                    return Ok(false);
                }
            }
        }

        let mut subscription_state = state.subscription_state();
        if subscription_state.state != SubState::Terminated {
            let remaining = state.expires_at.saturating_duration_since(now);
            subscription_state.expires =
                Some(ceil_seconds(remaining).min(u64::from(u32::MAX)) as u32);
        }
        state.notify_outstanding = true;
        state.notify_final = subscription_state.state == SubState::Terminated;

        NotifyPreparation {
            subscriber: subscriber.clone(),
            state: subscription_state,
            event_name: subscriber.event.name(),
            event_id: subscriber.event_id.clone(),
            revision,
            include_payload,
        }
    };

    if let Some(outstanding) = cancelled_outstanding {
        outstanding.terminate().await;
    }

    if expired_now {
        inner.emit_state(&subscriber);
        emit_terminated(inner, &subscriber);
    }

    let build_result = build_notify(inner, &preparation).await;
    let request = match build_result {
        Ok(request) => request,
        Err(error) => {
            clear_notify_outstanding(&preparation.subscriber);
            return Err(error);
        }
    };

    match inner.agent.send_request(request).await {
        Ok(outgoing) => {
            let outgoing = Arc::new(outgoing);
            let revision_sequence = preparation.revision.sequence;
            let substate = preparation.state.state;
            {
                let mut state = preparation
                    .subscriber
                    .state
                    .lock()
                    .expect("subscriber mutex poisoned");
                state.last_notified = Some(Instant::now());
                state.last_sent_revision = revision_sequence;
                state.payload_dirty = false;
                state.state_dirty = false;
                state.notify_transaction = Some(outgoing.clone());
            }
            trace!(
                subscriber = subscriber_id,
                revision = revision_sequence,
                state = ?substate,
                "sent NOTIFY"
            );
            tokio::spawn(monitor_notify_response(
                Arc::downgrade(inner),
                subscriber_id,
                outgoing.clone(),
            ));
            Ok(true)
        }
        Err(error) => {
            clear_notify_outstanding(&preparation.subscriber);
            Err(error.into())
        }
    }
}

async fn build_notify(
    inner: &Arc<ServerInner>,
    preparation: &NotifyPreparation,
) -> Result<SipMessage> {
    let subscriber = &preparation.subscriber;
    let mut request = subscriber
        .leg
        .build_request(SipMethod::Notify, inner.agent.config())?;

    let event = Event {
        event_type: preparation.event_name.as_bytes().to_vec(),
        params: preparation
            .event_id
            .as_ref()
            .map(|id| vec![MsgParam::from_slice(format!("id={id}").as_bytes())])
            .unwrap_or_default(),
        id: preparation
            .event_id
            .as_ref()
            .map(|id| id.as_bytes().to_vec()),
    };
    request.set_typed_header("Event", SipHeaderValue::Event(Box::new(event)));
    request.set_typed_header(
        "Subscription-State",
        SipHeaderValue::SubscriptionState(Box::new(preparation.state.to_sip()?)),
    );
    let contact = local_contact(inner).await?;
    request.set_typed_header("Contact", SipHeaderValue::Contact(vec![contact]));
    if let Some(server) = server_header(inner) {
        request.set_typed_header(
            "User-Agent",
            SipHeaderValue::UserAgent(TextValue(server.as_bytes().into())),
        );
    }
    if preparation.include_payload {
        if let Ok(content_type) = ContentType::parse(preparation.revision.content_type.as_bytes()) {
            request.set_typed_header(
                "Content-Type",
                SipHeaderValue::ContentType(Box::new(content_type)),
            );
        } else {
            clear_notify_outstanding(subscriber);
            return Err(NeaError::InvalidEventPackage(format!(
                "invalid payload content type '{}'",
                preparation.revision.content_type
            )));
        }
        if let Some(etag) = &preparation.revision.etag {
            request.set_typed_header(
                "SIP-ETag",
                SipHeaderValue::SipETag(EntityTag(etag.as_bytes().to_vec())),
            );
        }
        request.set_body(preparation.revision.payload.clone().unwrap_or_default());
    }
    Ok(request)
}

fn ceil_seconds(duration: Duration) -> u64 {
    duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() != 0))
}

fn clear_notify_outstanding(subscriber: &Arc<SubscriberInner>) {
    let mut state = subscriber.state.lock().expect("subscriber mutex poisoned");
    state.notify_outstanding = false;
    state.notify_final = false;
    state.notify_transaction = None;
}

fn clear_notify_transaction(
    subscriber: &Arc<SubscriberInner>,
    outgoing: &Arc<OutgoingHandle>,
) -> bool {
    let mut state = subscriber.state.lock().expect("subscriber mutex poisoned");
    if state
        .notify_transaction
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, outgoing))
    {
        state.notify_outstanding = false;
        state.notify_final = false;
        state.notify_transaction = None;
        true
    } else {
        false
    }
}

async fn monitor_notify_response(
    inner: Weak<ServerInner>,
    subscriber_id: u64,
    outgoing: Arc<OutgoingHandle>,
) {
    loop {
        let Some(inner) = inner.upgrade() else {
            return;
        };
        let Some(response) = outgoing.next_response().await else {
            if let Some(subscriber) = get_subscriber(&inner, subscriber_id) {
                if !clear_notify_transaction(&subscriber, &outgoing) {
                    return;
                }
                if subscriber
                    .state
                    .lock()
                    .expect("subscriber mutex poisoned")
                    .substate
                    != SubState::Terminated
                {
                    transition_subscriber(
                        &inner,
                        &subscriber,
                        Authorization::Terminated {
                            reason: Some(TerminationReason::Giveup),
                            retry_after: None,
                        },
                    );
                }
            }
            return;
        };
        let Some(status_line) = response.status_line() else {
            continue;
        };
        let status = status_line.status;
        if status < 200 {
            continue;
        }
        let Some(subscriber) = get_subscriber(&inner, subscriber_id) else {
            return;
        };
        if !clear_notify_transaction(&subscriber, &outgoing) {
            return;
        }
        inner.emit(ServerEvent::NotifyResponse {
            subscription: inner.node_with_server(&subscriber),
            status,
        });
        if (200..300).contains(&status) {
            // If another state/payload change arrived while this transaction
            // was outstanding, the periodic server timer sends it as soon as
            // the throttle permits. Keeping that handoff timer-driven avoids
            // recursive NOTIFY task chains.
        } else if subscriber
            .state
            .lock()
            .expect("subscriber mutex poisoned")
            .substate
            != SubState::Terminated
        {
            transition_subscriber(
                &inner,
                &subscriber,
                Authorization::Terminated {
                    reason: Some(TerminationReason::Giveup),
                    retry_after: None,
                },
            );
        }
        return;
    }
}

fn emit_terminated(inner: &Arc<ServerInner>, subscriber: &Arc<SubscriberInner>) {
    let reason = subscriber
        .state
        .lock()
        .expect("subscriber mutex poisoned")
        .reason
        .clone();
    inner.emit(ServerEvent::SubscriptionTerminated {
        subscription: inner.node_with_server(subscriber),
        reason,
    });
}

fn get_subscriber(inner: &Arc<ServerInner>, id: u64) -> Option<Arc<SubscriberInner>> {
    inner
        .state
        .lock()
        .expect("server mutex poisoned")
        .subscribers
        .get(&id)
        .cloned()
}

fn prune_reliable_queues(inner: &Arc<ServerInner>) {
    let subscribers = inner
        .state
        .lock()
        .expect("server mutex poisoned")
        .subscribers
        .values()
        .cloned()
        .collect::<Vec<_>>();
    let mut constraints: HashMap<(String, String, PayloadAudience), u64> = HashMap::new();
    for subscriber in subscribers {
        let (event_name, content_type, logical_audience, actual_audience, delivered) = {
            let state = subscriber.state.lock().expect("subscriber mutex poisoned");
            if state.substate == SubState::Terminated {
                continue;
            }
            (
                subscriber.event.name(),
                state.content_type.clone(),
                if state.fake {
                    PayloadAudience::Pending
                } else {
                    PayloadAudience::Authorized
                },
                state.view_audience,
                state.last_sent_revision,
            )
        };
        // A subscriber currently using fallback content can switch to its
        // logical audience when that exact view appears later. Retain both
        // queues so the first revision published in the new view is not
        // discarded as unclaimed while delivery is throttled.
        for audience in [logical_audience, actual_audience] {
            constraints
                .entry((event_name.clone(), content_type.clone(), audience))
                .and_modify(|sequence| *sequence = (*sequence).min(delivered))
                .or_insert(delivered);
        }
    }

    let mut grouped: HashMap<String, Vec<(String, PayloadAudience, u64)>> = HashMap::new();
    for ((event_name, content_type, audience), delivered) in constraints {
        grouped
            .entry(event_name)
            .or_default()
            .push((content_type, audience, delivered));
    }

    // Every registered event is pruned exactly once, with the constraints for
    // all of its views presented together. Events with no live subscribers get
    // an empty constraint list, which drops history that future subscribers
    // would never replay.
    let events = inner
        .state
        .lock()
        .expect("server mutex poisoned")
        .events
        .values()
        .cloned()
        .collect::<Vec<_>>();
    for event in events {
        let delivered = grouped.remove(&event.name()).unwrap_or_default();
        event.prune_reliable(&delivered);
    }
}

fn subscriber_ids_for_event(inner: &Arc<ServerInner>, event_name: &str) -> Vec<u64> {
    inner
        .state
        .lock()
        .expect("server mutex poisoned")
        .subscribers
        .iter()
        .filter(|(_, subscriber)| subscriber.event.name() == event_name)
        .map(|(id, _)| *id)
        .collect()
}

fn find_subscriber_by_leg(inner: &Arc<ServerInner>, leg: &Leg) -> Option<Arc<SubscriberInner>> {
    let leg_id = leg.id();
    inner
        .state
        .lock()
        .expect("server mutex poisoned")
        .subscribers
        .values()
        .find(|subscriber| subscriber.leg.id() == leg_id)
        .cloned()
}

fn matches_event_filter(event: Option<&NeaEvent>, subscriber: &SubscriberInner) -> bool {
    match event {
        Some(event) => subscriber.event.name() == event.name(),
        None => true,
    }
}

fn count_subscribers(inner: &Arc<ServerInner>, event: Option<&NeaEvent>, state: SubState) -> usize {
    let server_state = inner.state.lock().expect("server mutex poisoned");
    server_state
        .subscribers
        .values()
        .filter(|subscriber| {
            matches_event_filter(event, subscriber)
                && subscriber
                    .state
                    .lock()
                    .expect("subscriber mutex poisoned")
                    .substate
                    == state
        })
        .count()
}

async fn local_contact(inner: &Arc<ServerInner>) -> Result<Contact> {
    if let Some(contact) = &inner.contact {
        return Ok(contact.clone());
    }
    automatic_contact(&inner.agent, "nea").await
}

fn server_header(inner: &Arc<ServerInner>) -> Option<String> {
    let suffix = inner.config.server_header.as_deref().unwrap_or("");
    Some(if suffix.is_empty() {
        "sofia-nea/3.0".to_owned()
    } else {
        format!("{suffix} sofia-nea/3.0")
    })
}

async fn reply_simple(
    transaction: &IncomingHandle,
    status: u16,
    reason: Option<&str>,
) -> Result<()> {
    transaction
        .reply(status, reason)
        .await
        .map_err(NeaError::from)
}

async fn reply_with_event_headers(
    inner: &Arc<ServerInner>,
    transaction: &IncomingHandle,
    status: u16,
    reason: Option<&str>,
    accept: Option<Vec<String>>,
    expires_contact: Option<(u32, Contact)>,
    min_expires: Option<u32>,
) -> Result<()> {
    let mut response = SipMessage::response(status, reason);
    if let Some(server) = server_header(inner) {
        response.set_typed_header(
            "Server",
            SipHeaderValue::Server(TextValue(server.as_bytes().into())),
        );
    }
    response.set_typed_header(
        "Allow",
        SipHeaderValue::Allow(TokenList {
            items: vec![sofia_sip::Token::from_slice(b"SUBSCRIBE")],
        }),
    );
    let events: Vec<sofia_sip::Token> = inner
        .state
        .lock()
        .expect("server mutex poisoned")
        .events
        .keys()
        .map(|event| sofia_sip::Token::from_slice(event.as_bytes()))
        .collect();
    response.set_typed_header(
        "Allow-Events",
        SipHeaderValue::AllowEvents(TokenList { items: events }),
    );
    if let Some(accept) = accept {
        let accept = Accept::parse(accept.join(", ").as_bytes())?;
        response.set_typed_header("Accept", SipHeaderValue::Accept(accept));
    }
    if let Some((expires, contact)) = expires_contact {
        response.set_typed_header(
            "Expires",
            SipHeaderValue::Expires(Expires {
                date: 0,
                delta: u64::from(expires),
            }),
        );
        response.set_typed_header("Contact", SipHeaderValue::Contact(vec![contact]));
    }
    if let Some(min_expires) = min_expires {
        response.set_typed_header(
            "Min-Expires",
            SipHeaderValue::MinExpires(MinExpires(u64::from(min_expires))),
        );
    }
    transaction
        .reply_message(response)
        .await
        .map_err(NeaError::from)
}

fn subscription_expires_delta(request: &SipMessage) -> Option<u32> {
    if let Some(expires) = request.expires() {
        let delta = if expires.date != 0 {
            expires
                .date
                .saturating_add(expires.delta)
                .saturating_sub(sofia_msg::msg_now())
        } else {
            expires.delta
        };
        return Some(delta.min(u64::from(u32::MAX)) as u32);
    }
    request.contacts().first().and_then(|contact| {
        contact
            .expires
            .as_deref()
            .and_then(parse_u64_bytes)
            .map(|value| value.min(u64::from(u32::MAX)) as u32)
    })
}

fn requested_throttle(event: &Event) -> Option<u32> {
    sofia_msg::msg_params_find(&event.params, b"throttle")
        .and_then(parse_u64_bytes)
        .map(|value| value.min(u64::from(u32::MAX)) as u32)
}

fn parse_u64_bytes(input: &[u8]) -> Option<u64> {
    if input.is_empty() || !input.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(input).ok()?.parse().ok()
}

fn request_content_type(request: &SipMessage) -> Option<String> {
    request.headers_named("Content-Type").find_map(|header| {
        if let SipHeaderValue::ContentType(content_type) = &header.value {
            Some(String::from_utf8_lossy(&content_type.media_type).into_owned())
        } else {
            None
        }
    })
}

fn select_content_type(event: &NeaEvent, request: &SipMessage) -> Option<String> {
    let supported = event.accepted_types();
    let mut entries = Vec::new();
    for header in request.headers_named("Accept") {
        if let SipHeaderValue::Accept(accept) = &header.value {
            entries.extend(accept.entries.iter().cloned());
        }
    }
    if entries.is_empty() && request.header("Accept").is_none() {
        return Some(event.content_type());
    }
    entries.sort_by_key(|entry| std::cmp::Reverse(accept_q_value(entry.q.as_deref())));
    for entry in entries {
        if accept_q_value(entry.q.as_deref()) == 0 {
            continue;
        }
        let Ok(range) = std::str::from_utf8(&entry.media_type) else {
            continue;
        };
        for content_type in &supported {
            if media_range_matches(content_type, range) {
                return Some(content_type.clone());
            }
        }
    }
    None
}

fn accept_q_value(q: Option<&[u8]>) -> u16 {
    let Some(q) = q else {
        return 1000;
    };
    let q = String::from_utf8_lossy(q);
    q.trim()
        .parse::<f32>()
        .map(|value| (value.clamp(0.0, 1.0) * 1000.0) as u16)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_expiration_is_rounded_up_to_a_positive_second() {
        assert_eq!(ceil_seconds(Duration::ZERO), 0);
        assert_eq!(ceil_seconds(Duration::from_millis(1)), 1);
        assert_eq!(ceil_seconds(Duration::from_millis(999)), 1);
        assert_eq!(ceil_seconds(Duration::from_secs(1)), 1);
    }

    #[test]
    fn accept_q_values_preserve_fractional_preferences() {
        assert_eq!(accept_q_value(None), 1000);
        assert_eq!(accept_q_value(Some(b"0")), 0);
        assert_eq!(accept_q_value(Some(b"0.05")), 50);
        assert_eq!(accept_q_value(Some(b"0.5")), 500);
        assert_eq!(accept_q_value(Some(b"1.0")), 1000);
    }
}
