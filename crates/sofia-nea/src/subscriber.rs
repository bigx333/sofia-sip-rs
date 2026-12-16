//! SIP event subscriber client built on `sofia-nta`.
//!
//! The client owns an [`NtaAgent`], creates and refreshes SUBSCRIBE dialogs,
//! validates incoming NOTIFY requests, and exposes typed application events.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use sofia_msg::{Accept, ContentType};
use sofia_nta::{Leg, NtaAgent, NtaEvent, OutgoingHandle};
use sofia_sip::{Addr, Contact, Event, Expires, SipHeaderValue, SipMessage, SipMethod, TextValue};
use sofia_url::Url;
use tokio::sync::{mpsc, Mutex as TokioMutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::{sleep, Instant};
use tracing::{debug, trace, warn};

use crate::error::{NeaError, Result};
use crate::state::{SubState, SubscriptionState, TerminationReason};
use crate::util::{automatic_contact, generate_token, parse_contact, strip_tag};

/// Default subscription lifetime used by upstream Sofia-SIP NEA.
pub const NEA_DEFAULT_EXPIRES: u32 = 3600;

const LOCAL_EXPIRY_GRACE: Duration = Duration::from_secs(2);

/// Which SUBSCRIBE transaction a response belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscribeKind {
    /// Initial subscription.
    Initial,
    /// Periodic or explicit refresh.
    Refresh,
    /// Automatic resubscription after `deactivated` or `probation`.
    Resubscribe,
    /// `Expires: 0` unsubscription.
    Unsubscribe,
}

/// Parameters for creating a subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscribeRequest {
    /// Request-URI / resource URI.
    pub target: String,
    /// Event package name.
    pub event: String,
    /// Optional event `id` parameter.
    pub event_id: Option<String>,
    /// Requested subscription lifetime in seconds.
    pub expires: u32,
    /// Acceptable payload media types. Empty omits the `Accept` header.
    pub accept: Vec<String>,
    /// Optional throttle parameter in seconds.
    pub throttle: Option<u32>,
    /// Optional subscription filter content type.
    pub content_type: Option<String>,
    /// Optional subscription filter body.
    pub payload: Bytes,
    /// Optional local identity override. Defaults to the client-wide local URI.
    pub local: Option<String>,
}

impl SubscribeRequest {
    /// Creates a subscription request for `target` and `event` with the
    /// upstream default one-hour lifetime.
    #[must_use]
    pub fn new(target: impl Into<String>, event: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            event: event.into(),
            event_id: None,
            expires: NEA_DEFAULT_EXPIRES,
            accept: Vec::new(),
            throttle: None,
            content_type: None,
            payload: Bytes::new(),
            local: None,
        }
    }

    /// Sets the event `id` parameter.
    #[must_use]
    pub fn with_event_id(mut self, id: impl Into<String>) -> Self {
        self.event_id = Some(id.into());
        self
    }

    /// Sets the requested lifetime in seconds.
    #[must_use]
    pub fn with_expires(mut self, expires: u32) -> Self {
        self.expires = expires;
        self
    }

    /// Adds one acceptable payload media type.
    #[must_use]
    pub fn with_accept(mut self, media_type: impl Into<String>) -> Self {
        self.accept.push(media_type.into());
        self
    }

    /// Sets the event throttle parameter in seconds.
    #[must_use]
    pub fn with_throttle(mut self, throttle: u32) -> Self {
        self.throttle = Some(throttle);
        self
    }

    /// Sets a subscription filter body and its content type.
    #[must_use]
    pub fn with_filter(
        mut self,
        content_type: impl Into<String>,
        payload: impl Into<Bytes>,
    ) -> Self {
        self.content_type = Some(content_type.into());
        self.payload = payload.into();
        self
    }

    /// Sets the local subscriber identity (`From` URI), either as an addr-spec
    /// or a complete From-style address.
    #[must_use]
    pub fn with_local(mut self, local: impl Into<String>) -> Self {
        self.local = Some(local.into());
        self
    }

    fn validate(&self) -> Result<()> {
        if self.event.trim().is_empty() {
            return Err(NeaError::InvalidMessage(
                "event package name is empty".to_owned(),
            ));
        }
        Url::parse(&self.target)?;
        if !self.payload.is_empty() && self.content_type.is_none() {
            return Err(NeaError::InvalidMessage(
                "subscription filter body requires a content type".to_owned(),
            ));
        }
        for accept in &self.accept {
            Accept::parse(accept.as_bytes())?;
        }
        if let Some(content_type) = &self.content_type {
            ContentType::parse(content_type.as_bytes())?;
        }
        Ok(())
    }
}

/// Subscriber client configuration.
#[derive(Clone, Debug)]
pub struct NeaClientConfig {
    /// Local subscriber URI used when [`SubscribeRequest::local`] is absent.
    pub local_uri: String,
    /// Contact used in SUBSCRIBE requests. When absent, the first bound
    /// transport is converted into a loopback-safe SIP contact.
    pub contact: Option<String>,
    /// Optional `User-Agent` product token suffix.
    pub user_agent: Option<String>,
    /// Reject NOTIFY requests without `Subscription-State` and `Event`.
    pub strict_rfc3265: bool,
    /// Automatically refresh non-terminated subscriptions before they expire.
    pub auto_refresh: bool,
    /// Automatically resubscribe after `terminated;reason=deactivated` or
    /// `terminated;reason=probation`.
    pub auto_resubscribe: bool,
    /// Automatically retry a 423 response using the server's `Min-Expires`.
    pub auto_retry_min_expires: bool,
    /// Application event channel capacity.
    pub event_channel_capacity: usize,
    /// Refresh timer granularity.
    pub timer_interval: Duration,
}

impl Default for NeaClientConfig {
    fn default() -> Self {
        Self {
            local_uri: "sip:nea@localhost.invalid".to_owned(),
            contact: None,
            user_agent: None,
            strict_rfc3265: true,
            auto_refresh: true,
            auto_resubscribe: true,
            auto_retry_min_expires: true,
            event_channel_capacity: 128,
            timer_interval: Duration::from_millis(100),
        }
    }
}

impl NeaClientConfig {
    /// Configuration suitable for fast loopback tests.
    #[must_use]
    pub fn fast_test() -> Self {
        Self {
            timer_interval: Duration::from_millis(10),
            ..Self::default()
        }
    }

    /// Sets the local subscriber URI.
    #[must_use]
    pub fn with_local_uri(mut self, uri: impl Into<String>) -> Self {
        self.local_uri = uri.into();
        self
    }

    /// Sets the contact header value.
    #[must_use]
    pub fn with_contact(mut self, contact: impl Into<String>) -> Self {
        self.contact = Some(contact.into());
        self
    }

    fn validate(&self) -> Result<()> {
        Addr::parse(self.local_uri.as_bytes())?;
        if let Some(contact) = &self.contact {
            parse_contact(contact)?;
        }
        if self.timer_interval.is_zero() {
            return Err(NeaError::InvalidMessage(
                "timer_interval must be nonzero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// A typed NOTIFY payload and state update.
#[derive(Clone, Debug)]
pub struct SubscriberNotification {
    /// Subscription handle.
    pub subscription: NeaSubscription,
    /// Parsed `Subscription-State` header.
    pub state: SubscriptionState,
    /// Event package name.
    pub event: String,
    /// Optional event `id` parameter.
    pub event_id: Option<String>,
    /// Payload content type, when the NOTIFY carries a body.
    pub content_type: Option<String>,
    /// Event payload. Empty when the NOTIFY only carries subscription state.
    pub payload: Bytes,
    /// Optional `SIP-ETag` value.
    pub etag: Option<String>,
}

/// Application-visible subscriber events.
#[derive(Clone, Debug)]
pub enum SubscriberEvent {
    /// A final response arrived for an initial, refresh, resubscribe, or
    /// unsubscribe transaction.
    SubscribeResponse {
        /// Subscription handle.
        subscription: NeaSubscription,
        /// Transaction purpose.
        kind: SubscribeKind,
        /// SIP response status.
        status: u16,
        /// Granted expiration from the response, when present.
        expires: Option<u32>,
    },
    /// A syntactically valid in-dialog NOTIFY arrived and was answered with
    /// `200 OK`.
    Notify(SubscriberNotification),
    /// The local subscription state changed.
    StateChanged {
        /// Subscription handle.
        subscription: NeaSubscription,
        /// New state.
        state: SubState,
    },
    /// The subscription terminated locally or through a terminated NOTIFY.
    Terminated {
        /// Subscription handle.
        subscription: NeaSubscription,
        /// Optional RFC 6665 reason.
        reason: Option<TerminationReason>,
        /// Optional retry hint.
        retry_after: Option<u32>,
        /// Whether the client will automatically attempt a new subscription.
        will_retry: bool,
    },
    /// An asynchronous transport/transaction failure occurred.
    Error {
        /// Subscription handle.
        subscription: NeaSubscription,
        /// Error text.
        message: String,
    },
}

#[derive(Debug)]
struct ClientSubscriptionState {
    substate: SubState,
    refresh_at: Option<Instant>,
    expires_at: Option<Instant>,
    desired_expires: u32,
    granted_expires: Option<u32>,
    notify_received: bool,
    expires_from_notify: bool,
    initial_notify_expires: Option<u32>,
    dialog_active: bool,
    outstanding: Option<SubscribeKind>,
    closed: bool,
    reason: Option<TerminationReason>,
    retry_after: Option<u32>,
}

#[derive(Debug)]
struct SubscriptionInner {
    id: u64,
    event: String,
    event_id: Option<String>,
    accept: Vec<String>,
    throttle: Option<u32>,
    filter_content_type: Option<String>,
    filter_body: Bytes,
    local: Addr,
    remote: Addr,
    leg: Mutex<Leg>,
    state: Mutex<ClientSubscriptionState>,
}

/// Public handle for one client-side subscription.
#[derive(Clone, Debug)]
pub struct NeaSubscription {
    inner: Arc<SubscriptionInner>,
    client: Weak<ClientInner>,
}

impl NeaSubscription {
    /// Stable client-local subscription identifier.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Event package name.
    #[must_use]
    pub fn event(&self) -> String {
        self.inner.event.clone()
    }

    /// Optional event `id` parameter.
    #[must_use]
    pub fn event_id(&self) -> Option<String> {
        self.inner.event_id.clone()
    }

    /// Local subscriber identity.
    #[must_use]
    pub fn local(&self) -> Addr {
        self.inner.local.clone()
    }

    /// Remote resource identity.
    #[must_use]
    pub fn remote(&self) -> Addr {
        self.inner.remote.clone()
    }

    /// Dialog leg currently used by the subscription. After a retryable
    /// termination this changes when the replacement subscription is created.
    #[must_use]
    pub fn leg(&self) -> Leg {
        self.inner
            .leg
            .lock()
            .expect("subscription leg mutex poisoned")
            .clone()
    }

    /// Current high-level subscription state.
    #[must_use]
    pub fn state(&self) -> SubState {
        self.inner
            .state
            .lock()
            .expect("subscription mutex poisoned")
            .substate
    }

    /// Remaining time before the subscription expires according to the most
    /// recent successful response or NOTIFY.
    #[must_use]
    pub fn expires_in(&self) -> Option<Duration> {
        self.inner
            .state
            .lock()
            .expect("subscription mutex poisoned")
            .expires_at
            .map(|instant| instant.saturating_duration_since(Instant::now()))
    }

    /// Sends an immediate refresh using the current requested expiration.
    pub async fn refresh(&self) -> Result<()> {
        let client = self.client.upgrade().ok_or(NeaError::Closed)?;
        send_subscribe(&client, self.inner.clone(), None, SubscribeKind::Refresh).await
    }

    /// Sends an in-dialog `SUBSCRIBE` with `Expires: 0`.
    pub async fn unsubscribe(&self) -> Result<()> {
        let client = self.client.upgrade().ok_or(NeaError::Closed)?;
        send_subscribe(
            &client,
            self.inner.clone(),
            Some(0),
            SubscribeKind::Unsubscribe,
        )
        .await
    }

    /// Locally closes the subscription without sending SIP traffic. Prefer
    /// [`Self::unsubscribe`] for protocol-correct termination.
    pub fn close(&self) {
        let leg = self.leg();
        let mut state = self
            .inner
            .state
            .lock()
            .expect("subscription mutex poisoned");
        state.closed = true;
        state.substate = SubState::Terminated;
        state.refresh_at = None;
        state.expires_at = None;
        drop(state);
        if let Some(client) = self.client.upgrade() {
            let _ = client.agent.remove_leg(&leg.id());
        }
    }
}

#[derive(Debug, Default)]
struct ClientState {
    subscriptions: HashMap<u64, Arc<SubscriptionInner>>,
    next_subscription_id: u64,
}

#[derive(Debug)]
struct ClientInner {
    agent: Arc<NtaAgent>,
    config: NeaClientConfig,
    contact: Option<Contact>,
    state: Mutex<ClientState>,
    event_tx: mpsc::Sender<SubscriberEvent>,
    shutdown: AtomicBool,
    shutdown_notify: Notify,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl ClientInner {
    fn emit(&self, event: SubscriberEvent) {
        if let Err(error) = self.event_tx.try_send(event) {
            trace!(%error, "dropping NEA subscriber event because application channel is full or closed");
        }
    }

    fn emit_state(self: &Arc<Self>, subscription: &Arc<SubscriptionInner>) {
        let state = subscription
            .state
            .lock()
            .expect("subscription mutex poisoned")
            .substate;
        self.emit(SubscriberEvent::StateChanged {
            subscription: self.node_with_server(subscription),
            state,
        });
    }

    fn node_with_server(
        self: &Arc<Self>,
        subscription: &Arc<SubscriptionInner>,
    ) -> NeaSubscription {
        NeaSubscription {
            inner: subscription.clone(),
            client: Arc::downgrade(self),
        }
    }
}

/// SIP event subscriber client.
pub struct NeaClient {
    inner: Arc<ClientInner>,
    event_rx: TokioMutex<mpsc::Receiver<SubscriberEvent>>,
}

impl fmt::Debug for NeaClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NeaClient")
            .field("shutdown", &self.inner.shutdown.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl Drop for NeaClient {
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

impl NeaClient {
    /// Creates an event subscriber around an existing transaction agent.
    /// Bind at least one transport before calling this when using automatic
    /// contacts.
    pub fn new(agent: NtaAgent, config: NeaClientConfig) -> Result<Self> {
        config.validate()?;
        let contact = config.contact.as_deref().map(parse_contact).transpose()?;
        let (event_tx, event_rx) = mpsc::channel(config.event_channel_capacity);
        let inner = Arc::new(ClientInner {
            agent: Arc::new(agent),
            config,
            contact,
            state: Mutex::new(ClientState {
                subscriptions: HashMap::new(),
                next_subscription_id: 1,
            }),
            event_tx,
            shutdown: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
            tasks: Mutex::new(Vec::new()),
        });
        let event_loop = tokio::spawn(client_event_loop(Arc::downgrade(&inner)));
        inner
            .tasks
            .lock()
            .expect("client task mutex poisoned")
            .push(event_loop);
        Ok(Self {
            inner,
            event_rx: TokioMutex::new(event_rx),
        })
    }

    /// Receives the next application-level subscriber event.
    pub async fn next_event(&self) -> Option<SubscriberEvent> {
        self.event_rx.lock().await.recv().await
    }

    /// Creates and sends an initial SUBSCRIBE.
    pub async fn subscribe(&self, request: SubscribeRequest) -> Result<NeaSubscription> {
        request.validate()?;
        if self.inner.shutdown.load(Ordering::SeqCst) {
            return Err(NeaError::Closed);
        }

        let target_url = Url::parse(&request.target)?;
        let remote = Addr {
            display: None,
            url: target_url,
            params: Vec::new(),
            tag: None,
        };
        let local_text = request
            .local
            .clone()
            .unwrap_or_else(|| self.inner.config.local_uri.clone());
        let local = Addr::parse(local_text.as_bytes())?;
        let leg = create_dialog_leg(&self.inner, &local, &remote);

        let (id, subscription) = {
            let mut state = self.inner.state.lock().expect("client mutex poisoned");
            let id = state.next_subscription_id;
            state.next_subscription_id = state.next_subscription_id.saturating_add(1);
            let subscription = Arc::new(SubscriptionInner {
                id,
                event: request.event.clone(),
                event_id: request.event_id.clone(),
                accept: request.accept.clone(),
                throttle: request.throttle,
                filter_content_type: request.content_type.clone(),
                filter_body: request.payload.clone(),
                local: strip_tag(local),
                remote: strip_tag(remote),
                leg: Mutex::new(leg.clone()),
                state: Mutex::new(ClientSubscriptionState {
                    substate: SubState::Embryonic,
                    refresh_at: None,
                    expires_at: None,
                    desired_expires: request.expires,
                    granted_expires: None,
                    notify_received: false,
                    expires_from_notify: false,
                    initial_notify_expires: None,
                    dialog_active: true,
                    outstanding: None,
                    closed: false,
                    reason: None,
                    retry_after: None,
                }),
            });
            state.subscriptions.insert(id, subscription.clone());
            (id, subscription)
        };

        // Subscription timers exit on their own when the subscription is
        // removed, closed, terminated, or the client-wide shutdown flag is
        // set. They are detached so a long-lived client does not accumulate
        // completed JoinHandles for every subscription it ever created.
        tokio::spawn(subscription_timer_loop(Arc::downgrade(&self.inner), id));

        if let Err(error) = send_subscribe(
            &self.inner,
            subscription.clone(),
            Some(request.expires),
            SubscribeKind::Initial,
        )
        .await
        {
            remove_subscription(&self.inner, id);
            let _ = self.inner.agent.remove_leg(&leg.id());
            return Err(error);
        }
        Ok(self.inner.node_with_server(&subscription))
    }

    /// Returns current subscription handles, including retryable embryonic
    /// subscriptions and terminated handles awaiting removal.
    #[must_use]
    pub fn subscriptions(&self) -> Vec<NeaSubscription> {
        self.inner
            .state
            .lock()
            .expect("client mutex poisoned")
            .subscriptions
            .values()
            .map(|subscription| self.inner.node_with_server(subscription))
            .collect()
    }

    /// Removes locally terminated or closed subscription handles. Returns the
    /// number removed.
    pub fn flush(&self) -> usize {
        let mut state = self.inner.state.lock().expect("client mutex poisoned");
        let remove: Vec<u64> = state
            .subscriptions
            .iter()
            .filter(|(_, subscription)| {
                let subscription_state = subscription
                    .state
                    .lock()
                    .expect("subscription mutex poisoned");
                subscription_state.closed
                    || (subscription_state.substate == SubState::Terminated
                        && subscription_state.refresh_at.is_none())
            })
            .map(|(id, _)| *id)
            .collect();
        let mut removed = 0;
        for id in remove {
            if let Some(subscription) = state.subscriptions.remove(&id) {
                let leg = subscription
                    .leg
                    .lock()
                    .expect("subscription leg mutex poisoned")
                    .clone();
                let _ = self.inner.agent.remove_leg(&leg.id());
                removed += 1;
            }
        }
        removed
    }

    /// Shuts down the underlying transaction agent and client tasks. It does
    /// not send unsubscribe requests; call [`NeaSubscription::unsubscribe`]
    /// first when protocol-correct teardown is required.
    pub async fn close(&self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        self.inner.shutdown_notify.notify_waiters();
        self.inner.agent.shutdown().await;
        let tasks =
            std::mem::take(&mut *self.inner.tasks.lock().expect("client task mutex poisoned"));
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
}

async fn client_event_loop(inner: Weak<ClientInner>) {
    loop {
        let Some(inner) = inner.upgrade() else {
            break;
        };
        let Some(event) = inner.agent.next_event().await else {
            break;
        };
        if let NtaEvent::IncomingRequest { transaction, leg } = event {
            if transaction.method() == SipMethod::Notify {
                if let Err(error) = process_notify(&inner, transaction, leg).await {
                    warn!(%error, "failed to process NOTIFY");
                }
            } else if let Err(error) = transaction.reply(405, Some("Method Not Allowed")).await {
                debug!(%error, "failed to reject non-NOTIFY request");
            }
        }
    }
    debug!("NEA client agent event loop stopped");
}

async fn subscription_timer_loop(inner: Weak<ClientInner>, subscription_id: u64) {
    loop {
        let Some(inner) = inner.upgrade() else {
            break;
        };
        if inner.shutdown.load(Ordering::SeqCst) {
            break;
        }
        tokio::select! {
            () = sleep(inner.config.timer_interval) => {}
            () = inner.shutdown_notify.notified() => break,
        }
        let Some(subscription) = get_subscription(&inner, subscription_id) else {
            break;
        };
        {
            let state = subscription
                .state
                .lock()
                .expect("subscription mutex poisoned");
            if state.closed || state.substate == SubState::Terminated {
                break;
            }
        }
        let locally_expired = {
            let state = subscription
                .state
                .lock()
                .expect("subscription mutex poisoned");
            state.outstanding.is_none()
                && state.dialog_active
                && matches!(
                    state.substate,
                    SubState::Pending | SubState::Active | SubState::Extended
                )
                && state
                    .expires_at
                    .is_some_and(|deadline| deadline.elapsed() >= LOCAL_EXPIRY_GRACE)
        };
        if locally_expired {
            terminate_locally(
                &inner,
                &subscription,
                Some(TerminationReason::Timeout),
                None,
                false,
            );
            break;
        }
        let action = {
            let state = subscription
                .state
                .lock()
                .expect("subscription mutex poisoned");
            if state.closed || state.outstanding.is_some() || state.substate == SubState::Terminated
            {
                None
            } else if state
                .refresh_at
                .is_some_and(|instant| instant <= Instant::now())
            {
                if state.substate == SubState::Embryonic {
                    // Both retryable terminations and 423/Min-Expires retries
                    // return to the embryonic state with a refresh deadline.
                    Some(SubscribeKind::Resubscribe)
                } else if state.dialog_active && state.notify_received {
                    (inner.config.auto_refresh && state.desired_expires > 0)
                        .then_some(SubscribeKind::Refresh)
                } else {
                    None
                }
            } else {
                None
            }
        };
        let Some(kind) = action else {
            continue;
        };
        if kind == SubscribeKind::Resubscribe {
            recreate_dialog(&inner, &subscription);
        }
        let expires = subscription
            .state
            .lock()
            .expect("subscription mutex poisoned")
            .desired_expires;
        if let Err(error) = send_subscribe(&inner, subscription.clone(), Some(expires), kind).await
        {
            inner.emit(SubscriberEvent::Error {
                subscription: inner.node_with_server(&subscription),
                message: error.to_string(),
            });
        }
    }
}

async fn process_notify(
    inner: &Arc<ClientInner>,
    transaction: sofia_nta::IncomingHandle,
    matched_leg: Option<Leg>,
) -> Result<()> {
    let request = transaction.request();
    let Some(subscription) = find_subscription_for_notify(inner, &request, matched_leg.as_ref())
    else {
        return transaction
            .reply(481, Some("Subscription Does Not Exist"))
            .await
            .map_err(NeaError::from);
    };

    let strict_missing = (inner.config.strict_rfc3265 && request.event().is_none())
        .then_some("Event Header Missing")
        .or_else(|| {
            (inner.config.strict_rfc3265 && typed_subscription_state(&request).is_none())
                .then_some("NOTIFY Has No Subscription-State Header")
        });
    if let Some(reason) = strict_missing {
        transaction.reply(400, Some(reason)).await?;
        terminate_locally(inner, &subscription, None, None, false);
        return Ok(());
    }

    let Some(event) = request.event() else {
        return transaction
            .reply(400, Some("Event Header Missing"))
            .await
            .map_err(NeaError::from);
    };
    let event_name = String::from_utf8_lossy(&event.event_type).into_owned();
    let event_id = event
        .id
        .as_ref()
        .map(|id| String::from_utf8_lossy(id).into_owned());
    if !event_name.eq_ignore_ascii_case(&subscription.event) || event_id != subscription.event_id {
        return transaction
            .reply(400, Some("Event Does Not Match Subscription"))
            .await
            .map_err(NeaError::from);
    }

    let typed_state = typed_subscription_state(&request);
    let expiration_is_authoritative = typed_state.is_some() || request.expires().is_some();
    let parsed_state = if let Some(wire) = typed_state {
        match SubscriptionState::from_sip(&wire) {
            Ok(state) => state,
            Err(_) => {
                transaction
                    .reply(400, Some("Invalid Subscription-State"))
                    .await?;
                terminate_locally(inner, &subscription, None, None, false);
                return Ok(());
            }
        }
    } else {
        compatibility_subscription_state(&request)
    };

    // A NOTIFY can establish the early dialog before the SUBSCRIBE response.
    if let Some(from) = request.from() {
        let leg = subscription
            .leg
            .lock()
            .expect("subscription leg mutex poisoned")
            .clone();
        if leg.id().remote_tag.is_none() {
            leg.set_remote(from.clone());
            let record_routes: Vec<_> = request.record_routes().into_iter().cloned().collect();
            let target = request
                .contacts()
                .first()
                .map(|contact| contact.url.clone());
            if !record_routes.is_empty() || target.is_some() {
                leg.server_route(&record_routes, target);
            }
        }
        if let Some(cseq) = request.cseq() {
            leg.observe_remote_cseq(cseq.sequence);
        }
    }

    transaction.reply(200, Some("OK")).await?;

    let content_type = request_content_type(&request);
    let etag = request.headers_named("SIP-ETag").find_map(|header| {
        if let SipHeaderValue::SipETag(tag) = &header.value {
            Some(String::from_utf8_lossy(&tag.0).into_owned())
        } else {
            None
        }
    });
    let notification = SubscriberNotification {
        subscription: inner.node_with_server(&subscription),
        state: parsed_state.clone(),
        event: event_name,
        event_id,
        content_type,
        payload: request.body.clone(),
        etag,
    };
    inner.emit(SubscriberEvent::Notify(notification));

    let mut terminated_event = None;
    let state_changed;
    {
        let mut state = subscription
            .state
            .lock()
            .expect("subscription mutex poisoned");
        let previous_state = state.substate;
        state.notify_received = true;
        state.reason = parsed_state.reason.clone();
        state.retry_after = parsed_state.retry_after;
        match parsed_state.state {
            SubState::Terminated => {
                let retryable = matches!(
                    parsed_state.reason,
                    Some(TerminationReason::Deactivated | TerminationReason::Probation)
                ) && inner.config.auto_resubscribe;
                state.dialog_active = false;
                state.expires_at = None;
                if retryable {
                    state.substate = SubState::Embryonic;
                    let delay = retry_delay(&parsed_state.reason, parsed_state.retry_after);
                    state.refresh_at = Some(Instant::now() + delay);
                } else {
                    state.substate = SubState::Terminated;
                    state.refresh_at = None;
                }
                terminated_event = Some((
                    parsed_state.reason.clone(),
                    parsed_state.retry_after,
                    retryable,
                ));
            }
            SubState::Pending | SubState::Active | SubState::Extended => {
                let initial_notification = state.substate == SubState::Embryonic;
                state.substate = parsed_state.state;
                if let Some(expires) = parsed_state.expires {
                    install_notify_expiration(
                        &mut state,
                        expires,
                        expiration_is_authoritative,
                        initial_notification,
                    );
                }
            }
            SubState::Embryonic => {
                state.substate = SubState::Extended;
            }
        }
        state_changed = state.substate != previous_state;
    }

    if state_changed {
        inner.emit_state(&subscription);
    }
    if parsed_state.state == SubState::Terminated {
        let leg = subscription
            .leg
            .lock()
            .expect("subscription leg mutex poisoned")
            .clone();
        let _ = inner.agent.remove_leg(&leg.id());
    }
    if let Some((reason, retry_after, will_retry)) = terminated_event {
        inner.emit(SubscriberEvent::Terminated {
            subscription: inner.node_with_server(&subscription),
            reason,
            retry_after,
            will_retry,
        });
    }
    Ok(())
}

fn retry_delay(reason: &Option<TerminationReason>, retry_after: Option<u32>) -> Duration {
    if *reason == Some(TerminationReason::Probation) {
        // Upstream uses a two-second NEA timer delta and then adds the
        // retry-after hint (or another two seconds when no hint was given).
        Duration::from_secs(u64::from(retry_after.unwrap_or(2)).saturating_add(2))
    } else {
        Duration::ZERO
    }
}

fn compatibility_subscription_state(request: &SipMessage) -> SubscriptionState {
    let delta = request.expires().map_or(3600, |expires| expires.delta);
    SubscriptionState {
        state: if delta == 0 {
            SubState::Terminated
        } else {
            SubState::Active
        },
        extension: None,
        expires: (delta > 0).then_some(delta.min(u64::from(u32::MAX)) as u32),
        reason: None,
        retry_after: None,
        extension_params: Vec::new(),
    }
}

fn terminate_locally(
    inner: &Arc<ClientInner>,
    subscription: &Arc<SubscriptionInner>,
    reason: Option<TerminationReason>,
    retry_after: Option<u32>,
    will_retry: bool,
) {
    {
        let mut state = subscription
            .state
            .lock()
            .expect("subscription mutex poisoned");
        state.substate = SubState::Terminated;
        state.refresh_at = None;
        state.expires_at = None;
        state.granted_expires = None;
        state.dialog_active = false;
        state.reason = reason.clone();
        state.retry_after = retry_after;
    }
    let leg = subscription
        .leg
        .lock()
        .expect("subscription leg mutex poisoned")
        .clone();
    let _ = inner.agent.remove_leg(&leg.id());
    inner.emit_state(subscription);
    inner.emit(SubscriberEvent::Terminated {
        subscription: inner.node_with_server(subscription),
        reason,
        retry_after,
        will_retry,
    });
}

async fn send_subscribe(
    inner: &Arc<ClientInner>,
    subscription: Arc<SubscriptionInner>,
    expires: Option<u32>,
    kind: SubscribeKind,
) -> Result<()> {
    let mut saved_notify_tracking = None;
    {
        let mut state = subscription
            .state
            .lock()
            .expect("subscription mutex poisoned");
        if state.closed {
            return Err(NeaError::Closed);
        }
        if state.outstanding.is_some() {
            return Err(NeaError::InvalidState(
                "a SUBSCRIBE transaction is already outstanding".to_owned(),
            ));
        }
        if !state.dialog_active {
            return Err(NeaError::InvalidState(
                "subscription dialog is not active".to_owned(),
            ));
        }
        if kind != SubscribeKind::Unsubscribe && state.substate == SubState::Terminated {
            return Err(NeaError::InvalidState(
                "terminated subscriptions cannot be refreshed".to_owned(),
            ));
        }
        if kind != SubscribeKind::Unsubscribe {
            // Reset transaction-correlated NOTIFY tracking before the request
            // can reach the wire. NTA starts the transaction actor before
            // send_request returns, so resetting afterwards can erase a fast
            // early NOTIFY on loopback or tightly coupled proxies.
            saved_notify_tracking = Some((
                state.notify_received,
                state.expires_from_notify,
                state.initial_notify_expires,
            ));
            state.notify_received = false;
            state.expires_from_notify = false;
            state.initial_notify_expires = None;
        }
        state.outstanding = Some(kind);
    }

    let build_result = build_subscribe(inner, &subscription, expires).await;
    let request = match build_result {
        Ok(request) => request,
        Err(error) => {
            restore_notify_tracking(&subscription, saved_notify_tracking);
            clear_outstanding(&subscription, kind);
            return Err(error);
        }
    };
    match inner.agent.send_request(request).await {
        Ok(outgoing) => {
            if let Some(expires) = expires {
                subscription
                    .state
                    .lock()
                    .expect("subscription mutex poisoned")
                    .desired_expires = expires;
            }
            trace!(subscription = subscription.id, ?kind, "sent SUBSCRIBE");
            tokio::spawn(monitor_subscribe_response(
                Arc::downgrade(inner),
                subscription.id,
                outgoing,
                kind,
            ));
            Ok(())
        }
        Err(error) => {
            restore_notify_tracking(&subscription, saved_notify_tracking);
            clear_outstanding(&subscription, kind);
            Err(error.into())
        }
    }
}

fn restore_notify_tracking(
    subscription: &Arc<SubscriptionInner>,
    saved: Option<(bool, bool, Option<u32>)>,
) {
    let Some((notify_received, expires_from_notify, initial_notify_expires)) = saved else {
        return;
    };
    let mut state = subscription
        .state
        .lock()
        .expect("subscription mutex poisoned");
    // send_request only fails before the transaction reaches the wire, so the
    // previous transaction-era NOTIFY state is still the best renewal signal.
    // Preserve any independent NOTIFY state that may have arrived meanwhile.
    state.notify_received |= notify_received;
    state.expires_from_notify |= expires_from_notify;
    if state.initial_notify_expires.is_none() {
        state.initial_notify_expires = initial_notify_expires;
    }
}

async fn build_subscribe(
    inner: &Arc<ClientInner>,
    subscription: &Arc<SubscriptionInner>,
    expires: Option<u32>,
) -> Result<SipMessage> {
    let leg = subscription
        .leg
        .lock()
        .expect("subscription leg mutex poisoned")
        .clone();
    let mut request = leg.build_request(SipMethod::Subscribe, inner.agent.config())?;
    let expires = expires.unwrap_or(
        subscription
            .state
            .lock()
            .expect("subscription mutex poisoned")
            .desired_expires,
    );

    let mut event_params = Vec::new();
    if let Some(id) = &subscription.event_id {
        event_params.push(format!("id={id}").into_bytes());
    }
    if let Some(throttle) = subscription.throttle {
        event_params.push(format!("throttle={throttle}").into_bytes());
    }
    request.set_typed_header(
        "Event",
        SipHeaderValue::Event(Event {
            event_type: subscription.event.as_bytes().to_vec(),
            params: event_params,
            id: subscription
                .event_id
                .as_ref()
                .map(|id| id.as_bytes().to_vec()),
        }),
    );
    request.set_typed_header(
        "Expires",
        SipHeaderValue::Expires(Expires {
            date: 0,
            delta: u64::from(expires),
        }),
    );
    if !subscription.accept.is_empty() {
        let accept = Accept::parse(subscription.accept.join(", ").as_bytes())?;
        request.set_typed_header("Accept", SipHeaderValue::Accept(accept));
    }
    let contact = client_contact(inner, subscription).await?;
    request.set_typed_header("Contact", SipHeaderValue::Contact(vec![contact]));
    let user_agent = user_agent(inner);
    request.set_typed_header(
        "User-Agent",
        SipHeaderValue::UserAgent(TextValue(user_agent.into_bytes())),
    );
    if !subscription.filter_body.is_empty() {
        if let Some(content_type) = &subscription.filter_content_type {
            request.set_typed_header(
                "Content-Type",
                SipHeaderValue::ContentType(ContentType::parse(content_type.as_bytes())?),
            );
        }
        request.set_body(subscription.filter_body.clone());
    }
    Ok(request)
}

async fn monitor_subscribe_response(
    inner: Weak<ClientInner>,
    subscription_id: u64,
    outgoing: OutgoingHandle,
    kind: SubscribeKind,
) {
    loop {
        let Some(inner) = inner.upgrade() else {
            return;
        };
        let Some(response) = outgoing.next_response().await else {
            let Some(subscription) = get_subscription(&inner, subscription_id) else {
                return;
            };
            clear_outstanding(&subscription, kind);
            inner.emit(SubscriberEvent::Error {
                subscription: inner.node_with_server(&subscription),
                message: "SUBSCRIBE transaction ended without a final response".to_owned(),
            });
            return;
        };
        let Some(status_line) = response.status_line() else {
            continue;
        };
        let status = status_line.status;
        if status < 200 {
            continue;
        }
        let Some(subscription) = get_subscription(&inner, subscription_id) else {
            return;
        };
        clear_outstanding(&subscription, kind);
        let expires = response.expires().map(|expires| {
            if expires.date != 0 {
                expires
                    .date
                    .saturating_add(expires.delta)
                    .saturating_sub(sofia_msg::msg_now())
            } else {
                expires.delta
            }
            .min(u64::from(u32::MAX)) as u32
        });
        inner.emit(SubscriberEvent::SubscribeResponse {
            subscription: inner.node_with_server(&subscription),
            kind,
            status,
            expires,
        });

        if (200..300).contains(&status) {
            if let Some(to) = response.to() {
                if to.tag.is_some() {
                    subscription
                        .leg
                        .lock()
                        .expect("subscription leg mutex poisoned")
                        .set_remote(to.clone());
                }
            }
            let leg = subscription
                .leg
                .lock()
                .expect("subscription leg mutex poisoned")
                .clone();
            let record_routes: Vec<_> = response.record_routes().into_iter().cloned().collect();
            let target = response
                .contacts()
                .first()
                .map(|contact| contact.url.clone());
            if !record_routes.is_empty() {
                leg.client_route(&record_routes, target);
            } else if let Some(contact) = response.contacts().first() {
                // Responses to in-dialog refreshes normally omit Record-Route.
                // Preserve the established route set while still accepting a
                // target refresh from Contact.
                leg.set_remote_target(contact);
            }

            let mut state = subscription
                .state
                .lock()
                .expect("subscription mutex poisoned");
            apply_successful_subscribe_response(&mut state, kind, expires);
        } else if status == 423 && inner.config.auto_retry_min_expires {
            if let Some(min_expires) = response_min_expires(&response) {
                let mut state = subscription
                    .state
                    .lock()
                    .expect("subscription mutex poisoned");
                state.desired_expires = min_expires;
                state.substate = SubState::Embryonic;
                state.refresh_at = Some(Instant::now());
                state.expires_at = None;
            } else {
                terminate_locally(&inner, &subscription, None, None, false);
            }
        } else {
            terminate_locally(&inner, &subscription, None, None, false);
        }
        return;
    }
}

fn refresh_delay(expires: u32) -> Duration {
    if expires > 60 {
        Duration::from_secs(u64::from(expires - 30))
    } else {
        Duration::from_millis(u64::from(expires) * 500)
    }
}

fn install_expiration(state: &mut ClientSubscriptionState, expires: u32) {
    let now = Instant::now();
    if expires == 0 {
        state.expires_at = None;
        state.refresh_at = None;
        return;
    }
    state.expires_at = Some(now + Duration::from_secs(u64::from(expires)));
    state.refresh_at = Some(now + refresh_delay(expires));
}

fn install_notify_expiration(
    state: &mut ClientSubscriptionState,
    expires: u32,
    authoritative: bool,
    initial_notification: bool,
) {
    if authoritative {
        state.expires_from_notify = true;
        if initial_notification {
            // A new subscription's first NOTIFY is sent immediately after the
            // subscription is created, so its countdown is also a conservative
            // lease estimate. Unlike ordinary event updates, it can therefore
            // constrain a later response that omits expiration information.
            state.initial_notify_expires = Some(
                state
                    .initial_notify_expires
                    .map_or(expires, |previous| previous.min(expires)),
            );
            state.granted_expires = Some(
                state
                    .granted_expires
                    .map_or(expires, |previous| previous.min(expires)),
            );
        }
        install_expiration(state, expires);
    } else if state.expires_at.is_none() {
        // RFC 3265 compatibility synthesizes a one-hour expiration when the
        // NOTIFY carries no expiration at all. Use that only as a fallback:
        // unlike a real expires parameter, it must not overwrite the lifetime
        // negotiated by the SUBSCRIBE transaction.
        install_expiration(state, expires);
    }
}

fn apply_successful_subscribe_response(
    state: &mut ClientSubscriptionState,
    kind: SubscribeKind,
    expires: Option<u32>,
) {
    if kind == SubscribeKind::Unsubscribe || expires == Some(0) {
        state.refresh_at = None;
        state.expires_at = None;
        state.granted_expires = None;
    } else if state.dialog_active && state.substate != SubState::Terminated {
        // A successful refresh is proof that this SUBSCRIBE transaction was
        // renewed, even when an earlier NOTIFY already arrived on the dialog.
        // During initial subscription, however, an expires-bearing NOTIFY is
        // authoritative and may deliberately shorten the lifetime in the
        // response that arrives afterwards.
        let response_is_authoritative = match kind {
            SubscribeKind::Initial | SubscribeKind::Resubscribe => !state.expires_from_notify,
            SubscribeKind::Refresh => true,
            SubscribeKind::Unsubscribe => false,
        };
        if let Some(expires) = expires {
            // Record the explicit response lease even when an early NOTIFY
            // wins the deadline ordering race. For a new dialog, the first
            // NOTIFY is the initial notification; when it deliberately
            // shortened the response lease, keep the shorter value as the
            // conservative fallback. Ordinary event-update countdowns never
            // become leases.
            let transaction_is_initial =
                matches!(kind, SubscribeKind::Initial | SubscribeKind::Resubscribe)
                    && state.expires_from_notify;
            let lease = if transaction_is_initial {
                state
                    .initial_notify_expires
                    .map_or(expires, |notify| notify.min(expires))
            } else {
                expires
            };
            state.granted_expires = (lease > 0).then_some(lease);
        }
        if response_is_authoritative {
            if let Some(expires) = expires {
                install_expiration(state, expires);
            } else if !state.expires_from_notify {
                // RFC 6665 requires successful responses to carry Expires, but
                // legacy peers sometimes omit it. In that case a successful
                // refresh still renews the subscription, so use the requested
                // lifetime unless this transaction already received an
                // expires-bearing NOTIFY. Never widen a shorter lifetime the
                // notifier previously granted in a response: it remains the
                // best upper bound for this noncompliant peer.
                let fallback = state
                    .granted_expires
                    .map_or(state.desired_expires, |granted| {
                        granted.min(state.desired_expires)
                    });
                install_expiration(state, fallback);
                state.granted_expires = (fallback > 0).then_some(fallback);
            }
        }
    }
}

fn clear_outstanding(subscription: &Arc<SubscriptionInner>, kind: SubscribeKind) {
    let mut state = subscription
        .state
        .lock()
        .expect("subscription mutex poisoned");
    if state.outstanding == Some(kind) {
        state.outstanding = None;
    }
}

fn create_dialog_leg(inner: &Arc<ClientInner>, local: &Addr, remote: &Addr) -> Leg {
    let call_id = format!("{}@sofia-nea", generate_token(20));
    let leg = Leg::new_dialog(strip_tag(local.clone()), strip_tag(remote.clone()), call_id);
    leg.set_local_tag(generate_token(12));
    inner.agent.insert_leg(leg.clone());
    leg
}

fn recreate_dialog(inner: &Arc<ClientInner>, subscription: &Arc<SubscriptionInner>) {
    let old_leg = subscription
        .leg
        .lock()
        .expect("subscription leg mutex poisoned")
        .clone();
    let _ = inner.agent.remove_leg(&old_leg.id());
    let leg = create_dialog_leg(inner, &subscription.local, &subscription.remote);
    *subscription
        .leg
        .lock()
        .expect("subscription leg mutex poisoned") = leg;
    let mut state = subscription
        .state
        .lock()
        .expect("subscription mutex poisoned");
    state.dialog_active = true;
    state.notify_received = false;
    state.expires_from_notify = false;
    state.initial_notify_expires = None;
    state.granted_expires = None;
}

async fn client_contact(
    inner: &Arc<ClientInner>,
    subscription: &Arc<SubscriptionInner>,
) -> Result<Contact> {
    if let Some(contact) = &inner.contact {
        return Ok(contact.clone());
    }
    let user = subscription
        .local
        .url
        .user
        .as_deref()
        .unwrap_or("nea")
        .to_owned();
    automatic_contact(&inner.agent, &user).await
}

fn user_agent(inner: &Arc<ClientInner>) -> String {
    let suffix = inner.config.user_agent.as_deref().unwrap_or("");
    if suffix.is_empty() {
        "sofia-nea/3.0".to_owned()
    } else {
        format!("{suffix} sofia-nea/3.0")
    }
}

fn response_min_expires(response: &SipMessage) -> Option<u32> {
    response.headers_named("Min-Expires").find_map(|header| {
        if let SipHeaderValue::MinExpires(min_expires) = &header.value {
            Some(min_expires.0.min(u64::from(u32::MAX)) as u32)
        } else {
            None
        }
    })
}

fn typed_subscription_state(request: &SipMessage) -> Option<sofia_sip::SubscriptionState> {
    request
        .headers_named("Subscription-State")
        .find_map(|header| {
            if let SipHeaderValue::SubscriptionState(state) = &header.value {
                Some(state.clone())
            } else {
                None
            }
        })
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

fn find_subscription_for_notify(
    inner: &Arc<ClientInner>,
    request: &SipMessage,
    matched_leg: Option<&Leg>,
) -> Option<Arc<SubscriptionInner>> {
    let state = inner.state.lock().expect("client mutex poisoned");
    if let Some(matched_leg) = matched_leg {
        let id = matched_leg.id();
        if let Some(subscription) = state.subscriptions.values().find(|subscription| {
            subscription
                .leg
                .lock()
                .expect("subscription leg mutex poisoned")
                .id()
                == id
        }) {
            return Some(subscription.clone());
        }
    }

    let call_id = request.call_id()?.id.clone();
    let local_tag = request.to().and_then(|to| to.tag.clone());
    let remote_tag = request.from().and_then(|from| from.tag.clone());
    state
        .subscriptions
        .values()
        .find(|subscription| {
            let id = subscription
                .leg
                .lock()
                .expect("subscription leg mutex poisoned")
                .id();
            id.call_id == call_id
                && id.local_tag == local_tag
                && (id.remote_tag.is_none() || id.remote_tag == remote_tag)
        })
        .cloned()
}

fn get_subscription(inner: &Arc<ClientInner>, id: u64) -> Option<Arc<SubscriptionInner>> {
    inner
        .state
        .lock()
        .expect("client mutex poisoned")
        .subscriptions
        .get(&id)
        .cloned()
}

fn remove_subscription(inner: &Arc<ClientInner>, id: u64) -> Option<Arc<SubscriptionInner>> {
    inner
        .state
        .lock()
        .expect("client mutex poisoned")
        .subscriptions
        .remove(&id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_second_refresh_delay_is_before_expiry() {
        assert_eq!(refresh_delay(1), Duration::from_millis(500));
        assert_eq!(refresh_delay(2), Duration::from_secs(1));
        assert_eq!(refresh_delay(60), Duration::from_secs(30));
        assert_eq!(refresh_delay(61), Duration::from_secs(31));
    }

    fn client_state(substate: SubState, dialog_active: bool) -> ClientSubscriptionState {
        ClientSubscriptionState {
            substate,
            refresh_at: None,
            expires_at: None,
            desired_expires: 0,
            granted_expires: None,
            notify_received: true,
            expires_from_notify: false,
            initial_notify_expires: None,
            dialog_active,
            outstanding: None,
            closed: false,
            reason: None,
            retry_after: None,
        }
    }

    #[test]
    fn refresh_response_extends_expiry_even_after_a_notify() {
        let mut state = client_state(SubState::Active, true);
        let before = Instant::now();
        apply_successful_subscribe_response(&mut state, SubscribeKind::Refresh, Some(2));
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline >= before + Duration::from_secs(2)));
        assert!(state.refresh_at.is_some());
    }

    #[test]
    fn initial_response_does_not_overwrite_a_notify_expiration() {
        let mut state = client_state(SubState::Active, true);
        state.expires_from_notify = true;
        let notify_deadline = Instant::now() + Duration::from_secs(1);
        let notify_refresh = Instant::now() + Duration::from_millis(500);
        state.expires_at = Some(notify_deadline);
        state.refresh_at = Some(notify_refresh);
        apply_successful_subscribe_response(&mut state, SubscribeKind::Initial, Some(4));
        assert_eq!(state.expires_at, Some(notify_deadline));
        assert_eq!(state.refresh_at, Some(notify_refresh));
    }

    #[test]
    fn initial_response_applies_when_notify_omitted_expiration() {
        let mut state = client_state(SubState::Active, true);
        let before = Instant::now();
        apply_successful_subscribe_response(&mut state, SubscribeKind::Initial, Some(2));
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline >= before + Duration::from_secs(2)));
    }

    #[test]
    fn compatibility_default_expiration_does_not_replace_response_deadline() {
        let mut state = client_state(SubState::Active, true);
        let response_deadline = Instant::now() + Duration::from_secs(2);
        state.expires_at = Some(response_deadline);
        install_notify_expiration(&mut state, 3600, false, false);
        assert_eq!(state.expires_at, Some(response_deadline));
        assert!(!state.expires_from_notify);
    }

    #[test]
    fn response_can_replace_compatibility_default_expiration() {
        let mut state = client_state(SubState::Active, true);
        install_notify_expiration(&mut state, 3600, false, false);
        assert!(state.expires_at.is_some());
        apply_successful_subscribe_response(&mut state, SubscribeKind::Initial, Some(2));
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline < Instant::now() + Duration::from_secs(3)));
    }

    #[test]
    fn missing_refresh_expiration_renews_with_the_requested_lifetime() {
        let mut state = client_state(SubState::Active, true);
        state.desired_expires = 2;
        install_notify_expiration(&mut state, 3600, false, false);
        let before = Instant::now();
        apply_successful_subscribe_response(&mut state, SubscribeKind::Refresh, None);
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline >= before + Duration::from_secs(2)));
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline < before + Duration::from_secs(3)));
    }

    #[test]
    fn missing_refresh_expiration_does_not_widen_a_previous_cap() {
        let mut state = client_state(SubState::Active, true);
        state.desired_expires = 4;
        apply_successful_subscribe_response(&mut state, SubscribeKind::Initial, Some(1));
        let before = Instant::now();
        apply_successful_subscribe_response(&mut state, SubscribeKind::Refresh, None);
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline < before + Duration::from_secs(2)));
    }

    #[test]
    fn early_notify_cap_is_retained_when_response_arrives_later() {
        let mut state = client_state(SubState::Active, true);
        state.desired_expires = 4;
        install_notify_expiration(&mut state, 1, true, true);
        apply_successful_subscribe_response(&mut state, SubscribeKind::Initial, Some(1));
        assert_eq!(state.granted_expires, Some(1));
        state.expires_from_notify = false;
        state.initial_notify_expires = None;
        let before = Instant::now();
        apply_successful_subscribe_response(&mut state, SubscribeKind::Refresh, None);
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline < before + Duration::from_secs(2)));
    }

    #[test]
    fn initial_notify_cap_is_retained_when_it_arrives_after_response() {
        let mut state = client_state(SubState::Active, true);
        state.desired_expires = 4;
        apply_successful_subscribe_response(&mut state, SubscribeKind::Initial, Some(4));
        install_notify_expiration(&mut state, 1, true, true);
        assert_eq!(state.granted_expires, Some(1));
        state.expires_from_notify = false;
        state.initial_notify_expires = None;
        let before = Instant::now();
        apply_successful_subscribe_response(&mut state, SubscribeKind::Refresh, None);
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline < before + Duration::from_secs(2)));
    }

    #[test]
    fn notify_countdown_does_not_become_the_refresh_fallback_lease() {
        let mut state = client_state(SubState::Active, true);
        state.desired_expires = 4;
        apply_successful_subscribe_response(&mut state, SubscribeKind::Initial, Some(4));
        install_notify_expiration(&mut state, 1, true, false);
        // Sending the refresh starts a new transaction-correlated notification
        // window, so the earlier countdown no longer blocks response handling.
        state.expires_from_notify = false;
        let before = Instant::now();
        apply_successful_subscribe_response(&mut state, SubscribeKind::Refresh, None);
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline >= before + Duration::from_secs(4)));
    }

    #[test]
    fn missing_refresh_expiration_preserves_a_current_notify_grant() {
        let mut state = client_state(SubState::Active, true);
        state.desired_expires = 4;
        install_notify_expiration(&mut state, 1, true, false);
        let before = Instant::now();
        apply_successful_subscribe_response(&mut state, SubscribeKind::Refresh, None);
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline < before + Duration::from_secs(2)));
    }

    #[test]
    fn explicit_notify_expiration_is_authoritative() {
        let mut state = client_state(SubState::Active, true);
        install_notify_expiration(&mut state, 2, true, false);
        assert!(state.expires_from_notify);
        apply_successful_subscribe_response(&mut state, SubscribeKind::Initial, Some(4));
        assert!(state
            .expires_at
            .is_some_and(|deadline| deadline < Instant::now() + Duration::from_secs(3)));
    }

    #[test]
    fn late_success_response_does_not_resurrect_a_terminated_dialog() {
        let mut state = client_state(SubState::Embryonic, false);
        apply_successful_subscribe_response(&mut state, SubscribeKind::Initial, Some(2));
        assert_eq!(state.expires_at, None);
        assert_eq!(state.refresh_at, None);
    }

    #[test]
    fn retry_delays_match_upstream_deactivated_and_probation_rules() {
        assert_eq!(
            retry_delay(&Some(TerminationReason::Deactivated), None),
            Duration::ZERO
        );
        assert_eq!(
            retry_delay(&Some(TerminationReason::Probation), None),
            Duration::from_secs(4)
        );
        assert_eq!(
            retry_delay(&Some(TerminationReason::Probation), Some(17)),
            Duration::from_secs(19)
        );
    }
}
