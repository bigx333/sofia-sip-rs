//! Asynchronous high-level user-agent runtime.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sofia_iptsec::AuthClient;
use sofia_nta::{IncomingHandle, NtaAgent, OutgoingHandle};
use sofia_sip::{SipMessage, SipMethod};
use sofia_tport::{TpName, TransportProtocol};
use tokio::sync::{mpsc, oneshot, Mutex as TokioMutex};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::config::NuaConfig;
use crate::dialog::{DialogState, DialogUsage};
use crate::error::{NuaError, Result};
use crate::event::{CallState, EventEnvelope, NuaEvent, StateEvent};
use crate::handle::{CommandSender, HandleCommand, NuaCommand, NuaHandle};
use crate::register::RegistrationState;
use crate::session::CallSession;
use crate::simple::{
    NotifierState, PublicationServerState, PublicationState, SubscriptionClientState,
};

/// Kind of outgoing client transaction tracked by the actor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PendingKind {
    Invite,
    Cancel,
    Bye,
    Update,
    Prack,
    Options,
    Message,
    Info,
    Register,
    Unregister,
    Subscribe,
    Notify,
    Refer,
    Publish,
    Other(SipMethod),
}

#[derive(Clone, Debug)]
pub(crate) struct PendingTransaction {
    pub handle_id: u64,
    pub kind: PendingKind,
    pub shutdown: bool,
    pub request: SipMessage,
}

/// Authentication retry state. REGISTER uses its dedicated CSeq/Call-ID
/// state machine; other methods retry the stored request after credentials
/// are supplied.
#[derive(Clone, Debug)]
pub(crate) enum PendingAuthentication {
    Register {
        unregister: bool,
    },
    Request {
        kind: PendingKind,
        request: SipMessage,
        shutdown: bool,
    },
}

#[derive(Debug)]
pub(crate) struct HandleState {
    pub remote_uri: String,
    pub auth: AuthClient,
    pub dialog: Option<DialogState>,
    pub call: Option<CallSession>,
    pub registration: Option<RegistrationState>,
    pub subscription: Option<SubscriptionClientState>,
    pub notifier: Option<NotifierState>,
    pub publication: Option<PublicationState>,
    pub pending_authentication: Option<PendingAuthentication>,
    /// Server transaction identifiers in reverse chronological order.
    pub pending_server: Vec<u64>,
}

impl HandleState {
    fn new(_id: u64, remote_uri: String) -> Self {
        Self {
            remote_uri,
            auth: AuthClient::new(),
            dialog: None,
            call: None,
            registration: None,
            subscription: None,
            notifier: None,
            publication: None,
            pending_authentication: None,
            pending_server: Vec::new(),
        }
    }
}

/// Kind of incoming server transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IncomingKind {
    Invite,
    Register,
    Subscribe,
    Notify,
    Refer,
    Publish,
    Message,
    Options,
    Info,
    Prack,
    Update,
    Bye,
    Other(SipMethod),
}

impl IncomingKind {
    pub(crate) fn from_method(method: &SipMethod) -> Self {
        match method {
            SipMethod::Invite => Self::Invite,
            SipMethod::Register => Self::Register,
            SipMethod::Subscribe => Self::Subscribe,
            SipMethod::Notify => Self::Notify,
            SipMethod::Refer => Self::Refer,
            SipMethod::Publish => Self::Publish,
            SipMethod::Message => Self::Message,
            SipMethod::Options => Self::Options,
            SipMethod::Info => Self::Info,
            SipMethod::Prack => Self::Prack,
            SipMethod::Update => Self::Update,
            SipMethod::Bye => Self::Bye,
            other => Self::Other(other.clone()),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct IncomingRecord {
    pub handle_id: u64,
    pub transaction: Arc<IncomingHandle>,
    pub kind: IncomingKind,
}

#[derive(Clone, Debug)]
pub(crate) enum TimerMessage {
    RegisterRefresh {
        handle_id: u64,
        generation: u64,
    },
    SessionRefresh {
        handle_id: u64,
        generation: u64,
    },
    SessionExpire {
        handle_id: u64,
        generation: u64,
    },
    SubscriptionRefresh {
        handle_id: u64,
        generation: u64,
    },
    SubscriptionServerExpire {
        handle_id: u64,
        event: String,
        generation: u64,
    },
    PublicationRefresh {
        handle_id: u64,
        generation: u64,
    },
    PublicationServerExpire {
        key: String,
        etag: String,
    },
    ShutdownFinalize,
}

#[derive(Debug)]
pub(crate) enum InternalMessage {
    OutgoingResponse {
        transaction_id: u64,
        response: SipMessage,
    },
    OutgoingTerminated {
        transaction_id: u64,
    },
    Timer(TimerMessage),
}

/// High-level asynchronous SIP user agent.
///
/// `Nua` is a command endpoint. Protocol state is serialized in one actor
/// task, while the transaction layer retains responsibility for retransmits,
/// DNS failover, server transactions, and transport handling.
pub struct Nua {
    commands: CommandSender,
    next_handle_id: Arc<AtomicU64>,
    local_addrs: Vec<SocketAddr>,
    actor: TokioMutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for Nua {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Nua")
            .field("local_addrs", &self.local_addrs)
            .finish_non_exhaustive()
    }
}

impl Drop for Nua {
    fn drop(&mut self) {
        // Ask the actor to close even when the application forgets the async
        // graceful shutdown. The command channel is not closed by the drop
        // itself because in-flight handles may still hold senders.
        let (respond, _result) = oneshot::channel();
        let _ = self.commands.send(NuaCommand::Shutdown { respond });
    }
}

impl Nua {
    /// Starts a user agent, binds its configured transports, and returns the
    /// command endpoint plus the application event stream.
    pub async fn start(mut config: NuaConfig) -> Result<(Self, mpsc::UnboundedReceiver<NuaEvent>)> {
        config.validate()?;
        let mut nta_config = config.nta_config.clone();
        nta_config.user_agent = Some(config.user_agent.clone());
        if let Some(proxy) = &config.outbound_proxy {
            nta_config.default_proxy = Some(sofia_url::Url::parse(proxy)?);
        }
        if let Some(interval) = config.outbound.stream_keepalive_interval {
            nta_config.transport.keepalive_interval = Some(interval);
        }
        config.nta_config = nta_config.clone();

        let agent = NtaAgent::new(nta_config).map_err(NuaError::Nta)?;
        let mut local_addrs = Vec::new();
        for protocol in &config.transport_protocols {
            let handle = agent
                .bind_tport(&TpName::new(
                    *protocol,
                    config.bind_addr.ip().to_string(),
                    Some(config.bind_addr.port()),
                ))
                .await
                .map_err(NuaError::Nta)?;
            local_addrs.push(handle.local_addr());
        }

        if config.contact_uri.is_none() {
            let first_addr = local_addrs.first().copied().unwrap_or(config.bind_addr);
            let protocol = config
                .transport_protocols
                .first()
                .copied()
                .unwrap_or(TransportProtocol::Udp);
            let user = sofia_url::Url::parse(&config.from_uri)
                .ok()
                .and_then(|url| url.user)
                .unwrap_or_else(|| "nua".to_owned());
            let host = match first_addr.ip() {
                std::net::IpAddr::V6(ip) => format!("[{ip}]"),
                std::net::IpAddr::V4(ip) => ip.to_string(),
            };
            config.contact_uri = Some(format!(
                "sip:{}@{}:{};transport={}",
                user,
                host,
                first_addr.port(),
                protocol.as_str()
            ));
        }

        let (commands, command_rx) = mpsc::unbounded_channel();
        let (internal_tx, internal_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let next_handle_id = Arc::new(AtomicU64::new(1));
        let actor = Actor {
            config,
            agent,
            commands: commands.clone(),
            command_rx,
            internal_tx,
            internal_rx,
            event_tx,
            handles: HashMap::new(),
            incoming: HashMap::new(),
            transactions: HashMap::new(),
            publications: HashMap::new(),
            next_handle_id: next_handle_id.clone(),
            shutdown_started: false,
            shutdown_pending: 0,
            shutdown_waiters: Vec::new(),
            exiting: false,
            reap_candidates: std::collections::HashSet::new(),
        };
        let task = tokio::spawn(actor.run());
        let nua = Self {
            commands,
            next_handle_id,
            local_addrs,
            actor: TokioMutex::new(Some(task)),
        };
        Ok((nua, event_rx))
    }

    /// Bound local transport addresses in the order of
    /// `NuaConfig::transport_protocols`.
    #[must_use]
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Creates an operation handle for a remote URI.
    #[must_use]
    pub fn handle(&self, to_uri: impl Into<String>) -> NuaHandle {
        let to_uri = to_uri.into();
        let id = self.next_handle_id.fetch_add(1, Ordering::SeqCst);
        let handle = NuaHandle::new(id, to_uri.clone(), self.commands.clone());
        let _ = self
            .commands
            .send(NuaCommand::RegisterHandle { id, to_uri });
        handle
    }

    /// Reconstructs a command endpoint for a handle identifier learned from
    /// an event. This is useful when the application stores only numeric IDs.
    #[must_use]
    pub fn handle_by_id(&self, id: u64) -> NuaHandle {
        NuaHandle::new(id, String::new(), self.commands.clone())
    }

    /// Gracefully terminates active registrations, subscriptions, and calls,
    /// then shuts down the transaction agent.
    pub async fn shutdown(&self) -> Result<()> {
        let (respond, result) = oneshot::channel();
        self.commands
            .send(NuaCommand::Shutdown { respond })
            .map_err(|_| NuaError::Closed)?;
        result.await.map_err(|_| NuaError::Closed)??;
        if let Some(task) = self.actor.lock().await.take() {
            let _ = task.await;
        }
        Ok(())
    }
}

pub(crate) struct Actor {
    pub config: NuaConfig,
    pub agent: NtaAgent,
    pub commands: CommandSender,
    pub command_rx: mpsc::UnboundedReceiver<NuaCommand>,
    pub internal_tx: mpsc::UnboundedSender<InternalMessage>,
    pub internal_rx: mpsc::UnboundedReceiver<InternalMessage>,
    pub event_tx: mpsc::UnboundedSender<NuaEvent>,
    pub handles: HashMap<u64, HandleState>,
    pub incoming: HashMap<u64, IncomingRecord>,
    pub transactions: HashMap<u64, PendingTransaction>,
    /// Server-side RFC 3903 documents keyed by `event|publisher`.
    pub publications: HashMap<String, PublicationServerState>,
    pub next_handle_id: Arc<AtomicU64>,
    pub shutdown_started: bool,
    pub shutdown_pending: usize,
    pub shutdown_waiters: Vec<oneshot::Sender<Result<()>>>,
    pub exiting: bool,
    /// Handles whose last activity ended and which should be reaped when
    /// they hold no live protocol state. Candidates are only ever added when
    /// state is removed, so a freshly created handle the application has not
    /// used yet is never reaped out from under it.
    pub reap_candidates: std::collections::HashSet<u64>,
}

impl Actor {
    async fn run(mut self) {
        loop {
            if self.exiting {
                break;
            }
            tokio::select! {
                command = self.command_rx.recv() => {
                    let Some(command) = command else { break };
                    self.process_command(command).await;
                }
                internal = self.internal_rx.recv() => {
                    let Some(message) = internal else { continue };
                    self.process_internal(message).await;
                }
                event = self.agent.next_event() => {
                    let Some(event) = event else { continue };
                    self.process_nta_event(event).await;
                }
            }
            self.sweep_reap_candidates();
        }
        debug!("NUA actor stopped");
    }

    pub(crate) fn allocate_handle(&mut self, remote_uri: String) -> NuaHandle {
        let id = self.next_handle_id.fetch_add(1, Ordering::SeqCst);
        self.handles
            .entry(id)
            .or_insert_with(|| HandleState::new(id, remote_uri.clone()));
        NuaHandle::new(id, remote_uri, self.commands.clone())
    }

    /// Drops handle state that no longer tracks anything. Handles are cheap
    /// identifiers in the public API and any later command recreates this
    /// state, so reaping is invisible to applications; what must not be
    /// reaped is live protocol state (dialogs, registrations, subscriptions,
    /// publications, transactions in flight, or requests awaiting an
    /// application answer). Without this, every out-of-dialog OPTIONS or
    /// MESSAGE and every completed call accumulated forever.
    /// Marks a handle as having just finished some activity; the run loop
    /// reaps it if nothing alive remains.
    pub(crate) fn mark_reap_candidate(&mut self, handle_id: u64) {
        self.reap_candidates.insert(handle_id);
    }

    fn sweep_reap_candidates(&mut self) {
        if self.reap_candidates.is_empty() {
            return;
        }
        let candidates = std::mem::take(&mut self.reap_candidates);
        let busy_incoming: std::collections::HashSet<u64> = self
            .incoming
            .values()
            .map(|record| record.handle_id)
            .collect();
        let busy_outgoing: std::collections::HashSet<u64> = self
            .transactions
            .values()
            .map(|transaction| transaction.handle_id)
            .collect();
        for id in candidates {
            if busy_incoming.contains(&id) || busy_outgoing.contains(&id) {
                continue;
            }
            let Some(handle) = self.handles.get(&id) else {
                continue;
            };
            let dialog_active = handle
                .dialog
                .as_ref()
                .is_some_and(DialogState::has_active_usage);
            let call_active = handle
                .call
                .as_ref()
                .is_some_and(|call| call.state != crate::event::CallState::Terminated);
            let subscription_active = handle
                .subscription
                .as_ref()
                .is_some_and(|subscription| subscription.state != sofia_nea::SubState::Terminated);
            let notifier_active = handle
                .notifier
                .as_ref()
                .is_some_and(|notifier| notifier.state != sofia_nea::SubState::Terminated);
            let retained = dialog_active
                || call_active
                || handle
                    .registration
                    .as_ref()
                    .is_some_and(|registration| registration.active || registration.unregistering)
                || subscription_active
                || notifier_active
                || handle.publication.is_some()
                || handle.pending_authentication.is_some()
                || !handle.pending_server.is_empty();
            if !retained {
                tracing::debug!(handle_id = id, "reaping idle handle state");
                self.handles.remove(&id);
            }
        }
    }

    pub(crate) fn public_handle(&self, id: u64) -> NuaHandle {
        let remote = self
            .handles
            .get(&id)
            .map(|state| state.remote_uri.clone())
            .unwrap_or_default();
        NuaHandle::new(id, remote, self.commands.clone())
    }

    /// Contact URI preferred for dialog-creating requests and responses. A
    /// registrar-assigned public GRUU is used when RFC 5626 GRUU behavior is
    /// enabled; otherwise the configured local contact is used.
    pub(crate) fn contact_uri_for_requests(&self) -> String {
        if self.config.outbound.enabled && self.config.outbound.gruuize {
            if let Some(gruu) = self.handles.values().find_map(|handle| {
                handle.registration.as_ref().and_then(|registration| {
                    registration
                        .active
                        .then_some(registration.pub_gruu.as_ref())
                        .flatten()
                })
            }) {
                return gruu.clone();
            }
        }
        self.config.contact_uri.clone().unwrap_or_default()
    }

    /// Removes one dialog usage and unregisters the leg when RFC 5057 says
    /// the final usage has ended.
    pub(crate) fn remove_dialog_usage(&mut self, handle_id: u64, usage: DialogUsage) {
        let terminate_id = self.handles.get_mut(&handle_id).and_then(|handle| {
            handle
                .dialog
                .as_mut()
                .and_then(|dialog| dialog.remove_usage(usage).then(|| dialog.leg.id()))
        });
        if let Some(id) = terminate_id {
            self.agent.remove_leg(&id);
        }
    }

    pub(crate) fn emit(&self, event: NuaEvent) {
        if self.event_tx.send(event).is_err() {
            debug!("NUA application event receiver is closed");
        }
    }

    pub(crate) fn emit_state(&mut self, handle_id: u64, state: CallState) {
        let Some(handle_state) = self.handles.get_mut(&handle_id) else {
            return;
        };
        let Some(call) = &mut handle_state.call else {
            return;
        };
        let previous = call.transition(state);
        if previous == state {
            return;
        }
        let envelope = EventEnvelope::new(self.public_handle(handle_id));
        self.emit(NuaEvent::IState(StateEvent {
            envelope,
            state,
            previous_state: previous,
        }));
    }

    pub(crate) fn emit_error(&mut self, handle_id: u64, error: impl Into<String>, media: bool) {
        let envelope = EventEnvelope::new(self.public_handle(handle_id));
        let event = crate::event::ErrorEvent {
            envelope,
            error: error.into(),
        };
        if media {
            self.emit(NuaEvent::IMediaError(event));
        } else {
            self.emit(NuaEvent::IError(event));
        }
    }

    async fn process_command(&mut self, command: NuaCommand) {
        match command {
            NuaCommand::RegisterHandle { id, to_uri } => {
                self.handles
                    .entry(id)
                    .or_insert_with(|| HandleState::new(id, to_uri));
            }
            NuaCommand::Handle {
                id,
                remote_uri,
                command,
                respond,
            } => {
                // Handles are lightweight capabilities: their state is
                // reaped when nothing alive remains, so a command recreates
                // it on demand. Operations that genuinely need live state
                // (a pending incoming request, an established dialog) still
                // fail cleanly because that state is gone.
                if !self.shutdown_started {
                    self.handles
                        .entry(id)
                        .or_insert_with(|| HandleState::new(id, remote_uri.clone()));
                }
                let result = self.process_handle_command(id, command).await;
                let _ = respond.send(result);
            }
            NuaCommand::Shutdown { respond } => {
                self.shutdown_waiters.push(respond);
                if let Err(error) = self.begin_shutdown().await {
                    let waiters = std::mem::take(&mut self.shutdown_waiters);
                    for waiter in waiters {
                        let _ = waiter.send(Err(error.clone_for_send()));
                    }
                }
            }
        }
    }

    async fn process_handle_command(&mut self, id: u64, command: HandleCommand) -> Result<()> {
        if self.shutdown_started {
            return Err(NuaError::InvalidOperation(
                "user agent is shutting down".to_owned(),
            ));
        }
        if !self.handles.contains_key(&id) {
            return Err(NuaError::HandleNotFound(id));
        }
        match command {
            HandleCommand::Invite(options) => self.command_invite(id, options).await,
            HandleCommand::Respond {
                status,
                phrase,
                options,
            } => {
                self.command_respond(id, status, phrase.as_deref(), *options)
                    .await
            }
            HandleCommand::Ack => self.command_ack(id).await,
            HandleCommand::Cancel => self.command_cancel(id).await,
            HandleCommand::Bye => self.command_bye(id).await,
            HandleCommand::Update(options) => self.command_update(id, options).await,
            HandleCommand::Register(options) => self.command_register(id, options, false).await,
            HandleCommand::Unregister => self.command_unregister(id).await,
            HandleCommand::Authenticate(credentials) => {
                self.command_authenticate(id, credentials).await
            }
            HandleCommand::Options(options) => self.command_options(id, options).await,
            HandleCommand::Message { content_type, body } => {
                self.command_payload_method(id, SipMethod::Message, content_type, body)
                    .await
            }
            HandleCommand::Subscribe { event, expires } => {
                self.command_subscribe(id, event, expires).await
            }
            HandleCommand::Notify {
                state,
                content_type,
                body,
            } => self.command_notify(id, state, content_type, body).await,
            HandleCommand::Refer { refer_to } => self.command_refer(id, refer_to).await,
            HandleCommand::Publish { event, body } => self.command_publish(id, event, body).await,
            HandleCommand::Info { content_type, body } => {
                self.command_payload_method(id, SipMethod::Info, content_type, body)
                    .await
            }
        }
    }

    async fn process_internal(&mut self, message: InternalMessage) {
        match message {
            InternalMessage::OutgoingResponse {
                transaction_id,
                response,
            } => {
                self.process_outgoing_response(transaction_id, response)
                    .await;
            }
            InternalMessage::OutgoingTerminated { transaction_id } => {
                self.process_outgoing_terminated(transaction_id).await;
            }
            InternalMessage::Timer(TimerMessage::RegisterRefresh {
                handle_id,
                generation,
            }) => {
                self.process_register_timer(handle_id, generation).await;
            }
            InternalMessage::Timer(TimerMessage::SessionRefresh {
                handle_id,
                generation,
            }) => {
                self.process_session_timer(handle_id, generation).await;
            }
            InternalMessage::Timer(TimerMessage::SessionExpire {
                handle_id,
                generation,
            }) => {
                self.process_session_expiration(handle_id, generation).await;
            }
            InternalMessage::Timer(TimerMessage::SubscriptionRefresh {
                handle_id,
                generation,
            }) => {
                self.process_subscription_timer(handle_id, generation).await;
            }
            InternalMessage::Timer(TimerMessage::SubscriptionServerExpire {
                handle_id,
                event,
                generation,
            }) => {
                self.process_notifier_expiration(handle_id, &event, generation)
                    .await;
            }
            InternalMessage::Timer(TimerMessage::PublicationRefresh {
                handle_id,
                generation,
            }) => {
                self.process_publication_timer(handle_id, generation).await;
            }
            InternalMessage::Timer(TimerMessage::PublicationServerExpire { key, etag }) => {
                if self
                    .publications
                    .get(&key)
                    .is_some_and(|publication| publication.etag == etag)
                {
                    self.publications.remove(&key);
                }
            }
            InternalMessage::Timer(TimerMessage::ShutdownFinalize) => {
                self.finish_shutdown().await;
            }
        }
    }

    pub(crate) fn track_outgoing(
        &mut self,
        handle_id: u64,
        kind: PendingKind,
        outgoing: OutgoingHandle,
        shutdown: bool,
    ) -> Arc<OutgoingHandle> {
        let outgoing = Arc::new(outgoing);
        let transaction_id = outgoing.id();
        if shutdown {
            self.shutdown_pending = self.shutdown_pending.saturating_add(1);
        }
        self.transactions.insert(
            transaction_id,
            PendingTransaction {
                handle_id,
                kind,
                shutdown,
                request: outgoing.request(),
            },
        );
        spawn_outgoing_watcher(outgoing.clone(), self.internal_tx.clone());
        outgoing
    }

    pub(crate) fn schedule_timer(&self, delay: Duration, timer: TimerMessage) {
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = tx.send(InternalMessage::Timer(timer));
        });
    }

    pub(crate) async fn shutdown_response_finished(&mut self) {
        self.shutdown_pending = self.shutdown_pending.saturating_sub(1);
        if self.shutdown_started && self.shutdown_pending == 0 {
            self.finish_shutdown().await;
        }
    }

    async fn finish_shutdown(&mut self) {
        if self.exiting {
            return;
        }
        self.exiting = true;
        self.agent.shutdown().await;
        let handle = NuaHandle::new(0, String::new(), self.commands.clone());
        self.emit(NuaEvent::RShutdown(EventEnvelope::new(handle)));
        let waiters = std::mem::take(&mut self.shutdown_waiters);
        for waiter in waiters {
            let _ = waiter.send(Ok(()));
        }
    }
}

fn spawn_outgoing_watcher(
    outgoing: Arc<OutgoingHandle>,
    tx: mpsc::UnboundedSender<InternalMessage>,
) {
    tokio::spawn(async move {
        while let Some(event) = outgoing.next_event().await {
            match event {
                sofia_nta::OutgoingEvent::Response { response, .. } => {
                    if tx
                        .send(InternalMessage::OutgoingResponse {
                            transaction_id: outgoing.id(),
                            response,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                sofia_nta::OutgoingEvent::Terminated { .. } => {
                    let _ = tx.send(InternalMessage::OutgoingTerminated {
                        transaction_id: outgoing.id(),
                    });
                    break;
                }
                sofia_nta::OutgoingEvent::TransportError { error, .. } => {
                    tracing::debug!(%error, "outgoing transaction transport error");
                }
                sofia_nta::OutgoingEvent::Failover { .. } => {}
            }
        }
    });
}

// NuaError is intentionally not Clone because several embedded error types
// are not Clone. Shutdown broadcasts need an equivalent fresh value.
trait CloneForSend {
    fn clone_for_send(&self) -> Self;
}

impl CloneForSend for NuaError {
    fn clone_for_send(&self) -> Self {
        match self {
            Self::InvalidConfiguration(message)
            | Self::InvalidOperation(message)
            | Self::MediaNegotiation(message) => Self::InvalidOperation(message.clone()),
            Self::HandleNotFound(id) => Self::HandleNotFound(*id),
            Self::DialogNotFound => Self::DialogNotFound,
            Self::NoPendingAuthentication => Self::NoPendingAuthentication,
            Self::Closed => Self::Closed,
            other => Self::InvalidOperation(other.to_string()),
        }
    }
}
