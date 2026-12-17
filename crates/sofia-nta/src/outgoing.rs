//! Client transaction state machines.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use sofia_msg::ContentLength;
use sofia_sip::{CSeq, SipHeader, SipHeaderValue, SipMessage, SipMethod};
use tokio::sync::{mpsc, Mutex as TokioMutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, Instant};
use tracing::{debug, trace, warn};

use crate::agent::{AgentCore, NtaEvent};
use crate::branch::{generate_branch, ClientTransactionKey};
use crate::error::{NtaError, Result};
use crate::stateless::{build_response, make_via};
use crate::types::{MessageTransport, OutboundTarget};

/// RFC 3261 client-transaction state.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ClientTransactionState {
    /// INVITE client transaction before a provisional response.
    Calling,
    /// Non-INVITE client transaction before a provisional response.
    Trying,
    /// At least one provisional response has been received.
    Proceeding,
    /// A final response has been received and the transaction is waiting out
    /// Timer D/K (or their zero-length reliable-transport equivalents).
    Completed,
    /// The transaction has been removed from the transaction table.
    Terminated,
}

/// Why a client transaction terminated.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum TerminationReason {
    /// A final response completed the transaction normally.
    FinalResponse,
    /// Timer B/F timed the transaction out.
    Timeout,
    /// The transaction was terminated locally.
    Shutdown,
    /// The transport failed on every resolved target.
    TransportFailure,
}

/// Events emitted by one outgoing transaction.
#[derive(Clone, Debug)]
pub enum OutgoingEvent {
    /// A provisional or final response was received (or synthesized locally
    /// for a timeout/transport failure).
    Response {
        /// Response message.
        response: SipMessage,
        /// Target that produced it. Locally synthesized responses use the
        /// currently attempted target when one exists.
        target: Option<OutboundTarget>,
    },
    /// Sending to a target failed.
    TransportError {
        /// Target that failed.
        target: OutboundTarget,
        /// Human-readable transport error.
        error: String,
    },
    /// RFC 3263 failover selected the next target.
    Failover {
        /// Previous target.
        from: OutboundTarget,
        /// New target.
        to: OutboundTarget,
    },
    /// The transaction terminated and will emit no further responses.
    Terminated {
        /// Termination reason.
        reason: TerminationReason,
    },
}

#[derive(Debug)]
pub(crate) enum ClientCommand {
    Response {
        response: SipMessage,
    },
    Start,
    InternalResponse {
        status: u16,
        reason: TerminationReason,
    },
    Shutdown,
}

pub(crate) struct ClientTransaction {
    pub(crate) id: u64,
    pub(crate) method: SipMethod,
    key: Mutex<ClientTransactionKey>,
    request: Mutex<SipMessage>,
    current_target: Mutex<Option<OutboundTarget>>,
    state: Mutex<ClientTransactionState>,
    provisional_received: Mutex<bool>,
    cancelled: Mutex<bool>,
    pending_cancel: Mutex<Option<u64>>,
    rseq: Mutex<u32>,
    reliable_received: Mutex<HashMap<Vec<u8>, u32>>,
    reliable_pracked: Mutex<HashMap<Vec<u8>, u32>>,
    command_tx: mpsc::UnboundedSender<ClientCommand>,
    event_tx: mpsc::UnboundedSender<OutgoingEvent>,
    core: Weak<AgentCore>,
    shutdown_requested: AtomicBool,
    shutdown_notify: Notify,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for ClientTransaction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClientTransaction")
            .field("id", &self.id)
            .field("method", &self.method)
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl ClientTransaction {
    pub(crate) fn spawn(
        core: &Arc<AgentCore>,
        request: SipMessage,
        targets: Vec<OutboundTarget>,
        via_host: String,
        via_port: u16,
        branch: String,
    ) -> Result<(Arc<Self>, OutgoingHandle)> {
        Self::spawn_with_delay(core, request, targets, via_host, via_port, branch, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_with_delay(
        core: &Arc<AgentCore>,
        request: SipMessage,
        targets: Vec<OutboundTarget>,
        via_host: String,
        via_port: u16,
        branch: String,
        delay_sending: bool,
    ) -> Result<(Arc<Self>, OutgoingHandle)> {
        if targets.is_empty() {
            return Err(NtaError::NoUsableTarget);
        }
        let key = ClientTransactionKey::from_request(&request)
            .ok_or_else(|| NtaError::InvalidMessage("request has no transaction key".to_owned()))?;
        let method = key.method.clone();
        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let initial_state = initial_state_for_method(&method);
        let transaction = Arc::new(Self {
            id: crate::types::next_transaction_id(),
            method,
            key: Mutex::new(key.clone()),
            request: Mutex::new(request.clone()),
            current_target: Mutex::new(targets.first().cloned()),
            state: Mutex::new(initial_state),
            provisional_received: Mutex::new(false),
            cancelled: Mutex::new(false),
            pending_cancel: Mutex::new(None),
            rseq: Mutex::new(0),
            reliable_received: Mutex::new(HashMap::new()),
            reliable_pracked: Mutex::new(HashMap::new()),
            command_tx,
            event_tx,
            core: Arc::downgrade(core),
            shutdown_requested: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
            task: Mutex::new(None),
        });
        core.outgoing.insert(key, Arc::clone(&transaction));

        let actor = ClientActor {
            core: Arc::clone(core),
            transaction: Arc::clone(&transaction),
            commands: command_rx,
            base_request: request,
            targets,
            target_index: 0,
            via_host,
            via_port,
            branch,
            state: initial_state,
            timeout_deadline: None,
            retransmit_due: None,
            completion_deadline: None,
            retransmission_interval: Duration::ZERO,
            final_response: None,
            delay_sending,
            allow_oversized_udp: false,
            oversized_udp_attempted: HashSet::new(),
        };
        let task = tokio::spawn(actor.run());
        *transaction
            .task
            .lock()
            .expect("client transaction mutex poisoned") = Some(task);
        let handle = OutgoingHandle {
            inner: Arc::clone(&transaction),
            event_rx: TokioMutex::new(event_rx),
        };
        Ok((transaction, handle))
    }

    pub(crate) fn state(&self) -> ClientTransactionState {
        *self
            .state
            .lock()
            .expect("client transaction mutex poisoned")
    }

    fn set_state(&self, state: ClientTransactionState) {
        *self
            .state
            .lock()
            .expect("client transaction mutex poisoned") = state;
    }

    pub(crate) fn key(&self) -> ClientTransactionKey {
        self.key
            .lock()
            .expect("client transaction mutex poisoned")
            .clone()
    }

    pub(crate) fn request(&self) -> SipMessage {
        self.request
            .lock()
            .expect("client transaction mutex poisoned")
            .clone()
    }

    pub(crate) fn current_target(&self) -> Option<OutboundTarget> {
        self.current_target
            .lock()
            .expect("client transaction mutex poisoned")
            .clone()
    }

    pub(crate) fn has_provisional(&self) -> bool {
        *self
            .provisional_received
            .lock()
            .expect("client transaction mutex poisoned")
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        *self
            .cancelled
            .lock()
            .expect("client transaction mutex poisoned")
    }

    pub(crate) fn mark_cancelled(&self) {
        *self
            .cancelled
            .lock()
            .expect("client transaction mutex poisoned") = true;
    }

    pub(crate) fn dispatch_response(
        &self,
        response: SipMessage,
        _transport: MessageTransport,
    ) -> Result<()> {
        self.command_tx
            .send(ClientCommand::Response { response })
            .map_err(|_| NtaError::TransactionTerminated)
    }

    pub(crate) fn set_pending_cancel(&self, cancel_id: u64) {
        *self
            .pending_cancel
            .lock()
            .expect("client transaction mutex poisoned") = Some(cancel_id);
    }

    pub(crate) fn take_pending_cancel(&self) -> Option<u64> {
        self.pending_cancel
            .lock()
            .expect("client transaction mutex poisoned")
            .take()
    }

    pub(crate) fn rseq(&self) -> u32 {
        *self.rseq.lock().expect("client transaction mutex poisoned")
    }

    pub(crate) fn set_rseq(&self, rseq: u32) -> bool {
        let mut current = self.rseq.lock().expect("client transaction mutex poisoned");
        if *current <= rseq {
            *current = rseq;
            true
        } else {
            false
        }
    }

    pub(crate) fn rseq_for_tag(&self, to_tag: &[u8]) -> u32 {
        let pracked = self
            .reliable_pracked
            .lock()
            .expect("client transaction mutex poisoned");
        if pracked.is_empty() {
            self.rseq()
        } else {
            pracked.get(to_tag).copied().unwrap_or(0)
        }
    }

    pub(crate) fn set_rseq_for_tag(&self, to_tag: &[u8], rseq: u32) -> bool {
        if !self.set_rseq(rseq) {
            return false;
        }
        let mut pracked = self
            .reliable_pracked
            .lock()
            .expect("client transaction mutex poisoned");
        let current = pracked.get(to_tag).copied().unwrap_or(0);
        if current <= rseq {
            pracked.insert(to_tag.to_vec(), rseq);
            true
        } else {
            false
        }
    }

    fn reliable_received(&self, to_tag: &[u8]) -> u32 {
        self.reliable_received
            .lock()
            .expect("client transaction mutex poisoned")
            .get(to_tag)
            .copied()
            .unwrap_or(0)
    }

    fn note_reliable_received(&self, to_tag: &[u8], rseq: u32) {
        self.reliable_received
            .lock()
            .expect("client transaction mutex poisoned")
            .insert(to_tag.to_vec(), rseq);
    }

    pub(crate) fn start(&self) {
        let _ = self.command_tx.send(ClientCommand::Start);
    }

    pub(crate) fn internal_response(&self, status: u16, reason: TerminationReason) {
        let _ = self
            .command_tx
            .send(ClientCommand::InternalResponse { status, reason });
    }

    pub(crate) fn shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::SeqCst)
    }

    pub(crate) fn shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_one();
        let _ = self.command_tx.send(ClientCommand::Shutdown);
    }
}

fn initial_state_for_method(method: &SipMethod) -> ClientTransactionState {
    if *method == SipMethod::Invite {
        ClientTransactionState::Calling
    } else {
        ClientTransactionState::Trying
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimerAction {
    Retransmit,
    TransactionTimeout,
    TimerC,
    Complete,
}

fn reliable_fallback_error(error: &sofia_tport::TportError) -> bool {
    match error {
        sofia_tport::TportError::UnsupportedProtocol(_) => true,
        sofia_tport::TportError::Io(error) => matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut
        ),
        _ => false,
    }
}

struct ClientActor {
    core: Arc<AgentCore>,
    transaction: Arc<ClientTransaction>,
    commands: mpsc::UnboundedReceiver<ClientCommand>,
    base_request: SipMessage,
    targets: Vec<OutboundTarget>,
    target_index: usize,
    via_host: String,
    via_port: u16,
    branch: String,
    state: ClientTransactionState,
    timeout_deadline: Option<Instant>,
    retransmit_due: Option<Instant>,
    completion_deadline: Option<Instant>,
    retransmission_interval: Duration,
    final_response: Option<SipMessage>,
    delay_sending: bool,
    allow_oversized_udp: bool,
    oversized_udp_attempted: HashSet<usize>,
}

impl ClientActor {
    async fn run(mut self) {
        if self.delay_sending {
            loop {
                match self.commands.recv().await {
                    Some(ClientCommand::Start) => break,
                    Some(ClientCommand::InternalResponse { status, reason }) => {
                        self.process_internal_response(status, reason).await;
                        return;
                    }
                    Some(ClientCommand::Shutdown) | None => {
                        self.terminate(TerminationReason::Shutdown).await;
                        return;
                    }
                    Some(ClientCommand::Response { .. }) => {}
                }
            }
        }
        self.reset_timing();
        if !self.send_with_failover().await {
            if self.transaction.shutdown_requested() {
                self.terminate(TerminationReason::Shutdown).await;
            } else {
                self.process_internal_response(503, TerminationReason::TransportFailure)
                    .await;
            }
            return;
        }

        while self.state != ClientTransactionState::Terminated {
            if let Some((deadline, action)) = self.next_timer() {
                tokio::select! {
                    command = self.commands.recv() => {
                        let Some(command) = command else { break };
                        if !self.process_command(command).await {
                            break;
                        }
                    }
                    _ = sleep_until(deadline) => {
                        self.handle_timer(action).await;
                    }
                }
            } else {
                let Some(command) = self.commands.recv().await else {
                    break;
                };
                if !self.process_command(command).await {
                    break;
                }
            }
        }
    }

    fn reset_timing(&mut self) {
        let now = Instant::now();
        self.timeout_deadline = Some(now + self.initial_timeout());
        self.retransmission_interval = self.initial_retransmission_interval();
        self.retransmit_due = if self.current_target().protocol.is_datagram() {
            Some(now + self.retransmission_interval)
        } else {
            None
        };
        self.completion_deadline = None;
    }

    fn initial_timeout(&self) -> Duration {
        if self.transaction.method == SipMethod::Invite {
            self.core.config.timer_b()
        } else {
            self.core.config.timer_f()
        }
    }

    fn initial_retransmission_interval(&self) -> Duration {
        if self.transaction.method == SipMethod::Invite {
            self.core.config.timer_a()
        } else {
            self.core.config.timer_e()
        }
    }

    fn current_target(&self) -> OutboundTarget {
        self.targets[self.target_index].clone()
    }

    fn next_timer(&self) -> Option<(Instant, TimerAction)> {
        let mut next: Option<(Instant, TimerAction)> = None;
        if let Some(deadline) = self.retransmit_due {
            next = Some((deadline, TimerAction::Retransmit));
        }
        if let Some(deadline) = self.timeout_deadline {
            let action = if self.transaction.method == SipMethod::Invite
                && self.state == ClientTransactionState::Proceeding
            {
                TimerAction::TimerC
            } else {
                TimerAction::TransactionTimeout
            };
            if next.is_none_or(|(existing, _)| deadline < existing) {
                next = Some((deadline, action));
            }
        }
        if let Some(deadline) = self.completion_deadline {
            if next.is_none_or(|(existing, _)| deadline < existing) {
                next = Some((deadline, TimerAction::Complete));
            }
        }
        next
    }

    async fn process_command(&mut self, command: ClientCommand) -> bool {
        match command {
            ClientCommand::Response { response } => {
                self.process_response(response, false).await;
                self.state != ClientTransactionState::Terminated
            }
            ClientCommand::Start => true,
            ClientCommand::InternalResponse { status, reason } => {
                self.process_internal_response(status, reason).await;
                false
            }
            ClientCommand::Shutdown => {
                self.terminate(TerminationReason::Shutdown).await;
                false
            }
        }
    }

    fn replace_top_via(message: &mut SipMessage, via: sofia_sip::Via) {
        for header in &mut message.headers {
            if let SipHeaderValue::Via(vias) = &mut header.value {
                if let Some(first) = vias.first_mut() {
                    *first = via;
                    return;
                }
            }
        }
        let index = message
            .headers
            .iter()
            .position(|header| header.name.eq_ignore_ascii_case("Via"))
            .unwrap_or(0);
        message
            .headers
            .insert(index, SipHeader::new("Via", SipHeaderValue::Via(vec![via])));
    }

    fn encoded_current_request(&self) -> Vec<u8> {
        let target = self.current_target();
        let mut message = self.base_request.clone();
        let via = make_via(
            target.protocol,
            &self.via_host,
            self.via_port,
            &self.branch,
            self.core.config.request_rport_for(target.protocol),
        );
        Self::replace_top_via(&mut message, via);
        message.prepare();
        message.encode_prepared().to_vec()
    }

    async fn send_current(&mut self) -> std::result::Result<(), sofia_tport::TportError> {
        let target = self.current_target();
        *self
            .transaction
            .current_target
            .lock()
            .expect("client transaction mutex poisoned") = Some(target.clone());
        let bytes = self.encoded_current_request();
        if target.protocol.is_datagram()
            && !self.allow_oversized_udp
            && bytes.len() > self.core.config.udp_mtu
        {
            return Err(sofia_tport::TportError::MessageTooLarge {
                size: bytes.len(),
                max: self.core.config.udp_mtu,
            });
        }
        trace!(
            transaction = self.transaction.id,
            %target.address,
            protocol = %target.protocol,
            bytes = bytes.len(),
            "sending client transaction request"
        );
        let tp_name = target.tp_name();
        tokio::select! {
            result = self.core.tports.send(&tp_name, bytes) => result,
            _ = async {
                if target.protocol.is_reliable() {
                    // Sofia's Timer N3 treats a reliable-transport connection
                    // that has not become usable within T4 as a transport
                    // failure, making RFC 3263 failover possible instead of
                    // suspending Timer B/F behind connect()/TLS negotiation.
                    sleep_until(Instant::now() + self.core.config.t4).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => Err(sofia_tport::TportError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "reliable transport connection timed out",
            ))),
            _ = self.transaction.shutdown_notify.notified() => Err(sofia_tport::TportError::Closed),
        }
    }

    async fn send_with_failover(&mut self) -> bool {
        loop {
            if self.transaction.shutdown_requested() {
                return false;
            }
            match self.send_current().await {
                Ok(()) => return true,
                Err(error) => {
                    let failed = self.current_target();
                    let oversized_message =
                        matches!(error, sofia_tport::TportError::MessageTooLarge { .. });
                    self.emit(OutgoingEvent::TransportError {
                        target: failed.clone(),
                        error: error.to_string(),
                    });
                    if !self.core.config.failover_on_503 {
                        return false;
                    }

                    // RFC 3261 prefers a reliable transport once a request
                    // exceeds the UDP MTU. Sofia goes one step further: if
                    // that TCP fallback cannot be used, it retries over UDP
                    // with normal IP fragmentation rather than the SIP MTU
                    // cap. Preferring a reliable target here also avoids
                    // pointless oversized UDP attempts to additional A/AAAA
                    // addresses before the first TCP target.
                    if oversized_message && self.advance_to_reliable_target(true) {
                        if !self.reset_after_failover() {
                            return false;
                        }
                        continue;
                    }
                    if self.oversized_request()
                        && reliable_fallback_error(&error)
                        && self.advance_to_oversized_udp_target(true)
                    {
                        if !self.reset_after_failover() {
                            return false;
                        }
                        continue;
                    }
                    if oversized_message && self.retry_current_oversized_udp() {
                        continue;
                    }

                    if !self.advance_target(true) {
                        return false;
                    }
                    if !self.reset_after_failover() {
                        return false;
                    }
                }
            }
        }
    }

    fn oversized_request(&self) -> bool {
        self.encoded_current_request().len() > self.core.config.udp_mtu
    }

    fn move_to_target(&mut self, index: usize, emit_event: bool) {
        if index == self.target_index {
            return;
        }
        let from = self.current_target();
        self.target_index = index;
        let to = self.current_target();
        if emit_event {
            self.emit(OutgoingEvent::Failover { from, to });
        }
    }

    fn advance_to_reliable_target(&mut self, emit_event: bool) -> bool {
        let Some(index) = self
            .targets
            .iter()
            .enumerate()
            .skip(self.target_index + 1)
            .find_map(|(index, target)| target.protocol.is_reliable().then_some(index))
        else {
            return false;
        };
        self.move_to_target(index, emit_event);
        true
    }

    fn advance_to_oversized_udp_target(&mut self, emit_event: bool) -> bool {
        let is_untried_udp = |index: usize, target: &OutboundTarget| {
            target.protocol.is_datagram() && !self.oversized_udp_attempted.contains(&index)
        };
        let index = self
            .targets
            .iter()
            .enumerate()
            .skip(self.target_index + 1)
            .find_map(|(index, target)| is_untried_udp(index, target).then_some(index))
            .or_else(|| {
                self.targets
                    .iter()
                    .enumerate()
                    .take(self.target_index)
                    .find_map(|(index, target)| is_untried_udp(index, target).then_some(index))
            })
            .or_else(|| {
                let target = &self.targets[self.target_index];
                is_untried_udp(self.target_index, target).then_some(self.target_index)
            });
        let Some(index) = index else {
            return false;
        };
        self.allow_oversized_udp = true;
        self.oversized_udp_attempted.insert(index);
        self.move_to_target(index, emit_event);
        true
    }

    fn retry_current_oversized_udp(&mut self) -> bool {
        if self.current_target().protocol.is_datagram() && !self.allow_oversized_udp {
            self.allow_oversized_udp = true;
            return true;
        }
        false
    }

    fn advance_target(&mut self, emit_event: bool) -> bool {
        if self.target_index + 1 >= self.targets.len() {
            return false;
        }
        let from = self.current_target();
        self.target_index += 1;
        let to = self.current_target();
        if emit_event {
            self.emit(OutgoingEvent::Failover { from, to });
        }
        true
    }

    fn reset_after_failover(&mut self) -> bool {
        self.branch = generate_branch();
        let target = self.current_target();
        let via = make_via(
            target.protocol,
            &self.via_host,
            self.via_port,
            &self.branch,
            self.core.config.request_rport_for(target.protocol),
        );
        Self::replace_top_via(&mut self.base_request, via);
        let Some(new_key) = ClientTransactionKey::from_request(&self.base_request) else {
            return false;
        };
        let old_key = self.transaction.key();
        self.core
            .outgoing
            .rekey(&old_key, new_key.clone(), &self.transaction);
        *self
            .transaction
            .key
            .lock()
            .expect("client transaction mutex poisoned") = new_key;
        *self
            .transaction
            .request
            .lock()
            .expect("client transaction mutex poisoned") = self.base_request.clone();
        self.state = initial_state_for_method(&self.transaction.method);
        self.transaction.set_state(self.state);
        self.final_response = None;
        self.reset_timing();
        true
    }

    async fn handle_timer(&mut self, action: TimerAction) {
        match action {
            TimerAction::Retransmit => {
                if self.state == ClientTransactionState::Terminated {
                    return;
                }
                if let Err(error) = self.send_current().await {
                    let failed = self.current_target();
                    self.emit(OutgoingEvent::TransportError {
                        target: failed,
                        error: error.to_string(),
                    });
                    if self.core.config.failover_on_503
                        && self.advance_target(true)
                        && self.reset_after_failover()
                        && self.send_with_failover().await
                    {
                        return;
                    }
                    if self.transaction.shutdown_requested() {
                        self.terminate(TerminationReason::Shutdown).await;
                    } else {
                        self.process_internal_response(503, TerminationReason::TransportFailure)
                            .await;
                    }
                    return;
                }
                let doubled = self.retransmission_interval.saturating_mul(2);
                self.retransmission_interval = if self.transaction.method == SipMethod::Invite {
                    doubled
                } else {
                    doubled.min(self.core.config.t2)
                };
                self.retransmit_due = Some(Instant::now() + self.retransmission_interval);
            }
            TimerAction::TransactionTimeout => {
                if !self.transaction.has_provisional()
                    && !self.transaction.is_cancelled()
                    && self.advance_target(true)
                    && self.reset_after_failover()
                {
                    if self.send_with_failover().await {
                        return;
                    }
                    if self.transaction.shutdown_requested() {
                        self.terminate(TerminationReason::Shutdown).await;
                    } else {
                        self.process_internal_response(503, TerminationReason::TransportFailure)
                            .await;
                    }
                    return;
                }
                debug!(
                    transaction = self.transaction.id,
                    "client transaction timed out (Timer B/F)"
                );
                self.process_internal_response(408, TerminationReason::Timeout)
                    .await;
            }
            TimerAction::TimerC => {
                if self.state == ClientTransactionState::Proceeding {
                    debug!(
                        transaction = self.transaction.id,
                        "Timer C fired; cancelling INVITE transaction"
                    );
                    if let Err(error) = self.core.clone().cancel_outgoing(self.transaction.id).await
                    {
                        warn!(transaction = self.transaction.id, %error, "Timer C CANCEL failed");
                    }
                    self.timeout_deadline = None;
                }
            }
            TimerAction::Complete => {
                self.terminate(TerminationReason::FinalResponse).await;
            }
        }
    }

    async fn process_internal_response(&mut self, status: u16, reason: TerminationReason) {
        if status >= 200 {
            // An internally generated final response ends the INVITE just as
            // a wire final response does. If CANCEL is still delayed waiting
            // for a provisional that will now never arrive, complete that
            // transaction instead of leaving its caller without an outcome.
            if let Some(cancel_id) = self.transaction.take_pending_cancel() {
                if let Some(cancel) = self.core.outgoing.find_by_id(cancel_id) {
                    cancel.internal_response(481, TerminationReason::FinalResponse);
                }
            }
        }
        let response = build_response(
            &self.base_request,
            status,
            None,
            self.core.config.user_agent.as_deref(),
            None,
        );
        match response {
            Ok(response) => {
                // Internally generated failure responses are delivered to the
                // application but do not drive retransmission or automatic ACK
                // logic, matching upstream's NTA_INTERNAL_MSG behavior.
                self.emit(OutgoingEvent::Response {
                    response,
                    target: self.transaction.current_target(),
                });
                self.terminate(reason).await;
            }
            Err(error) => {
                warn!(transaction = self.transaction.id, %error, "could not synthesize transaction failure response");
                self.terminate(reason).await;
            }
        }
    }

    async fn process_response(&mut self, response: SipMessage, internal: bool) {
        let Some(status_line) = response.status_line().cloned() else {
            return;
        };
        let status = status_line.status;
        let target = self
            .transaction
            .current_target()
            .or_else(|| self.targets.get(self.target_index).cloned());

        if (101..=199).contains(&status) && !valid_reliable_sequence(&self.transaction, &response) {
            trace!(
                transaction = self.transaction.id,
                status,
                "discarding duplicate or out-of-order reliable provisional response"
            );
            return;
        }
        if (101..=199).contains(&status) {
            if let Some((to_tag, rseq)) = reliable_sequence_parts(&response) {
                self.transaction.note_reliable_received(&to_tag, rseq);
            }
        }

        if self.state == ClientTransactionState::Completed {
            if self.transaction.method == SipMethod::Invite && status >= 300 && !internal {
                self.send_ack(&response).await;
            }
            return;
        }
        if self.state == ClientTransactionState::Terminated {
            return;
        }

        // RFC 3263 Section 4.3: a 503 is a signal to try the next resolved
        // target when one is available. Sofia starts a fresh transaction
        // incarnation with a new branch for this failover.
        if !internal
            && status == 503
            && self.core.config.failover_on_503
            && self.advance_target(true)
            && self.reset_after_failover()
        {
            if self.send_with_failover().await {
                return;
            }
            self.process_internal_response(503, TerminationReason::TransportFailure)
                .await;
            return;
        }

        if status < 200 {
            *self
                .transaction
                .provisional_received
                .lock()
                .expect("client transaction mutex poisoned") = true;
            if let Some(cancel_id) = self.transaction.take_pending_cancel() {
                if let Some(cancel) = self.core.outgoing.find_by_id(cancel_id) {
                    cancel.start();
                }
            }
        }

        if status >= 200 {
            if let Some(cancel_id) = self.transaction.take_pending_cancel() {
                if let Some(cancel) = self.core.outgoing.find_by_id(cancel_id) {
                    cancel.internal_response(481, TerminationReason::FinalResponse);
                }
            }
        }

        if status != 100 || self.core.config.pass_100 {
            self.emit(OutgoingEvent::Response {
                response: response.clone(),
                target: target.clone(),
            });
        }

        if self.transaction.method == SipMethod::Invite {
            self.process_invite_response(response, status, internal)
                .await;
        } else {
            self.process_non_invite_response(status).await;
        }
    }

    async fn process_invite_response(&mut self, response: SipMessage, status: u16, internal: bool) {
        if status < 200 {
            self.state = ClientTransactionState::Proceeding;
            self.transaction.set_state(self.state);
            self.retransmit_due = None;
            self.timeout_deadline = self
                .core
                .config
                .timer_c()
                .map(|timer_c| Instant::now() + timer_c);
        } else if status < 300 {
            self.terminate(TerminationReason::FinalResponse).await;
        } else {
            if !internal {
                self.send_ack(&response).await;
            }
            self.final_response = Some(response);
            self.state = ClientTransactionState::Completed;
            self.transaction.set_state(self.state);
            self.retransmit_due = None;
            self.timeout_deadline = None;
            let timer_d = if self.current_target().protocol.is_reliable() {
                Duration::ZERO
            } else {
                self.core.config.timer_d()
            };
            self.completion_deadline = Some(Instant::now() + timer_d);
        }
    }

    async fn process_non_invite_response(&mut self, status: u16) {
        if status < 200 {
            self.state = ClientTransactionState::Proceeding;
            self.transaction.set_state(self.state);
            // RFC 3261 continues Timer E retransmissions in Proceeding for
            // UDP, but at the T2 interval. RFC 4321 clarifies that the
            // currently pending Timer E deadline itself is not reset.
            self.retransmission_interval = self.core.config.t2;
        } else {
            self.state = ClientTransactionState::Completed;
            self.transaction.set_state(self.state);
            self.retransmit_due = None;
            self.timeout_deadline = None;
            let timer_k = if self.current_target().protocol.is_reliable() {
                Duration::ZERO
            } else {
                self.core.config.timer_k()
            };
            self.completion_deadline = Some(Instant::now() + timer_k);
        }
    }

    async fn send_ack(&self, response: &SipMessage) {
        let Some(target) = self.transaction.current_target() else {
            return;
        };
        let ack = match build_ack(&self.base_request, response, self.core.config.max_forwards) {
            Ok(ack) => ack,
            Err(error) => {
                warn!(transaction = self.transaction.id, %error, "could not build automatic ACK");
                return;
            }
        };
        let mut ack = ack;
        ack.prepare();
        if let Err(error) = self
            .core
            .tports
            .send(&target.tp_name(), ack.encode_prepared())
            .await
        {
            warn!(transaction = self.transaction.id, %error, "sending automatic ACK failed");
        }
    }

    async fn terminate(&mut self, reason: TerminationReason) {
        if self.state == ClientTransactionState::Terminated
            && self.transaction.state() == ClientTransactionState::Terminated
        {
            return;
        }
        self.state = ClientTransactionState::Terminated;
        self.transaction
            .set_state(ClientTransactionState::Terminated);
        self.core.outgoing.remove(&self.transaction);
        self.emit(OutgoingEvent::Terminated { reason });
        self.core
            .emit_event(NtaEvent::ClientTransactionTerminated {
                id: self.transaction.id,
            })
            .await;
    }

    fn emit(&self, event: OutgoingEvent) {
        let _ = self.transaction.event_tx.send(event);
    }
}

fn reliable_sequence_parts(response: &SipMessage) -> Option<(Vec<u8>, u32)> {
    let rseq = response
        .headers_named("RSeq")
        .find_map(|header| match &header.value {
            SipHeaderValue::RSeq(value) => Some(value.0),
            _ => None,
        })?;
    let to_tag = response
        .to()
        .and_then(|to| to.tag.as_ref().map(|tag| tag.to_vec()))?;
    Some((to_tag, rseq))
}

fn valid_reliable_sequence(transaction: &ClientTransaction, response: &SipMessage) -> bool {
    let Some((to_tag, rseq)) = reliable_sequence_parts(response) else {
        return response
            .headers_named("RSeq")
            .all(|header| !matches!(header.value, SipHeaderValue::RSeq(_)));
    };
    let current = transaction.reliable_received(&to_tag);
    if rseq <= current {
        return false;
    }
    current == 0 || rseq == current + 1
}

fn copy_first_header(source: &SipMessage, target: &mut SipMessage, name: &str) -> Result<()> {
    let Some(header) = source.header(name) else {
        return Err(NtaError::MissingHeader(match name {
            "Via" => "Via",
            "From" => "From",
            "To" => "To",
            "Call-ID" => "Call-ID",
            "Max-Forwards" => "Max-Forwards",
            _ => "header",
        }));
    };
    target.add_header(header.clone());
    Ok(())
}

fn copy_all_headers(source: &SipMessage, target: &mut SipMessage, name: &str) {
    for header in source.headers_named(name) {
        target.add_header(header.clone());
    }
}

fn only_top_via_header(request: &SipMessage) -> Result<SipHeader> {
    for header in request.headers_named("Via") {
        if let SipHeaderValue::Via(vias) = &header.value {
            if let Some(first) = vias.first() {
                return Ok(SipHeader::new(
                    "Via",
                    SipHeaderValue::Via(vec![first.clone()]),
                ));
            }
        }
    }
    Err(NtaError::MissingHeader("Via"))
}

fn build_ack_or_cancel(
    request: &SipMessage,
    response_to: Option<&SipMessage>,
    method: SipMethod,
    max_forwards: u32,
) -> Result<SipMessage> {
    if !request.is_request() {
        return Err(NtaError::InvalidMessage(
            "ACK/CANCEL can only be derived from a request".to_owned(),
        ));
    }
    let uri = request
        .request_line()
        .ok_or_else(|| NtaError::InvalidMessage("missing request URI".to_owned()))?
        .uri
        .clone();
    let cseq = request.cseq().ok_or(NtaError::MissingHeader("CSeq"))?;
    let mut output = SipMessage::request(method.clone(), uri);
    output.add_header(only_top_via_header(request)?);
    if let Some(max_forward_header) = request.header("Max-Forwards") {
        output.add_header(max_forward_header.clone());
    } else {
        output.set_typed_header(
            "Max-Forwards",
            SipHeaderValue::MaxForwards(sofia_sip::MaxForwards(max_forwards)),
        );
    }
    copy_all_headers(request, &mut output, "Route");
    copy_all_headers(request, &mut output, "Accept-Contact");
    copy_all_headers(request, &mut output, "Reject-Contact");
    copy_all_headers(request, &mut output, "Request-Disposition");
    copy_first_header(request, &mut output, "From")?;
    if let Some(response) = response_to {
        copy_first_header(response, &mut output, "To")?;
    } else {
        copy_first_header(request, &mut output, "To")?;
    }
    copy_first_header(request, &mut output, "Call-ID")?;
    output.set_typed_header(
        "CSeq",
        SipHeaderValue::CSeq(CSeq {
            sequence: cseq.sequence,
            method,
        }),
    );
    output.set_typed_header(
        "Content-Length",
        SipHeaderValue::ContentLength(ContentLength(0)),
    );
    Ok(output)
}

/// Builds the automatic non-2xx ACK for an INVITE client transaction.
pub fn build_ack(
    request: &SipMessage,
    response: &SipMessage,
    max_forwards: u32,
) -> Result<SipMessage> {
    build_ack_or_cancel(request, Some(response), SipMethod::Ack, max_forwards)
}

/// Builds a CANCEL matching an INVITE client transaction.
pub fn build_cancel(request: &SipMessage, max_forwards: u32) -> Result<SipMessage> {
    build_ack_or_cancel(request, None, SipMethod::Cancel, max_forwards)
}

/// Client transaction table used by the agent dispatcher.
#[derive(Debug, Default)]
pub(crate) struct OutgoingTable {
    by_key: Mutex<HashMap<ClientTransactionKey, Arc<ClientTransaction>>>,
    by_id: Mutex<HashMap<u64, Arc<ClientTransaction>>>,
}

impl OutgoingTable {
    pub(crate) fn insert(&self, key: ClientTransactionKey, transaction: Arc<ClientTransaction>) {
        self.by_key
            .lock()
            .expect("outgoing table mutex poisoned")
            .insert(key, Arc::clone(&transaction));
        self.by_id
            .lock()
            .expect("outgoing table mutex poisoned")
            .insert(transaction.id, transaction);
    }

    pub(crate) fn rekey(
        &self,
        old: &ClientTransactionKey,
        new: ClientTransactionKey,
        transaction: &Arc<ClientTransaction>,
    ) {
        let mut table = self.by_key.lock().expect("outgoing table mutex poisoned");
        table.remove(old);
        table.insert(new, Arc::clone(transaction));
    }

    pub(crate) fn remove(&self, transaction: &ClientTransaction) {
        let key = transaction.key();
        self.by_key
            .lock()
            .expect("outgoing table mutex poisoned")
            .remove(&key);
        self.by_id
            .lock()
            .expect("outgoing table mutex poisoned")
            .remove(&transaction.id);
    }

    pub(crate) fn find_response(&self, response: &SipMessage) -> Option<Arc<ClientTransaction>> {
        let key = ClientTransactionKey::from_response(response)?;
        let transaction = self
            .by_key
            .lock()
            .expect("outgoing table mutex poisoned")
            .get(&key)
            .cloned()?;
        transaction
            .key()
            .matches_response(response)
            .then_some(transaction)
    }

    pub(crate) fn find_by_id(&self, id: u64) -> Option<Arc<ClientTransaction>> {
        self.by_id
            .lock()
            .expect("outgoing table mutex poisoned")
            .get(&id)
            .cloned()
    }

    pub(crate) fn transactions(&self) -> Vec<Arc<ClientTransaction>> {
        self.by_id
            .lock()
            .expect("outgoing table mutex poisoned")
            .values()
            .cloned()
            .collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.by_id
            .lock()
            .expect("outgoing table mutex poisoned")
            .len()
    }
}

/// Public handle to an outgoing client transaction.
///
/// Responses arrive in order through [`OutgoingHandle::next_response`]. The
/// handle is not a stream because RFC failover and timeout can also emit
/// important non-response events; use [`OutgoingHandle::next_event`] when those
/// details matter.
#[derive(Debug)]
pub struct OutgoingHandle {
    inner: Arc<ClientTransaction>,
    event_rx: TokioMutex<mpsc::UnboundedReceiver<OutgoingEvent>>,
}

impl OutgoingHandle {
    /// Stable transaction identifier for this agent runtime.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Method that created this client transaction.
    #[must_use]
    pub fn method(&self) -> SipMethod {
        self.inner.method.clone()
    }

    /// Current RFC transaction state.
    #[must_use]
    pub fn state(&self) -> ClientTransactionState {
        self.inner.state()
    }

    /// Branch used by the current transaction incarnation. RFC 3263 failover
    /// can replace the branch when the request is retried at another target.
    #[must_use]
    pub fn branch(&self) -> Vec<u8> {
        self.inner.key().branch
    }

    /// Original request as most recently sent by this transaction.
    #[must_use]
    pub fn request(&self) -> SipMessage {
        self.inner.request()
    }

    /// Currently selected RFC 3263 target.
    #[must_use]
    pub fn current_target(&self) -> Option<OutboundTarget> {
        self.inner.current_target()
    }

    /// Whether CANCEL has been generated for this INVITE.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    /// Receives the next transaction event. Returns `None` only when the
    /// event stream is closed, normally after agent shutdown.
    pub async fn next_event(&self) -> Option<OutgoingEvent> {
        self.event_rx.lock().await.recv().await
    }

    /// Waits for the next provisional or final response.
    ///
    /// Transport/failover events are consumed internally. `None` means the
    /// transaction terminated without another response.
    pub async fn next_response(&self) -> Option<SipMessage> {
        loop {
            match self.next_event().await? {
                OutgoingEvent::Response { response, .. } => return Some(response),
                OutgoingEvent::Terminated { .. } => return None,
                OutgoingEvent::TransportError { .. } | OutgoingEvent::Failover { .. } => {}
            }
        }
    }

    /// Highest reliable-provisional RSeq acknowledged by this transaction.
    ///
    /// This value is normally updated by [`crate::NtaAgent::send_prack`]. It
    /// can be initialized with [`Self::set_rseq`] when resuming dialog state.
    #[must_use]
    pub fn rseq(&self) -> u32 {
        self.inner.rseq()
    }

    /// Advances the stored RSeq. Returns false when `rseq` would move the
    /// value backwards.
    pub fn set_rseq(&self, rseq: u32) -> bool {
        self.inner.set_rseq(rseq)
    }

    pub(crate) fn rseq_for_tag(&self, to_tag: &[u8]) -> u32 {
        self.inner.rseq_for_tag(to_tag)
    }

    pub(crate) fn set_rseq_for_tag(&self, to_tag: &[u8], rseq: u32) -> bool {
        self.inner.set_rseq_for_tag(to_tag, rseq)
    }

    /// Generates and sends CANCEL for this INVITE transaction.
    ///
    /// RFC 3261 permits CANCEL only after a provisional response unless the
    /// agent is configured for RFC 2543 compatibility. The returned handle is
    /// the separate non-INVITE client transaction for the CANCEL itself.
    pub async fn cancel(&self) -> Result<OutgoingHandle> {
        let core = self.inner.core.upgrade().ok_or(NtaError::Closed)?;
        core.cancel_outgoing(self.inner.id).await
    }

    /// Requests local termination. Pending timer tasks stop and the
    /// transaction is removed from the dispatch table.
    pub async fn terminate(&self) {
        self.inner.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invite() -> SipMessage {
        SipMessage::parse(
            "INVITE sip:b@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP host.example:5060;branch=z9hG4bKabc\r\n\
             Max-Forwards: 70\r\n\
             Route: <sip:proxy.example;lr>\r\n\
             From: <sip:a@example.com>;tag=f\r\n\
             To: <sip:b@example.com>\r\n\
             Call-ID: c\r\n\
             CSeq: 7 INVITE\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap()
    }

    #[test]
    fn automatic_ack_uses_response_to_tag_and_same_cseq_number() {
        let response = build_response(&invite(), 486, None, None, None).unwrap();
        let ack = build_ack(&invite(), &response, 70).unwrap();
        assert_eq!(ack.cseq().unwrap().sequence, 7);
        assert_eq!(ack.cseq().unwrap().method, SipMethod::Ack);
        assert_eq!(ack.to().unwrap().tag, response.to().unwrap().tag);
        assert_eq!(ack.vias().len(), 1);
        assert!(!ack.routes().is_empty());
    }

    #[test]
    fn cancel_uses_original_to_header() {
        let cancel = build_cancel(&invite(), 70).unwrap();
        assert_eq!(cancel.cseq().unwrap().method, SipMethod::Cancel);
        assert!(cancel.to().unwrap().tag.is_none());
        assert_eq!(cancel.cseq().unwrap().sequence, 7);
    }
}
