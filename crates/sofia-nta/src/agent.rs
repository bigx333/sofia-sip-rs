//! Asynchronous transaction agent.

use sofia_msg::parser_util::MsgParam;
use sofia_msg::ContentLength;
use sofia_sip::{
    Addr, CSeq, CallId, RAck, SipHeader, SipHeaderValue, SipMessage, SipMethod, SipVersion,
    TextValue,
};
use sofia_sresolv::{SipResolutionOptions, SipTarget, SipTransport, SresResolver, SresSipResolver};
use sofia_tport::{TpName, TportManager, TransportHandle, TransportProtocol};
use sofia_url::{Url, UrlScheme};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex as TokioMutex, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::branch::generate_branch;
use crate::error::{NtaError, Result};
use crate::incoming::{IncomingHandle, IncomingTable, ServerTransaction};
use crate::leg::{Leg, LegTable};
use crate::outgoing::{
    build_cancel, ClientTransaction, ClientTransactionState, OutgoingHandle, OutgoingTable,
};
use crate::stateless::{
    annotate_top_via, build_response, make_via, prepare_forwarded_request,
    resolve_response_destination, resolve_stripped_response_destination, strip_top_via,
};
use crate::types::{MessageTransport, OutboundTarget};

/// Events emitted by the transaction agent.
#[derive(Clone, Debug)]
pub enum NtaEvent {
    /// A new request arrived and a server transaction was created for it.
    IncomingRequest {
        /// Server transaction handle.
        transaction: IncomingHandle,
        /// Dialog/destination leg matched by the request, when one exists.
        leg: Option<Leg>,
    },
    /// A stateless-mode request arrived. No server transaction exists for it.
    StatelessRequest {
        /// Request message after Via annotation.
        request: SipMessage,
        /// Receiving transport metadata.
        transport: MessageTransport,
    },
    /// An ACK matched an INVITE server transaction.
    AckReceived {
        /// INVITE server transaction confirmed by the ACK.
        transaction: IncomingHandle,
        /// ACK request.
        request: SipMessage,
    },
    /// An end-to-end ACK for a 2xx INVITE response did not match the
    /// hop-by-hop INVITE transaction key but did match a dialog leg.
    EndToEndAckReceived {
        /// ACK request.
        request: SipMessage,
        /// Dialog leg matched by the ACK.
        leg: Leg,
    },
    /// A CANCEL matched an INVITE server transaction. The agent has already
    /// sent 200 to the CANCEL and, when configured, 487 to the INVITE.
    CancelReceived {
        /// Cancelled INVITE server transaction.
        transaction: IncomingHandle,
        /// CANCEL request.
        request: SipMessage,
    },
    /// A response did not match any client transaction.
    UnhandledResponse {
        /// Response message.
        response: SipMessage,
        /// Receiving transport metadata.
        transport: MessageTransport,
    },
    /// An unparsable or otherwise malformed datagram/stream message arrived.
    MalformedMessage {
        /// Parse or validation error text.
        error: String,
        /// Receiving transport metadata.
        transport: MessageTransport,
    },
    /// A server transaction terminated.
    ServerTransactionTerminated {
        /// Transaction identifier.
        id: u64,
    },
    /// A client transaction terminated.
    ClientTransactionTerminated {
        /// Transaction identifier.
        id: u64,
    },
}

const MAX_PENDING_STATELESS_STATUS_RESPONSES: usize = 32;

pub(crate) struct AgentCore {
    pub(crate) config: crate::config::NtaConfig,
    pub(crate) tports: TportManager,
    pub(crate) resolver: SresSipResolver,
    pub(crate) legs: LegTable,
    pub(crate) incoming: IncomingTable,
    pub(crate) outgoing: OutgoingTable,
    event_tx: mpsc::Sender<NtaEvent>,
    stateless_status_permits: Arc<Semaphore>,
    closed: AtomicBool,
}

impl AgentCore {
    pub(crate) async fn emit_event(&self, event: NtaEvent) {
        if self.closed.load(Ordering::SeqCst) {
            // Shutdown must not depend on the application draining events.
            // Preserve normal-lossless backpressure while the agent is open,
            // but once close begins a final termination event is less
            // important than making shutdown itself cancellation-safe.
            let _ = self.event_tx.try_send(event);
            return;
        }
        if let Err(error) = self.event_tx.send(event).await {
            warn!(%error, "transaction agent event channel closed");
        }
    }

    pub(crate) async fn cancel_outgoing(self: Arc<Self>, id: u64) -> Result<OutgoingHandle> {
        let transaction = self
            .outgoing
            .find_by_id(id)
            .ok_or(NtaError::TransactionTerminated)?;
        if transaction.method != SipMethod::Invite {
            return Err(NtaError::CannotCancel("not an INVITE transaction"));
        }
        if matches!(
            transaction.state(),
            ClientTransactionState::Completed | ClientTransactionState::Terminated
        ) {
            return Err(NtaError::CannotCancel(
                "transaction already completed or terminated",
            ));
        }
        if transaction.is_cancelled() {
            return Err(NtaError::CannotCancel("transaction already cancelled"));
        }
        let delay_sending = !transaction.has_provisional() && !self.config.cancel_2543;

        let request = transaction.request();
        let target = transaction
            .current_target()
            .ok_or(NtaError::NoUsableTarget)?;
        let cancel = build_cancel(&request, self.config.max_forwards)?;
        let via = cancel
            .vias()
            .first()
            .copied()
            .ok_or(NtaError::MissingHeader("Via"))?;
        let host = String::from_utf8_lossy(&via.host).into_owned();
        let port = via
            .port_number()
            .unwrap_or_else(|| target.protocol.default_port());
        let branch = via
            .branch
            .as_deref()
            .map(|branch| String::from_utf8_lossy(branch).into_owned())
            .unwrap_or_else(generate_branch);
        transaction.mark_cancelled();
        let (cancel_transaction, handle) = ClientTransaction::spawn_with_delay(
            &self,
            cancel,
            vec![target],
            host,
            port,
            branch,
            delay_sending,
        )?;
        if delay_sending {
            transaction.set_pending_cancel(cancel_transaction.id);
        }
        Ok(handle)
    }
}

/// Asynchronous SIP transaction agent.
///
/// The agent owns the transport manager, dispatch task, transaction tables,
/// dialog-leg table, and RFC 3263 resolver. Incoming requests are exposed as
/// [`NtaEvent`] values; outgoing responses are normally consumed directly from
/// their [`OutgoingHandle`].
pub struct NtaAgent {
    core: Arc<AgentCore>,
    dispatch_task: TokioMutex<Option<JoinHandle<()>>>,
    event_rx: TokioMutex<mpsc::Receiver<NtaEvent>>,
}

impl std::fmt::Debug for NtaAgent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NtaAgent")
            .field("closed", &self.core.closed.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl NtaAgent {
    /// Creates an agent using the system DNS resolver configuration.
    pub fn new(config: crate::config::NtaConfig) -> Result<Self> {
        let resolver = SresResolver::system()?;
        Ok(Self::with_resolver(config, resolver))
    }

    /// Creates an agent with a caller-supplied resolver. This is especially
    /// useful for deterministic tests of RFC 3263 NAPTR/SRV/A behavior.
    #[must_use]
    pub fn with_resolver(config: crate::config::NtaConfig, resolver: SresResolver) -> Self {
        let sip_resolver = SresSipResolver::new(resolver);
        Self::with_sip_resolver(config, sip_resolver)
    }

    /// Creates an agent with a caller-supplied SIP resolver.
    #[must_use]
    pub fn with_sip_resolver(config: crate::config::NtaConfig, resolver: SresSipResolver) -> Self {
        let (event_tx, event_rx) = mpsc::channel(config.event_channel_capacity);
        // RFC 3261's 1300-byte UDP rule is enforced by the transaction
        // layer, not the transport. This distinction matters because Sofia
        // intentionally retries an oversized request over UDP without the
        // SIP MTU cap when TCP fallback itself fails.
        let core = Arc::new(AgentCore {
            tports: TportManager::new(config.transport.clone()),
            resolver,
            legs: LegTable::new(),
            incoming: IncomingTable::default(),
            outgoing: OutgoingTable::default(),
            event_tx,
            stateless_status_permits: Arc::new(Semaphore::new(
                MAX_PENDING_STATELESS_STATUS_RESPONSES,
            )),
            closed: AtomicBool::new(false),
            config,
        });
        let dispatch_core = Arc::clone(&core);
        let dispatch_task = tokio::spawn(async move {
            dispatch_loop(dispatch_core).await;
        });
        Self {
            core,
            dispatch_task: TokioMutex::new(Some(dispatch_task)),
            event_rx: TokioMutex::new(event_rx),
        }
    }

    /// Returns the agent configuration.
    #[must_use]
    pub fn config(&self) -> &crate::config::NtaConfig {
        &self.core.config
    }

    /// Binds a transport through the owned transport manager.
    pub async fn bind_tport(&self, name: &TpName) -> Result<TransportHandle> {
        self.ensure_open()?;
        self.core.tports.bind(name).await.map_err(Into::into)
    }

    /// Returns all currently bound transport handles.
    pub async fn transport_handles(&self) -> Vec<TransportHandle> {
        self.core.tports.handles().await
    }

    /// Receives the next agent-level event.
    pub async fn next_event(&self) -> Option<NtaEvent> {
        self.event_rx.lock().await.recv().await
    }

    /// Registers a dialog or destination leg.
    pub fn insert_leg(&self, leg: Leg) {
        self.core.legs.insert(leg);
    }

    /// Removes a dialog leg by identity.
    pub fn remove_leg(&self, id: &crate::leg::LegId) -> Option<Leg> {
        self.core.legs.remove(id)
    }

    /// Creates and registers a server-side dialog leg from an incoming INVITE
    /// transaction. The transaction's stable To tag is used for the local tag.
    pub fn leg_from_incoming(&self, transaction: &IncomingHandle) -> Result<Leg> {
        let request = transaction.request();
        let local = request.to().ok_or(NtaError::MissingHeader("To"))?.clone();
        let remote = request
            .from()
            .ok_or(NtaError::MissingHeader("From"))?
            .clone();
        let call_id = request
            .call_id()
            .ok_or(NtaError::MissingHeader("Call-ID"))?
            .id
            .clone();
        let mut local = local;
        if local.tag.is_none() {
            let tag = transaction.inner().transaction_tag().into_bytes();
            local.params.push({
                let mut param = MsgParam::from_slice(b"tag=");
                param.extend_from_slice(&tag);
                param
            });
            local.tag = Some(MsgParam::from_slice(&tag));
        }
        let leg = Leg::new_dialog(local, remote, call_id);
        if let Some(cseq) = request.cseq() {
            // The peer's dialog sequence space starts with the INVITE that
            // created this leg. Without this baseline an in-dialog request
            // replayed with the initial INVITE's CSeq would incorrectly be
            // treated as fresh.
            leg.observe_remote_cseq(cseq.sequence);
        }
        let record_routes: Vec<_> = request.record_routes().into_iter().cloned().collect();
        let target = request
            .contacts()
            .first()
            .map(|contact| (*contact.url).clone());
        if !record_routes.is_empty() || target.is_some() {
            leg.server_route(&record_routes, target);
        }
        self.insert_leg(leg.clone());
        Ok(leg)
    }

    /// Creates and registers a client-side dialog leg from an INVITE client
    /// transaction and one of its responses. The response must establish or
    /// belong to the dialog (normally a reliable provisional or final 2xx with
    /// a To tag). Dialog-creating responses determine the route set, while
    /// in-dialog 2xx responses refresh only the remote target.
    pub fn leg_from_outgoing(
        &self,
        transaction: &OutgoingHandle,
        response: &SipMessage,
    ) -> Result<Leg> {
        let request = transaction.request();
        if transaction.method() != SipMethod::Invite {
            return Err(NtaError::InvalidMessage(
                "client dialog legs are created from INVITE transactions".to_owned(),
            ));
        }
        if !response.is_response() {
            return Err(NtaError::InvalidMessage(
                "client dialog leg requires a response".to_owned(),
            ));
        }
        let status = response
            .status_line()
            .ok_or_else(|| NtaError::InvalidMessage("missing response status line".to_owned()))?
            .status;
        if !(101..300).contains(&status) {
            return Err(NtaError::InvalidMessage(
                "dialog-establishing response must be provisional or 2xx".to_owned(),
            ));
        }
        let local = request
            .from()
            .ok_or(NtaError::MissingHeader("From"))?
            .clone();
        let remote = response.to().ok_or(NtaError::MissingHeader("To"))?.clone();
        if remote.tag.is_none() {
            return Err(NtaError::InvalidMessage(
                "dialog-establishing response has no To tag".to_owned(),
            ));
        }
        if request.call_id().map(|call_id| &call_id.id)
            != response.call_id().map(|call_id| &call_id.id)
        {
            return Err(NtaError::InvalidMessage(
                "response Call-ID does not match the INVITE".to_owned(),
            ));
        }
        let call_id = request
            .call_id()
            .ok_or(NtaError::MissingHeader("Call-ID"))?
            .id
            .clone();
        let existing = self.core.legs.find_dialog_identity(
            &call_id,
            local.tag.as_deref(),
            remote.tag.as_deref(),
        );
        let leg = if let Some(existing) = existing {
            // Reliable provisionals and the final 2xx describe successive
            // states of the same dialog. Reusing the early leg preserves
            // sequence numbers advanced by PRACK instead of resetting the
            // confirmed dialog back to the INVITE CSeq.
            existing.set_remote(remote);
            if let Some(cseq) = request.cseq() {
                existing.raise_local_cseq_floor(cseq.sequence);
            }
            existing
        } else {
            let leg = Leg::new_dialog(local, remote, call_id.clone());
            if let Some(cseq) = request.cseq() {
                leg.set_local_cseq(cseq.sequence);
            }
            leg
        };
        apply_response_dialog_routing(&leg, &request, response);
        self.insert_leg(leg.clone());
        Ok(leg)
    }

    /// Sends a request as a new client transaction.
    ///
    /// Missing Max-Forwards, User-Agent, Call-ID, CSeq, and From-tag fields
    /// are completed automatically. From and To are mandatory, although a
    /// missing To is derived from the Request-URI as a convenience. ACK is
    /// not a transaction-creating method and is rejected here.
    pub async fn send_request(&self, request: SipMessage) -> Result<OutgoingHandle> {
        self.send_request_with_routing_override(request, None).await
    }

    async fn send_request_with_routing_override(
        &self,
        request: SipMessage,
        routing_uri: Option<&Url>,
    ) -> Result<OutgoingHandle> {
        self.ensure_open()?;
        let mut request = self.complete_outgoing_request(request)?;
        if request.cseq().map(|cseq| &cseq.method) == Some(&SipMethod::Ack) {
            return Err(NtaError::InvalidMessage(
                "ACK does not create a client transaction".to_owned(),
            ));
        }
        let targets = self
            .resolve_targets_for_request(&request, routing_uri)
            .await?;
        let first = targets.first().cloned().ok_or(NtaError::NoUsableTarget)?;
        let (via_host, via_port) = self.via_source_for_target(&first).await?;
        let branch = generate_branch();
        let via = make_via(
            first.protocol,
            &via_host,
            via_port,
            &branch,
            self.core.config.request_rport_for(first.protocol),
        );
        insert_top_via(&mut request, via);
        let (_, handle) =
            ClientTransaction::spawn(&self.core, request, targets, via_host, via_port, branch)?;
        Ok(handle)
    }

    /// Builds and sends an in-dialog request through a leg.
    pub async fn send_leg_request(&self, leg: &Leg, method: SipMethod) -> Result<OutgoingHandle> {
        let request = leg.build_request(method, &self.core.config)?;
        let routing_uri = strict_route_request_uri(leg, &request);
        self.send_request_with_routing_override(request, routing_uri.as_ref())
            .await
    }

    /// Sends an RFC 3262 PRACK for a reliable provisional response.
    ///
    /// This is the Rust equivalent of upstream `nta_outgoing_prack()`. The
    /// leg supplies dialog identifiers, route set, remote target, and the next
    /// PRACK CSeq. The original INVITE transaction's stored RSeq is advanced
    /// after the PRACK transaction has been created.
    pub async fn send_prack(
        &self,
        leg: &Leg,
        original: &OutgoingHandle,
        response: &SipMessage,
    ) -> Result<OutgoingHandle> {
        self.ensure_open()?;
        if original.method() != SipMethod::Invite {
            return Err(NtaError::InvalidMessage(
                "only INVITE provisional responses can be PRACKed".to_owned(),
            ));
        }
        let status = response
            .status_line()
            .ok_or_else(|| NtaError::InvalidMessage("missing response status line".to_owned()))?
            .status;
        if !(101..=199).contains(&status) {
            return Err(NtaError::InvalidMessage(
                "only provisional responses can be PRACKed".to_owned(),
            ));
        }
        let rseq = response
            .headers_named("RSeq")
            .find_map(|header| match &header.value {
                SipHeaderValue::RSeq(value) => Some(value.0),
                _ => None,
            })
            .ok_or(NtaError::MissingHeader("RSeq"))?;
        let original_requires_100rel =
            original
                .request()
                .headers_named("Require")
                .any(|header| match &header.value {
                    SipHeaderValue::Require(list) => list
                        .items
                        .iter()
                        .any(|item| item.eq_ignore_ascii_case(b"100rel")),
                    _ => false,
                });
        if !original_requires_100rel && !requires_100rel(response) {
            return Err(NtaError::InvalidMessage(
                "response does not require 100rel".to_owned(),
            ));
        }
        let response_to = response.to().ok_or(NtaError::MissingHeader("To"))?.clone();
        let response_tag = response_to
            .tag
            .clone()
            .ok_or(NtaError::MissingHeader("To tag"))?;
        if leg
            .remote()
            .and_then(|remote| remote.tag)
            .is_some_and(|leg_tag| leg_tag != response_tag)
        {
            return Err(NtaError::InvalidMessage(
                "response To tag does not match dialog remote tag".to_owned(),
            ));
        }
        if rseq <= original.rseq_for_tag(&response_tag) {
            return Err(NtaError::InvalidMessage(
                "response RSeq does not advance the reliable sequence".to_owned(),
            ));
        }

        if leg.route_set().is_empty() {
            let record_routes: Vec<_> = response.record_routes().into_iter().cloned().collect();
            let target = response
                .contacts()
                .first()
                .map(|contact| (*contact.url).clone());
            if !record_routes.is_empty() || target.is_some() {
                leg.client_route(&record_routes, target);
            }
        }

        let original_request = original.request();
        let original_cseq = original_request
            .cseq()
            .ok_or(NtaError::MissingHeader("CSeq"))?
            .clone();
        let mut prack = leg.build_request(SipMethod::Prack, &self.core.config)?;
        prack.set_typed_header(
            "RAck",
            SipHeaderValue::RAck(RAck {
                response: rseq,
                cseq: original_cseq.sequence,
                method: original_cseq.method,
            }),
        );
        let routing_uri = strict_route_request_uri(leg, &prack);
        let outgoing = self
            .send_request_with_routing_override(prack, routing_uri.as_ref())
            .await?;
        original.set_rseq_for_tag(&response_tag, rseq);
        Ok(outgoing)
    }

    /// Sends a 2xx ACK derived from an INVITE request/final response pair.
    ///
    /// ACK for a 2xx response is end-to-end and does not create a client
    /// transaction. The helper derives the dialog remote target and route set
    /// from the response Contact and Record-Route headers before transmitting
    /// the ACK statelessly. Applications that already manage a dialog leg
    /// should prefer [`Self::send_leg_ack`].
    pub async fn send_ack(&self, request: &SipMessage, response: &SipMessage) -> Result<()> {
        self.ensure_open()?;
        let status = response
            .status_line()
            .ok_or_else(|| NtaError::InvalidMessage("missing response status line".to_owned()))?
            .status;
        if !(200..300).contains(&status) {
            return Err(NtaError::InvalidMessage(
                "send_ack is for end-to-end ACKs to 2xx responses".to_owned(),
            ));
        }
        if request.cseq().map(|cseq| &cseq.method) != Some(&SipMethod::Invite) {
            return Err(NtaError::InvalidMessage(
                "send_ack requires the original INVITE request".to_owned(),
            ));
        }
        if request.call_id().map(|call_id| &call_id.id)
            != response.call_id().map(|call_id| &call_id.id)
        {
            return Err(NtaError::InvalidMessage(
                "response Call-ID does not match the INVITE".to_owned(),
            ));
        }
        let local = request
            .from()
            .ok_or(NtaError::MissingHeader("From"))?
            .clone();
        let remote = response.to().ok_or(NtaError::MissingHeader("To"))?.clone();
        if remote.tag.is_none() {
            return Err(NtaError::InvalidMessage(
                "2xx response has no To tag".to_owned(),
            ));
        }
        let call_id = request
            .call_id()
            .ok_or(NtaError::MissingHeader("Call-ID"))?
            .id
            .clone();
        let existing = self.core.legs.find_dialog_identity(
            &call_id,
            local.tag.as_deref(),
            remote.tag.as_deref(),
        );
        let leg = if let Some(existing) = existing {
            // In-dialog INVITEs depend on the leg's established route set and
            // remote target. A response to a target refresh need not repeat
            // Record-Route/Contact, so constructing a fresh leg here would
            // forget the path already learned for the dialog. Apply the
            // response's target refresh before sending the ACK: the ACK is a
            // new in-dialog request and must use the refreshed destination.
            apply_response_dialog_routing(&existing, request, response);
            existing
        } else {
            let leg = Leg::new_dialog(local, remote, call_id);
            if let Some(cseq) = request.cseq() {
                leg.set_local_cseq(cseq.sequence);
            }
            let record_routes: Vec<_> = response.record_routes().into_iter().cloned().collect();
            let target = response
                .contacts()
                .first()
                .map(|contact| (*contact.url).clone())
                .or_else(|| request.request_line().map(|line| line.uri.clone()));
            if !record_routes.is_empty() || target.is_some() {
                leg.client_route(&record_routes, target);
            }
            leg
        };
        self.send_leg_ack(&leg, request, response).await
    }

    /// Sends an end-to-end 2xx ACK using a dialog leg's route set and remote
    /// target. The ACK reuses the acknowledged INVITE's CSeq number, as RFC
    /// 3261 requires, while receiving a fresh branch because it is not part
    /// of the INVITE client transaction.
    pub async fn send_leg_ack(
        &self,
        leg: &Leg,
        invite: &SipMessage,
        response: &SipMessage,
    ) -> Result<()> {
        self.ensure_open()?;
        let status = response
            .status_line()
            .ok_or_else(|| NtaError::InvalidMessage("missing response status line".to_owned()))?
            .status;
        if !(200..300).contains(&status) {
            return Err(NtaError::InvalidMessage(
                "leg ACKs are end-to-end responses to 2xx".to_owned(),
            ));
        }
        let invite_cseq = invite.cseq().ok_or(NtaError::MissingHeader("CSeq"))?;
        if invite_cseq.method != SipMethod::Invite {
            return Err(NtaError::InvalidMessage(
                "ACK can only be built for an INVITE".to_owned(),
            ));
        }
        let mut ack = leg.build_request(SipMethod::Ack, &self.core.config)?;
        if let Some(sofia_sip::SipHeader {
            value: SipHeaderValue::CSeq(cseq),
            ..
        }) = ack.header_mut("CSeq")
        {
            cseq.sequence = invite_cseq.sequence;
        }
        if let Some(to) = response.to() {
            ack.set_typed_header("To", SipHeaderValue::To(Box::new(to.clone())));
        }
        let routing_uri = strict_route_request_uri(leg, &ack);
        self.send_transactionless_request(ack, routing_uri.as_ref())
            .await
    }

    async fn send_transactionless_request(
        &self,
        request: SipMessage,
        routing_uri: Option<&Url>,
    ) -> Result<()> {
        let targets = self
            .resolve_targets_for_request(&request, routing_uri)
            .await?;
        let mut last_error = None;
        for target in targets {
            let mut encoded = request.clone();
            // A 2xx ACK is end-to-end rather than part of the original
            // INVITE transaction. Give each transport incarnation its own
            // fresh branch and transport token while retaining sent-by/rport
            // policy. Non-2xx ACKs are built and sent by the transaction
            // itself and never pass through this helper.
            if let Some(via) = encoded.vias().first().copied() {
                let host = String::from_utf8_lossy(&via.host).into_owned();
                let port = via
                    .port_number()
                    .unwrap_or_else(|| target.protocol.default_port());
                let fresh = make_via(
                    target.protocol,
                    &host,
                    port,
                    &generate_branch(),
                    self.core.config.request_rport_for(target.protocol),
                );
                replace_first_via(&mut encoded, fresh);
            } else {
                let (host, port) = self.via_source_for_target(&target).await?;
                insert_top_via(
                    &mut encoded,
                    make_via(
                        target.protocol,
                        &host,
                        port,
                        &generate_branch(),
                        self.core.config.request_rport_for(target.protocol),
                    ),
                );
            }
            encoded.prepare();
            match self
                .core
                .tports
                .send(&target.tp_name(), encoded.encode_prepared())
                .await
            {
                Ok(()) => return Ok(()),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.map_or(NtaError::NoUsableTarget, NtaError::Transport))
    }

    /// Stateless request/response forwarding equivalent of upstream
    /// `nta_msg_tsend()`.
    ///
    /// Requests get a new topmost Via and decremented Max-Forwards. Responses
    /// have their topmost Via stripped and are forwarded according to the new
    /// topmost Via. `transport` is only needed as a protocol fallback for
    /// responses.
    pub async fn msg_tsend(
        &self,
        message: &SipMessage,
        transport: Option<MessageTransport>,
    ) -> Result<()> {
        self.ensure_open()?;
        if message.is_request() {
            let targets = self.resolve_targets_for_request(message, None).await?;
            let mut last_error = None;
            for target in targets {
                let (host, port) = self.via_source_for_target(&target).await?;
                let branch = crate::branch::generate_stateless_branch(
                    message,
                    Some(&target.address.ip().to_string()),
                    Some(&target.address.port().to_string()),
                );
                let via = make_via(
                    target.protocol,
                    &host,
                    port,
                    &branch,
                    self.core.config.request_rport_for(target.protocol),
                );
                let forwarded = prepare_forwarded_request(message, via)?;
                let mut encoded = forwarded;
                encoded.prepare();
                match self
                    .core
                    .tports
                    .send(&target.tp_name(), encoded.encode_prepared())
                    .await
                {
                    Ok(()) => return Ok(()),
                    Err(error) => last_error = Some(error),
                }
            }
            return Err(last_error.map_or(NtaError::NoUsableTarget, NtaError::Transport));
        }

        if message.is_response() {
            let mut forwarded = message.clone();
            strip_top_via(&mut forwarded).ok_or(NtaError::MissingHeader("Via"))?;
            let protocol = via_protocol(&forwarded)
                .or_else(|| transport.map(|transport| transport.protocol))
                .unwrap_or(TransportProtocol::Udp);
            let honor_rport = self.core.config.server_rport
                && (protocol.is_datagram()
                    || (protocol == TransportProtocol::Tcp && self.core.config.tcp_rport)
                    || (protocol == TransportProtocol::Tls && self.core.config.tls_rport));
            let (host, port) = resolve_stripped_response_destination(
                &self.core.resolver,
                &forwarded,
                protocol,
                honor_rport,
            )
            .await
            .ok_or(NtaError::MissingHeader("Via"))?;
            forwarded.prepare();
            return self
                .core
                .tports
                .send(
                    &TpName::new(protocol, host, Some(port)),
                    forwarded.encode_prepared(),
                )
                .await
                .map_err(Into::into);
        }

        Err(NtaError::InvalidMessage(
            "message has neither request nor response start line".to_owned(),
        ))
    }

    /// Stateless response generation equivalent of upstream `nta_msg_treply()`.
    pub async fn msg_treply(
        &self,
        request: &SipMessage,
        transport: MessageTransport,
        status: u16,
        reason: Option<&str>,
    ) -> Result<()> {
        let response = build_response(
            request,
            status,
            reason,
            self.core.config.user_agent.as_deref(),
            None,
        )?;
        self.msg_mreply(request, transport, response).await
    }

    /// Sends an already constructed stateless response, equivalent to
    /// upstream `nta_msg_mreply()`.
    pub async fn msg_mreply(
        &self,
        request: &SipMessage,
        transport: MessageTransport,
        response: SipMessage,
    ) -> Result<()> {
        self.ensure_open()?;
        let honor_rport = self.core.config.server_rport
            && (transport.protocol.is_datagram()
                || (transport.protocol == TransportProtocol::Tcp && self.core.config.tcp_rport)
                || (transport.protocol == TransportProtocol::Tls && self.core.config.tls_rport));
        let (host, port) =
            resolve_response_destination(&self.core.resolver, request, &transport, honor_rport)
                .await
                .ok_or(NtaError::MissingHeader("Via"))?;
        let mut response = response;
        response.prepare();
        self.core
            .tports
            .send(
                &TpName::new(transport.protocol, host, Some(port)),
                response.encode_prepared(),
            )
            .await
            .map_err(Into::into)
    }

    /// Number of live client transactions.
    #[must_use]
    pub fn outgoing_transaction_count(&self) -> usize {
        self.core.outgoing.len()
    }

    /// Looks up a live server transaction by identifier.
    #[must_use]
    pub fn incoming_transaction(&self, id: u64) -> Option<IncomingHandle> {
        self.core.incoming.find_by_id(id).map(IncomingHandle::new)
    }

    /// Number of live server transactions.
    #[must_use]
    pub fn incoming_transaction_count(&self) -> usize {
        self.core.incoming.len()
    }

    /// Gracefully shuts down transactions, transports, and the dispatch task.
    pub async fn shutdown(&self) {
        if self.core.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        for transaction in self.core.outgoing.transactions() {
            transaction.shutdown();
        }
        for _ in 0..100 {
            if self.core.outgoing.len() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for transaction in self.core.incoming.transactions() {
            transaction.terminate().await;
        }
        self.core.tports.shutdown().await;
        if let Some(task) = self.dispatch_task.lock().await.take() {
            // A dispatch task can already be blocked publishing to a full
            // event channel from before `closed` was set. Closing transports
            // means it cannot make useful progress, so cancel that publisher
            // rather than making shutdown depend on application consumption.
            task.abort();
            let _ = task.await;
        }
    }

    /// Returns true after shutdown begins.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.core.closed.load(Ordering::SeqCst)
    }

    fn ensure_open(&self) -> Result<()> {
        if self.is_closed() {
            Err(NtaError::Closed)
        } else {
            Ok(())
        }
    }

    fn complete_outgoing_request(&self, mut request: SipMessage) -> Result<SipMessage> {
        if !request.is_request() {
            return Err(NtaError::InvalidMessage(
                "outgoing transaction requires a request".to_owned(),
            ));
        }
        let method = request
            .request_line()
            .map(|line| line.method.clone())
            .ok_or_else(|| NtaError::InvalidMessage("missing request method".to_owned()))?;
        if request.cseq().is_some_and(|cseq| cseq.method != method) {
            return Err(NtaError::InvalidMessage(
                "CSeq method does not match the request method".to_owned(),
            ));
        }

        if request.max_forwards().is_none() {
            request.set_typed_header(
                "Max-Forwards",
                SipHeaderValue::MaxForwards(sofia_sip::MaxForwards(self.core.config.max_forwards)),
            );
        }
        if request.header("User-Agent").is_none() {
            if let Some(user_agent) = &self.core.config.user_agent {
                request.set_typed_header(
                    "User-Agent",
                    SipHeaderValue::UserAgent(TextValue(user_agent.as_bytes().into())),
                );
            }
        }
        if request.header("Call-ID").is_none() {
            request.set_typed_header(
                "Call-ID",
                SipHeaderValue::CallId(CallId {
                    id: crate::branch::generate_tag().as_bytes().into(),
                }),
            );
        }
        if request.header("CSeq").is_none() {
            request.set_typed_header(
                "CSeq",
                SipHeaderValue::CSeq(CSeq {
                    sequence: 1,
                    method: method.clone(),
                }),
            );
        }
        if request.header("To").is_none() {
            let uri = request
                .request_line()
                .ok_or_else(|| NtaError::InvalidMessage("missing Request-URI".to_owned()))?
                .uri
                .clone();
            request.set_typed_header(
                "To",
                SipHeaderValue::To(Box::new(Addr {
                    display: None,
                    url: Box::new(uri),
                    params: Vec::new(),
                    tag: None,
                })),
            );
        }
        let has_from = request.header("From").is_some();
        if !has_from {
            return Err(NtaError::MissingHeader("From"));
        }
        if let Some(sofia_sip::SipHeader {
            value: SipHeaderValue::From(from),
            ..
        }) = request.header_mut("From")
        {
            if from.tag.is_none() {
                let tag = crate::branch::generate_tag();
                from.params
                    .push(MsgParam::from_slice(format!("tag={tag}").as_bytes()));
                from.tag = Some(MsgParam::from_slice(tag.as_bytes()));
            }
        }
        if method == SipMethod::Invite && self.core.config.invite_100rel {
            let has_require = request
                .headers_named("Require")
                .any(|header| match &header.value {
                    SipHeaderValue::Require(list) => list
                        .items
                        .iter()
                        .any(|item| item.eq_ignore_ascii_case(b"100rel")),
                    _ => false,
                });
            let has_supported =
                request
                    .headers_named("Supported")
                    .any(|header| match &header.value {
                        SipHeaderValue::Supported(list) => list
                            .items
                            .iter()
                            .any(|item| item.eq_ignore_ascii_case(b"100rel")),
                        _ => false,
                    });
            if !has_require && !has_supported {
                if let Some(sofia_sip::SipHeader {
                    value: SipHeaderValue::Supported(list),
                    ..
                }) = request.header_mut("Supported")
                {
                    list.items.push(sofia_sip::Token::from_slice(b"100rel"));
                } else {
                    request.set_typed_header(
                        "Supported",
                        SipHeaderValue::Supported(sofia_sip::TokenList {
                            items: vec![sofia_sip::Token::from_slice(b"100rel")],
                        }),
                    );
                }
            }
        }
        if request.content_length().is_none() {
            request.set_typed_header(
                "Content-Length",
                SipHeaderValue::ContentLength(ContentLength(0)),
            );
        }
        Ok(request)
    }

    async fn resolve_targets_for_request(
        &self,
        request: &SipMessage,
        routing_uri: Option<&Url>,
    ) -> Result<Vec<OutboundTarget>> {
        let first_route = request.routes().first().map(|route| (*route.url).clone());
        let uri = self
            .core
            .config
            .default_proxy
            .clone()
            .or_else(|| routing_uri.cloned())
            .or(first_route)
            .or_else(|| request.request_line().map(|line| line.uri.clone()))
            .ok_or_else(|| NtaError::InvalidMessage("missing routing URI".to_owned()))?;
        let mut targets = self.resolve_url_targets(&uri).await?;
        let handles = self.core.tports.handles().await;
        let bound_datagrams: HashSet<_> = handles
            .iter()
            .filter(|handle| handle.protocol().is_datagram())
            .map(|handle| (handle.protocol(), handle.local_addr().is_ipv4()))
            .collect();
        let bound_streams: HashSet<_> = handles
            .iter()
            .filter(|handle| !handle.protocol().is_datagram())
            .map(|handle| handle.protocol())
            .collect();
        targets.retain(|target| {
            if target.protocol.is_datagram() {
                // UDP sends from the bound socket itself, so an IPv4 socket
                // genuinely cannot reach an IPv6 target.
                bound_datagrams.contains(&(target.protocol, target.address.is_ipv4()))
            } else {
                // Stream transports create a separate outbound connection.
                // The listening socket's address family does not constrain
                // which families that outbound connection may use.
                bound_streams.contains(&target.protocol)
            }
        });
        if targets.is_empty() {
            return Err(NtaError::NoUsableTarget);
        }
        Ok(targets)
    }

    async fn resolve_url_targets(&self, url: &Url) -> Result<Vec<OutboundTarget>> {
        if let Some(protocol) = explicit_websocket_transport(url) {
            return self.resolve_direct_transport(url, protocol).await;
        }
        let target = sip_target_from_url(url)?;
        let options = SipResolutionOptions::default()
            .naptr(self.core.config.use_naptr)
            .srv(self.core.config.use_srv);
        let resolved = self
            .core
            .resolver
            .resolve_target_with_options(&target, &options)
            .await?;
        let mut targets: Vec<_> = resolved.iter().map(OutboundTarget::from_resolved).collect();
        targets.dedup();
        if targets.is_empty() {
            Err(NtaError::NoUsableTarget)
        } else {
            Ok(targets)
        }
    }

    async fn resolve_direct_transport(
        &self,
        url: &Url,
        protocol: TransportProtocol,
    ) -> Result<Vec<OutboundTarget>> {
        let host = url_host(url).ok_or_else(|| NtaError::InvalidTarget(url.to_string()))?;
        let port = url
            .port
            .as_deref()
            .and_then(|port| port.parse::<u16>().ok())
            .unwrap_or_else(|| protocol.default_port());
        let mut targets = Vec::new();
        if let Ok(ip) = host.parse::<IpAddr>() {
            targets.push(OutboundTarget::new(protocol, SocketAddr::new(ip, port)));
        } else {
            let resolved = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|error| NtaError::InvalidTarget(error.to_string()))?;
            for address in resolved {
                targets.push(OutboundTarget::new(protocol, address));
            }
        }
        if targets.is_empty() {
            Err(NtaError::NoUsableTarget)
        } else {
            Ok(targets)
        }
    }

    async fn via_source_for_target(&self, target: &OutboundTarget) -> Result<(String, u16)> {
        let handle = self
            .core
            .tports
            .handles()
            .await
            .into_iter()
            .find(|handle| {
                handle.protocol() == target.protocol
                    && (!target.protocol.is_datagram()
                        || handle.local_addr().is_ipv4() == target.address.is_ipv4())
            })
            .ok_or(NtaError::NoUsableTarget)?;
        let local = handle.local_addr();
        if !local.ip().is_unspecified() {
            return Ok((local.ip().to_string(), local.port()));
        }
        // The probe only discovers a useful source address for the Via. An
        // unroutable first RFC 3263 target must not abort the transaction
        // before its failover targets are tried; the transport layer reports
        // that target's failure and the client-transaction actor advances.
        let probed = source_address_for(target.address)
            .map(|address| address.ip().to_string())
            .unwrap_or_else(|_| local.ip().to_string());
        Ok((probed, local.port()))
    }
}

async fn dispatch_loop(core: Arc<AgentCore>) {
    while let Some(incoming) = core.tports.recv().await {
        let transport = MessageTransport {
            transport_id: incoming.transport_id,
            protocol: incoming.protocol,
            local_addr: incoming.local_addr,
            remote_addr: incoming.remote_addr,
        };
        match SipMessage::from_raw(incoming.message) {
            Ok(message) if message.is_request() => {
                process_request(Arc::clone(&core), message, transport).await;
            }
            Ok(message) if message.is_response() => {
                process_response(&core, message, transport).await;
            }
            Ok(_) => {
                core.emit_event(NtaEvent::MalformedMessage {
                    error: "message has neither request nor response start line".to_owned(),
                    transport,
                })
                .await;
            }
            Err(error) => {
                core.emit_event(NtaEvent::MalformedMessage {
                    error: error.to_string(),
                    transport,
                })
                .await;
            }
        }
    }
    debug!("transaction agent dispatch loop stopped");
}

async fn process_response(
    core: &Arc<AgentCore>,
    response: SipMessage,
    transport: MessageTransport,
) {
    let malformed = !response.errors.is_empty()
        || response
            .status_line()
            .is_some_and(|line| line.version != SipVersion::Sip20)
        || response.cseq().map(|cseq| &cseq.method) == Some(&SipMethod::Ack);
    if malformed {
        core.emit_event(NtaEvent::MalformedMessage {
            error: "malformed SIP response".to_owned(),
            transport,
        })
        .await;
        return;
    }
    if let Some(transaction) = core.outgoing.find_response(&response) {
        if let Err(error) = transaction.dispatch_response(response.clone(), transport) {
            warn!(transaction = transaction.id, %error, "response dispatch failed");
        }
    } else {
        core.emit_event(NtaEvent::UnhandledResponse {
            response,
            transport,
        })
        .await;
    }
}

async fn process_request(
    core: Arc<AgentCore>,
    mut request: SipMessage,
    transport: MessageTransport,
) {
    let method = request.request_line().map(|line| line.method.clone());
    let honor_rport = core.config.server_rport
        && (transport.protocol.is_datagram()
            || (transport.protocol == TransportProtocol::Tcp && core.config.tcp_rport)
            || (transport.protocol == TransportProtocol::Tls && core.config.tls_rport));
    annotate_top_via(&mut request, transport.remote_addr, honor_rport);

    if !via_matches_transport(&request, transport.protocol) {
        core.emit_event(NtaEvent::MalformedMessage {
            error: "top Via transport does not match receiving transport".to_owned(),
            transport,
        })
        .await;
        return;
    }

    if let Err(status) = validate_incoming_request(&request) {
        if method != Some(SipMethod::Ack) {
            send_stateless_status(&core, &request, transport, status);
        }
        return;
    }

    let dialog_leg = core.legs.match_dialog(&request);
    let forward_statelessly = core.config.stateless && dialog_leg.is_none();

    if method == Some(SipMethod::Ack) {
        if let Some(transaction) = core.incoming.find_ack_or_cancel_match(&request) {
            transaction.handle_ack().await;
            core.emit_event(NtaEvent::AckReceived {
                transaction: IncomingHandle::new(transaction),
                request,
            })
            .await;
        } else if forward_statelessly {
            // A stateless proxy does not retain the INVITE server transaction
            // needed to distinguish hop-by-hop from end-to-end ACKs. Like
            // upstream's message callback, expose it for stateless forwarding
            // instead of dropping it.
            core.emit_event(NtaEvent::StatelessRequest { request, transport })
                .await;
        } else if let Some(leg) = core.legs.match_request(&request) {
            core.emit_event(NtaEvent::EndToEndAckReceived { request, leg })
                .await;
        }
        return;
    }

    if method == Some(SipMethod::Cancel) {
        if forward_statelessly && core.incoming.find_ack_or_cancel_match(&request).is_none() {
            // Without a locally stored INVITE transaction a stateless proxy
            // cannot answer CANCEL authoritatively; forwarding it is the only
            // way downstream cancellation can happen.
            core.emit_event(NtaEvent::StatelessRequest { request, transport })
                .await;
        } else {
            process_cancel(core, request, transport).await;
        }
        return;
    }

    let reliable_prack_matched = if method == Some(SipMethod::Prack) {
        if let Some((transaction, rseq)) = core.incoming.find_reliable_prack(&request) {
            transaction.acknowledge_reliable(rseq).await;
            true
        } else {
            false
        }
    } else {
        false
    };

    if let Some(existing) = core.incoming.find_request_match(&request) {
        existing.handle_retransmission().await;
        return;
    }

    if core.config.merge_482 && core.incoming.find_merged_request(&request).is_some() {
        // RFC 3261 Section 8.2.2.2: a request with the same dialog-independent
        // transaction identifiers but a different branch is a merged request.
        // Create a transaction for it so the 482 itself is retransmitted when
        // the merged request is retransmitted.
        if let Ok(transaction) =
            ServerTransaction::new(Arc::downgrade(&core), request.clone(), transport)
        {
            core.incoming.insert(Arc::clone(&transaction));
            let handle = IncomingHandle::new(transaction);
            if let Err(error) = handle.reply(482, Some("Request Merged")).await {
                warn!(%error, "sending 482 to merged request failed");
            }
        } else {
            send_stateless_status(&core, &request, transport, 482);
        }
        return;
    }

    if core.config.stateless && dialog_leg.is_none() {
        core.emit_event(NtaEvent::StatelessRequest { request, transport })
            .await;
        return;
    }

    let transaction =
        match ServerTransaction::new(Arc::downgrade(&core), request.clone(), transport) {
            Ok(transaction) => transaction,
            Err(error) => {
                core.emit_event(NtaEvent::MalformedMessage {
                    error: error.to_string(),
                    transport,
                })
                .await;
                return;
            }
        };
    core.incoming.insert(Arc::clone(&transaction));
    let handle = IncomingHandle::new(Arc::clone(&transaction));

    if transaction.method == SipMethod::Invite && core.config.extra_100 {
        if let Err(error) = handle.reply(100, None).await {
            warn!(transaction = transaction.id, %error, "automatic 100 Trying failed");
        }
    }

    let has_rack = request
        .headers_named("RAck")
        .any(|header| matches!(header.value, SipHeaderValue::RAck(_)));
    if transaction.method == SipMethod::Prack && has_rack && !reliable_prack_matched {
        // RFC 3262 Section 3: a PRACK carrying RAck but matching no
        // unacknowledged reliable provisional response fails with 481.
        let _ = handle.reply(481, Some("No Such Response")).await;
        return;
    }

    let leg = dialog_leg.or_else(|| core.legs.match_request(&request));
    if let Some(leg) = &leg {
        // CSeq ordering is a dialog property. No-dialog destination legs can
        // be shared by unrelated senders whose sequence spaces are
        // independent, so comparing their numbers would incorrectly reject
        // valid requests (for example two callers both starting at CSeq 1).
        let dialog_leg = !leg.id().call_id.is_empty();
        if dialog_leg {
            if let Some(cseq) = request.cseq() {
                if !matches!(&cseq.method, SipMethod::Ack | SipMethod::Cancel)
                    && leg.remote_cseq().is_some()
                    && !leg.is_fresh_remote_cseq(cseq.sequence)
                {
                    let _ = handle.reply(500, Some("CSeq Out Of Order")).await;
                    return;
                }
                leg.observe_remote_cseq(cseq.sequence);
            }
        }
    }

    if leg.is_none()
        && !reliable_prack_matched
        && request.to().and_then(|to| to.tag.clone()).is_some()
    {
        // A tagged request that matches no locally registered leg is an
        // in-dialog request for a dialog that no longer exists. The dialog
        // layer's required failure response is 481, sent through the server
        // transaction so retransmissions are absorbed correctly.
        let _ = handle.reply(481, None).await;
        return;
    }

    core.emit_event(NtaEvent::IncomingRequest {
        transaction: handle,
        leg,
    })
    .await;
}

async fn process_cancel(core: Arc<AgentCore>, request: SipMessage, transport: MessageTransport) {
    let Some(transaction) = core.incoming.find_ack_or_cancel_match(&request) else {
        send_stateless_status(&core, &request, transport, 481);
        return;
    };

    let final_status = transaction.highest_status();
    if transaction.method == SipMethod::Invite && (200..300).contains(&final_status) {
        // Once a 2xx has been sent the INVITE transaction no longer exists
        // for CANCEL purposes; RFC 3261 requires 481 for the CANCEL.
        send_stateless_status(&core, &request, transport, 481);
        return;
    }

    let tag = transaction.to_tag_for_cancel();
    if let Ok(response) = build_response(
        &request,
        200,
        None,
        core.config.user_agent.as_deref(),
        Some(&tag),
    ) {
        if let Err(error) = send_built_response(&core, &request, transport, response).await {
            warn!(%error, "sending 200 response to CANCEL failed");
        }
    }
    transaction.handle_cancel().await;
    core.emit_event(NtaEvent::CancelReceived {
        transaction: IncomingHandle::new(transaction),
        request,
    })
    .await;
}

fn via_matches_transport(request: &SipMessage, protocol: TransportProtocol) -> bool {
    let vias = request.vias();
    let Some(via) = vias.first() else {
        return true;
    };
    let expected = match protocol {
        TransportProtocol::Udp => b"SIP/2.0/UDP".as_slice(),
        TransportProtocol::Tcp => b"SIP/2.0/TCP".as_slice(),
        TransportProtocol::Tls => b"SIP/2.0/TLS".as_slice(),
        TransportProtocol::Ws => b"SIP/2.0/WS".as_slice(),
        TransportProtocol::Wss => b"SIP/2.0/WSS".as_slice(),
    };
    via.protocol.eq_ignore_ascii_case(expected)
}

fn validate_incoming_request(request: &SipMessage) -> std::result::Result<(), u16> {
    if !request.errors.is_empty() {
        return Err(400);
    }
    if request
        .request_line()
        .is_some_and(|line| line.version != SipVersion::Sip20)
    {
        return Err(505);
    }
    if request.vias().is_empty()
        || request.from().is_none()
        || request.to().is_none()
        || request.call_id().is_none()
        || request.cseq().is_none()
    {
        return Err(400);
    }
    let Some(start_method) = request.request_line().map(|line| line.method.clone()) else {
        return Err(400);
    };
    if request.cseq().map(|cseq| &cseq.method) != Some(&start_method) {
        return Err(400);
    }
    if request
        .max_forwards()
        .is_some_and(|max_forwards| max_forwards.0 == 0)
    {
        return Err(483);
    }
    Ok(())
}

fn send_stateless_status(
    core: &Arc<AgentCore>,
    request: &SipMessage,
    transport: MessageTransport,
    status: u16,
) {
    let Ok(permit) = Arc::clone(&core.stateless_status_permits).try_acquire_owned() else {
        debug!(
            status,
            "dropping stateless error response: too many pending"
        );
        return;
    };
    let core = Arc::clone(core);
    let request = request.clone();
    tokio::spawn(async move {
        let _permit = permit;
        let Ok(response) = build_response(
            &request,
            status,
            None,
            core.config.user_agent.as_deref(),
            None,
        ) else {
            return;
        };
        if let Err(error) = send_built_response(&core, &request, transport, response).await {
            warn!(%error, status, "stateless error response failed");
        }
    });
}

async fn send_built_response(
    core: &Arc<AgentCore>,
    request: &SipMessage,
    transport: MessageTransport,
    response: SipMessage,
) -> Result<()> {
    let honor_rport = core.config.server_rport
        && (transport.protocol.is_datagram()
            || (transport.protocol == TransportProtocol::Tcp && core.config.tcp_rport)
            || (transport.protocol == TransportProtocol::Tls && core.config.tls_rport));
    let (host, port) =
        resolve_response_destination(&core.resolver, request, &transport, honor_rport)
            .await
            .ok_or(NtaError::MissingHeader("Via"))?;
    let mut response = response;
    response.prepare();
    core.tports
        .send(
            &TpName::new(transport.protocol, host, Some(port)),
            response.encode_prepared(),
        )
        .await
        .map_err(Into::into)
}

fn requires_100rel(response: &SipMessage) -> bool {
    response
        .headers_named("Require")
        .any(|header| match &header.value {
            SipHeaderValue::Require(list) => list
                .items
                .iter()
                .any(|item| item.eq_ignore_ascii_case(b"100rel")),
            _ => false,
        })
}

fn apply_response_dialog_routing(leg: &Leg, request: &SipMessage, response: &SipMessage) {
    let record_routes: Vec<_> = response.record_routes().into_iter().cloned().collect();
    let target = response
        .contacts()
        .first()
        .map(|contact| (*contact.url).clone());
    let cseq = request.cseq().map(|cseq| cseq.sequence);
    let dialog_creating = request.to().and_then(|to| to.tag.as_ref()).is_none();
    if dialog_creating {
        // RFC 3261 Section 12.1.2 makes the dialog-creating response
        // authoritative for the client route set. In particular, a final
        // response without Record-Route replaces routes learned from an early
        // provisional response with the empty set. The target update itself
        // is sequence-ordered so a retransmitted initial 2xx cannot undo a
        // newer target refresh already applied to this leg.
        leg.client_route_ordered(&record_routes, target, cseq);
        return;
    }

    // Responses inside an existing dialog never recompute its route set. A
    // 2xx to a target-refresh request updates only the remote target when it
    // carries Contact (RFC 3261 Section 12.2.1.2).
    let success = response
        .status_line()
        .is_some_and(|line| (200..300).contains(&line.status));
    if success {
        if let Some(contact) = response.contacts().first() {
            leg.set_remote_target_ordered(contact, cseq);
        }
    }
}

fn strict_route_request_uri(leg: &Leg, request: &SipMessage) -> Option<Url> {
    if leg.route_set().is_empty() || leg.uses_loose_route() {
        None
    } else {
        request.request_line().map(|line| line.uri.clone())
    }
}

fn replace_first_via(message: &mut SipMessage, replacement: sofia_sip::Via) {
    for header in &mut message.headers {
        if let SipHeaderValue::Via(vias) = &mut header.value {
            if let Some(first) = vias.first_mut() {
                *first = replacement;
                return;
            }
        }
    }
}

fn insert_top_via(message: &mut SipMessage, via: sofia_sip::Via) {
    let header = SipHeader::new("Via", SipHeaderValue::Via(vec![via]));
    let index = message
        .headers
        .iter()
        .position(|header| header.name.eq_ignore_ascii_case("Via"))
        .unwrap_or(0);
    message.headers.insert(index, header);
}

fn url_host(url: &Url) -> Option<String> {
    url.host.as_ref().map(|host| {
        host.strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host)
            .to_owned()
    })
}

fn sip_target_from_url(url: &Url) -> Result<SipTarget> {
    let scheme = match url.scheme {
        UrlScheme::Sip => SipScheme::Sip,
        UrlScheme::Sips => SipScheme::Sips,
        _ => return Err(NtaError::InvalidTarget(url.to_string())),
    };
    let host = url_host(url).ok_or_else(|| NtaError::InvalidTarget(url.to_string()))?;
    let mut transport = None;
    let mut resolved_host = host;
    if let Some(params) = &url.params {
        for param in params.split(';') {
            let lowercase = param.to_ascii_lowercase();
            if let Some(value) = lowercase.strip_prefix("transport=") {
                transport = Some(match value {
                    "udp" => SipTransport::Udp,
                    "tcp" => SipTransport::Tcp,
                    "tls" => SipTransport::Tls,
                    "ws" | "wss" => {
                        return Err(NtaError::InvalidTarget(format!(
                            "WebSocket transport is not part of RFC 3263 resolution: {url}"
                        )))
                    }
                    _ => return Err(NtaError::InvalidTarget(url.to_string())),
                });
            } else if let Some(value) = lowercase.strip_prefix("maddr=") {
                resolved_host = value.to_owned();
            }
        }
    }
    let port = url
        .port
        .as_deref()
        .and_then(|port| port.parse::<u16>().ok());
    Ok(SipTarget {
        scheme,
        host: resolved_host,
        port,
        transport,
    })
}

use sofia_sresolv::SipScheme;

fn explicit_websocket_transport(url: &Url) -> Option<TransportProtocol> {
    let transport = url.params.as_deref().and_then(|params| {
        params.split(';').find_map(|param| {
            param
                .strip_prefix("transport=")
                .map(str::to_ascii_lowercase)
        })
    });
    match (url.scheme.clone(), transport.as_deref()) {
        (UrlScheme::Sips, Some("ws")) => Some(TransportProtocol::Wss),
        (UrlScheme::Ws, _) | (_, Some("ws")) => Some(TransportProtocol::Ws),
        (UrlScheme::Wss, _) | (_, Some("wss")) => Some(TransportProtocol::Wss),
        _ => None,
    }
}

fn source_address_for(target: SocketAddr) -> Result<SocketAddr> {
    let bind_addr = if target.is_ipv4() {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = std::net::UdpSocket::bind(bind_addr)
        .map_err(|error| NtaError::InvalidTarget(error.to_string()))?;
    socket
        .connect(target)
        .map_err(|error| NtaError::InvalidTarget(error.to_string()))?;
    socket
        .local_addr()
        .map_err(|error| NtaError::InvalidTarget(error.to_string()))
}

fn via_protocol(message: &SipMessage) -> Option<TransportProtocol> {
    let via = message.vias().first().copied()?;
    let protocol = String::from_utf8_lossy(&via.protocol).to_ascii_uppercase();
    if protocol.ends_with("/UDP") {
        Some(TransportProtocol::Udp)
    } else if protocol.ends_with("/TCP") {
        Some(TransportProtocol::Tcp)
    } else if protocol.ends_with("/TLS") {
        Some(TransportProtocol::Tls)
    } else if protocol.ends_with("/WSS") {
        Some(TransportProtocol::Wss)
    } else if protocol.ends_with("/WS") {
        Some(TransportProtocol::Ws)
    } else {
        None
    }
}
