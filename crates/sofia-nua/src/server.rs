//! Incoming-request handling and response processing.

use std::sync::Arc;

use bytes::Bytes;
use sofia_msg::MsgParam;
use sofia_nea::SubState;
use sofia_nta::{IncomingHandle, Leg, NtaEvent};
use sofia_sip::{EntityTag, SipHeaderValue, SipMessage, SipMethod};

use crate::dialog::{client_dialog_leg, server_dialog_leg, DialogState, DialogUsage};
use crate::error::{NuaError, Result};
use crate::event::{AuthenticateEvent, CallState, EventEnvelope, NuaEvent};
use crate::options::RequestOptions;
use crate::register::{granted_register_expires, response_min_expires};
use crate::session::SessionRefresher;
use crate::simple::{
    parse_subscription_state, request_sip_if_match, response_sip_etag, NotifierState,
    PublicationServerState,
};
use crate::ua::{
    Actor, IncomingKind, IncomingRecord, PendingAuthentication, PendingKind, TimerMessage,
};
use crate::util::{
    apply_common_headers, apply_extra_headers, apply_session_timer_response, body_as_sdp,
    build_response, event_package, has_feature_token, response_status, session_expires,
    set_payload,
};

impl Actor {
    pub(crate) async fn process_nta_event(&mut self, event: NtaEvent) {
        match event {
            NtaEvent::IncomingRequest { transaction, leg } => {
                self.process_incoming_request(transaction, leg).await;
            }
            NtaEvent::AckReceived {
                transaction,
                request,
            } => {
                if let Some(record) = self.incoming.get(&transaction.id()).cloned() {
                    let envelope =
                        EventEnvelope::with_request(self.public_handle(record.handle_id), request);
                    self.emit(NuaEvent::IAck(envelope));
                }
            }
            NtaEvent::EndToEndAckReceived { request, leg } => {
                self.process_end_to_end_ack(request, leg).await;
            }
            NtaEvent::CancelReceived {
                transaction,
                request,
            } => {
                self.process_cancel_received(transaction, request).await;
            }
            NtaEvent::UnhandledResponse { response, .. } => {
                self.process_unhandled_response(response).await;
            }
            NtaEvent::MalformedMessage { .. }
            | NtaEvent::StatelessRequest { .. }
            | NtaEvent::ServerTransactionTerminated { .. }
            | NtaEvent::ClientTransactionTerminated { .. } => {}
        }
    }

    /// ACKs retransmitted 2xx INVITE responses. Once the client transaction
    /// is gone the transaction layer can no longer match them, but RFC 3261
    /// Section 13.2.2.4 requires the UAC core to acknowledge every 2xx it
    /// receives: the peer retransmits its final response until a matching
    /// ACK arrives, so dropping them here would tear down otherwise healthy
    /// calls whenever one ACK is lost in the network.
    async fn process_unhandled_response(&mut self, response: SipMessage) {
        let Some(status) = response.status_line().map(|line| line.status) else {
            return;
        };
        if !(200..300).contains(&status)
            || response.cseq().map(|cseq| &cseq.method) != Some(&SipMethod::Invite)
        {
            return;
        }
        let Some(call_id) = response.call_id().map(|id| id.id.clone()) else {
            return;
        };
        let plan = self.handles.iter().find_map(|(handle_id, handle)| {
            let dialog = handle.dialog.as_ref()?;
            if dialog.terminated || dialog.leg.id().call_id != call_id {
                return None;
            }
            let id = dialog.leg.id();
            let local_matches = response.from().and_then(|from| from.tag.clone()) == id.local_tag;
            let remote_matches = response.to().and_then(|to| to.tag.clone()) == id.remote_tag;
            if !local_matches || !remote_matches {
                return None;
            }
            // Only the INVITE this response answers may be acknowledged:
            // after a newer re-INVITE starts, the stored request carries a
            // newer CSeq and an ACK built from it would leave the retransmitted
            // success unacknowledged while polluting the dialog sequence
            // space. The response CSeq identifies its transaction exactly.
            let invite = handle
                .call
                .as_ref()?
                .outgoing_invite
                .as_ref()
                .map(|outgoing| outgoing.request())
                .filter(|invite| {
                    invite.cseq().map(|cseq| cseq.sequence)
                        == response.cseq().map(|cseq| cseq.sequence)
                });
            invite.map(|invite| (*handle_id, dialog.leg.clone(), invite))
        });
        let Some((handle_id, leg, invite)) = plan else {
            return;
        };
        if let Err(error) = self.agent.send_leg_ack(&leg, &invite, &response).await {
            tracing::debug!(%error, handle_id, "retransmitting end-to-end ACK failed");
        } else {
            tracing::debug!(handle_id, "acknowledged retransmitted INVITE 2xx response");
        }
    }

    fn handle_for_leg(&self, leg: &Leg) -> Option<u64> {
        self.handles.iter().find_map(|(id, handle)| {
            handle
                .dialog
                .as_ref()
                .filter(|dialog| dialog.leg.id() == leg.id())
                .map(|_| *id)
        })
    }

    fn handle_for_unmatched_notify(&self, request: &SipMessage) -> Option<u64> {
        let call_id = request.call_id()?.id.clone();
        let to_tag = request.to().and_then(|to| to.tag.clone());
        self.handles.iter().find_map(|(id, handle)| {
            let subscription = handle.subscription.as_ref()?;
            let outgoing = subscription.outgoing_subscribe.as_ref()?;
            let subscribe = outgoing.request();
            if subscribe.call_id().map(|id| &id.id) != Some(&call_id) {
                return None;
            }
            match (&to_tag, subscribe.from().and_then(|from| from.tag.as_ref())) {
                (Some(notify_tag), Some(local_tag)) if notify_tag == local_tag => Some(*id),
                (None, _) => Some(*id),
                _ => None,
            }
        })
    }

    fn store_incoming(
        &mut self,
        handle_id: u64,
        transaction: IncomingHandle,
        kind: IncomingKind,
    ) -> Arc<IncomingHandle> {
        let transaction = Arc::new(transaction);
        let id = transaction.id();
        self.incoming.insert(
            id,
            IncomingRecord {
                handle_id,
                transaction: transaction.clone(),
                kind,
            },
        );
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            handle.pending_server.retain(|existing| *existing != id);
            handle.pending_server.push(id);
        }
        transaction
    }

    fn forget_incoming(&mut self, handle_id: u64, transaction_id: u64) {
        self.incoming.remove(&transaction_id);
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            handle.pending_server.retain(|id| *id != transaction_id);
        }
        self.mark_reap_candidate(handle_id);
    }

    fn schedule_session_timer(&mut self, handle_id: u64, timer: crate::session::SessionTimerState) {
        let delay =
            std::time::Duration::from_millis((timer.interval.saturating_mul(1000) / 2).max(1));
        self.schedule_timer(
            delay,
            TimerMessage::SessionRefresh {
                handle_id,
                generation: timer.generation,
            },
        );
        self.schedule_timer(
            std::time::Duration::from_secs(timer.interval.max(1)),
            TimerMessage::SessionExpire {
                handle_id,
                generation: timer.generation,
            },
        );
    }

    fn install_session_timer(
        &mut self,
        handle_id: u64,
        interval: u64,
        refresher: crate::session::SessionRefresher,
    ) {
        let timer = self
            .handles
            .get_mut(&handle_id)
            .and_then(|handle| handle.call.as_mut())
            .map(|call| {
                call.set_session_timer(interval, refresher);
                call.session_timer
            });
        if let Some(Some(timer)) = timer {
            self.schedule_session_timer(handle_id, timer);
        }
    }

    fn schedule_notifier_expiration(&mut self, handle_id: u64) {
        let plan = self
            .handles
            .get_mut(&handle_id)
            .and_then(|handle| handle.notifier.as_mut())
            .map(|notifier| {
                notifier.generation = notifier.generation.wrapping_add(1);
                (
                    notifier.event.clone(),
                    u64::from(notifier.expires).max(1),
                    notifier.generation,
                )
            });
        if let Some((event, expires, generation)) = plan {
            self.schedule_timer(
                std::time::Duration::from_secs(expires),
                TimerMessage::SubscriptionServerExpire {
                    handle_id,
                    event,
                    generation,
                },
            );
        }
    }

    async fn process_incoming_request(&mut self, transaction: IncomingHandle, leg: Option<Leg>) {
        let method = transaction.method();
        let kind = IncomingKind::from_method(&method);
        let request = transaction.request();
        if let Some(leg) = &leg {
            if matches!(method, SipMethod::Invite | SipMethod::Update) {
                if let Some(contact) = request.contacts().first() {
                    leg.set_remote_target(contact);
                }
            }
        }
        let mut handle_id = leg.as_ref().and_then(|leg| self.handle_for_leg(leg));
        if handle_id.is_none() && method == SipMethod::Notify {
            handle_id = self.handle_for_unmatched_notify(&request);
        }
        if handle_id.is_none() {
            let remote = request
                .from()
                .map(|from| from.url.to_string())
                .unwrap_or_default();
            handle_id = Some(self.allocate_handle(remote).id());
        }
        let handle_id = handle_id.expect("incoming handle allocated");
        if !self.method_allowed(&method) {
            let transaction = self.store_incoming(handle_id, transaction, kind);
            if let Err(error) = transaction.reply(405, Some("Method Not Allowed")).await {
                tracing::debug!(%error, "failed to reject disallowed method");
            }
            return;
        }

        match method {
            SipMethod::Invite => {
                if leg.is_some() {
                    self.process_incoming_reinvite(handle_id, transaction).await;
                } else {
                    self.process_initial_invite(handle_id, transaction).await;
                }
            }
            SipMethod::Bye => self.process_incoming_bye(handle_id, transaction).await,
            SipMethod::Update => self.process_incoming_update(handle_id, transaction).await,
            SipMethod::Prack => {
                self.process_incoming_simple(handle_id, transaction, kind, 200, Some("OK"))
                    .await
            }
            SipMethod::Options => {
                self.process_incoming_simple(handle_id, transaction, kind, 200, Some("OK"))
                    .await
            }
            SipMethod::Message => {
                self.process_incoming_simple(handle_id, transaction, kind, 200, Some("OK"))
                    .await
            }
            SipMethod::Info => {
                self.process_incoming_simple(handle_id, transaction, kind, 200, Some("OK"))
                    .await
            }
            SipMethod::Register => self.process_incoming_register(handle_id, transaction).await,
            SipMethod::Subscribe => {
                self.process_incoming_subscribe(handle_id, transaction)
                    .await
            }
            SipMethod::Notify => self.process_incoming_notify(handle_id, transaction).await,
            SipMethod::Refer => self.process_incoming_refer(handle_id, transaction).await,
            SipMethod::Publish => self.process_incoming_publish(handle_id, transaction).await,
            _ => {
                let transaction = self.store_incoming(handle_id, transaction, kind);
                let envelope = EventEnvelope::with_request(
                    self.public_handle(handle_id),
                    transaction.request(),
                );
                self.emit(NuaEvent::IError(crate::event::ErrorEvent {
                    envelope,
                    error: format!("unsupported method {}", transaction.method().as_str()),
                }));
                if let Err(error) = transaction.reply(501, Some("Not Implemented")).await {
                    tracing::debug!(%error, "failed to reject extension method");
                }
            }
        }
    }

    fn method_allowed(&self, method: &SipMethod) -> bool {
        self.config
            .allow
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(method.as_str()))
    }

    async fn process_initial_invite(&mut self, handle_id: u64, transaction: IncomingHandle) {
        let request = transaction.request();
        let leg = match self.agent.leg_from_incoming(&transaction) {
            Ok(leg) => leg,
            Err(error) => {
                self.emit_error(
                    handle_id,
                    format!("cannot create INVITE dialog: {error}"),
                    false,
                );
                let _ = transaction.reply(500, Some("Server Internal Error")).await;
                return;
            }
        };
        let call = match crate::session::CallSession::new(&self.config, true) {
            Ok(call) => call,
            Err(error) => {
                self.emit_error(
                    handle_id,
                    format!("cannot create media session: {error}"),
                    true,
                );
                let _ = transaction.reply(500, Some("Server Internal Error")).await;
                return;
            }
        };
        let mut media_error = None;
        {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .expect("incoming handle exists");
            handle.dialog = Some(DialogState::new(leg, DialogUsage::Invite));
            handle.call = Some(call);
            if let Some(call) = &mut handle.call {
                call.peer_supports_update = crate::util::allows_update(&request);
            }
            if let Some(sdp) = body_as_sdp(&request) {
                if let Some(call) = &mut handle.call {
                    if let Err(error) = call.receive_remote_sdp(&sdp) {
                        media_error = Some(format!("invalid offer SDP: {error}"));
                    } else {
                        call.remote_offer_pending = true;
                    }
                }
            }
        }
        if let Some(error) = media_error {
            self.emit_error(handle_id, error, true);
        }
        let transaction = self.store_incoming(handle_id, transaction, IncomingKind::Invite);
        let envelope =
            EventEnvelope::with_request(self.public_handle(handle_id), transaction.request());
        self.emit(NuaEvent::IInvite(envelope));
        self.emit_state(handle_id, CallState::Received);

        if self.config.auto_alert {
            if let Err(error) = transaction.reply(180, Some("Ringing")).await {
                tracing::debug!(%error, "failed to send automatic 180");
            } else {
                self.emit_state(handle_id, CallState::Early);
            }
        }
        if self.config.auto_answer {
            if let Err(error) = self
                .command_respond(handle_id, 200, Some("OK"), RequestOptions::default())
                .await
            {
                self.emit_error(
                    handle_id,
                    format!("automatic answer failed: {error}"),
                    false,
                );
            }
        }
    }

    async fn process_incoming_reinvite(&mut self, handle_id: u64, transaction: IncomingHandle) {
        let request = transaction.request();
        let glare = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.call.as_ref())
            .is_some_and(|call| call.local_offer_outstanding);
        let transaction = self.store_incoming(handle_id, transaction, IncomingKind::Invite);
        let envelope = EventEnvelope::with_request(self.public_handle(handle_id), request.clone());
        self.emit(NuaEvent::IInvite(envelope));
        if glare {
            let transaction_id = transaction.id();
            if let Err(error) = transaction.reply(491, Some("Request Pending")).await {
                tracing::debug!(%error, "failed to send glare 491");
            }
            self.forget_incoming(handle_id, transaction_id);
            return;
        }
        let answer = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .expect("incoming handle exists");
            let Some(call) = &mut handle.call else {
                let _ = transaction
                    .reply(481, Some("Call/Transaction Does Not Exist"))
                    .await;
                return;
            };
            if let Some(sdp) = body_as_sdp(&request) {
                match call
                    .receive_remote_sdp(&sdp)
                    .and_then(|()| call.generate_answer(self.config.media_enable))
                {
                    Ok(answer) => answer,
                    Err(error) => {
                        let message = format!("re-INVITE offer failed: {error}");
                        self.emit_error(handle_id, message, true);
                        let _ = transaction.reply(488, Some("Not Acceptable Here")).await;
                        return;
                    }
                }
            } else {
                None
            }
        };
        let mut response =
            match build_response(&transaction, 200, Some("OK"), Some(&self.config.user_agent)) {
                Ok(response) => response,
                Err(error) => {
                    self.emit_error(
                        handle_id,
                        format!("cannot build re-INVITE response: {error}"),
                        false,
                    );
                    return;
                }
            };
        let call_uas = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.call.as_ref())
            .is_some_and(|call| call.uas);
        let negotiated_timer =
            apply_session_timer_response(&mut response, &request, &self.config, call_uas);
        if let Some(answer) = answer {
            if let Err(error) = set_payload(&mut response, "application/sdp", answer.into_bytes()) {
                self.emit_error(
                    handle_id,
                    format!("cannot encode SDP answer: {error}"),
                    true,
                );
                return;
            }
        }
        let transaction_id = transaction.id();
        if let Err(error) = transaction.reply_message(response).await {
            self.emit_error(
                handle_id,
                format!("cannot answer re-INVITE: {error}"),
                false,
            );
            self.forget_incoming(handle_id, transaction_id);
            return;
        }
        self.forget_incoming(handle_id, transaction_id);
        if let Some((interval, refresher)) = negotiated_timer {
            self.install_session_timer(handle_id, interval, refresher);
        }
        let established = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.call.as_ref())
            .is_some_and(|call| call.established);
        if !established {
            self.emit_state(handle_id, CallState::Completing);
        }
    }

    async fn process_incoming_update(&mut self, handle_id: u64, transaction: IncomingHandle) {
        let request = transaction.request();
        let glare = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.call.as_ref())
            .is_some_and(|call| call.local_offer_outstanding);
        let transaction = self.store_incoming(handle_id, transaction, IncomingKind::Update);
        let envelope = EventEnvelope::with_request(self.public_handle(handle_id), request.clone());
        self.emit(NuaEvent::IUpdate(envelope));
        if glare {
            let transaction_id = transaction.id();
            if let Err(error) = transaction.reply(491, Some("Request Pending")).await {
                tracing::debug!(%error, "failed to send UPDATE glare 491");
            }
            self.forget_incoming(handle_id, transaction_id);
            return;
        }
        let answer = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .expect("incoming handle exists");
            let Some(call) = &mut handle.call else {
                let _ = transaction
                    .reply(481, Some("Call/Transaction Does Not Exist"))
                    .await;
                return;
            };
            if let Some(sdp) = body_as_sdp(&request) {
                match call
                    .receive_remote_sdp(&sdp)
                    .and_then(|()| call.generate_answer(self.config.media_enable))
                {
                    Ok(answer) => answer,
                    Err(error) => {
                        let message = format!("UPDATE offer failed: {error}");
                        self.emit_error(handle_id, message, true);
                        let _ = transaction.reply(488, Some("Not Acceptable Here")).await;
                        return;
                    }
                }
            } else {
                None
            }
        };
        let mut response =
            match build_response(&transaction, 200, Some("OK"), Some(&self.config.user_agent)) {
                Ok(response) => response,
                Err(error) => {
                    self.emit_error(
                        handle_id,
                        format!("cannot build UPDATE response: {error}"),
                        false,
                    );
                    return;
                }
            };
        let call_uas = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.call.as_ref())
            .is_some_and(|call| call.uas);
        let negotiated_timer =
            apply_session_timer_response(&mut response, &request, &self.config, call_uas);
        if let Some(answer) = answer {
            if let Err(error) = set_payload(&mut response, "application/sdp", answer.into_bytes()) {
                self.emit_error(
                    handle_id,
                    format!("cannot encode UPDATE answer: {error}"),
                    true,
                );
                return;
            }
        }
        let transaction_id = transaction.id();
        if let Err(error) = transaction.reply_message(response).await {
            self.emit_error(handle_id, format!("cannot answer UPDATE: {error}"), false);
            return;
        }
        self.forget_incoming(handle_id, transaction_id);
        if let Some((interval, refresher)) = negotiated_timer {
            self.install_session_timer(handle_id, interval, refresher);
        }
    }

    async fn process_incoming_bye(&mut self, handle_id: u64, transaction: IncomingHandle) {
        let request = transaction.request();
        let transaction = self.store_incoming(handle_id, transaction, IncomingKind::Bye);
        let envelope = EventEnvelope::with_request(self.public_handle(handle_id), request);
        self.emit(NuaEvent::IBye(envelope));
        let transaction_id = transaction.id();
        if let Err(error) = transaction.reply(200, Some("OK")).await {
            self.emit_error(handle_id, format!("cannot answer BYE: {error}"), false);
        }
        self.forget_incoming(handle_id, transaction_id);
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            if let Some(call) = &mut handle.call {
                call.terminate_media();
            }
        }
        self.remove_dialog_usage(handle_id, DialogUsage::Invite);
        self.emit_state(handle_id, CallState::Terminated);
    }

    async fn process_incoming_simple(
        &mut self,
        handle_id: u64,
        transaction: IncomingHandle,
        kind: IncomingKind,
        status: u16,
        reason: Option<&str>,
    ) {
        let request = transaction.request();
        let event = match kind {
            IncomingKind::Options => NuaEvent::IOptions(EventEnvelope::with_request(
                self.public_handle(handle_id),
                request.clone(),
            )),
            IncomingKind::Message => NuaEvent::IMessage(EventEnvelope::with_request(
                self.public_handle(handle_id),
                request.clone(),
            )),
            IncomingKind::Info => NuaEvent::IInfo(EventEnvelope::with_request(
                self.public_handle(handle_id),
                request.clone(),
            )),
            IncomingKind::Prack => NuaEvent::IPrack(EventEnvelope::with_request(
                self.public_handle(handle_id),
                request.clone(),
            )),
            _ => return,
        };
        let transaction = self.store_incoming(handle_id, transaction, kind);
        self.emit(event);
        let response =
            match build_response(&transaction, status, reason, Some(&self.config.user_agent)) {
                Ok(response) => response,
                Err(error) => {
                    self.emit_error(handle_id, format!("cannot build response: {error}"), false);
                    return;
                }
            };
        let transaction_id = transaction.id();
        if let Err(error) = transaction.reply_message(response).await {
            tracing::debug!(%error, "automatic simple-method response failed");
        }
        if status >= 200 {
            self.forget_incoming(handle_id, transaction_id);
        }
    }

    async fn process_incoming_register(&mut self, handle_id: u64, transaction: IncomingHandle) {
        let request = transaction.request();
        let expires_zero = request.expires().is_some_and(|expires| expires.delta == 0)
            || request.contacts().iter().any(|contact| {
                contact
                    .expires
                    .as_deref()
                    .is_some_and(|expires| expires == b"0")
            });
        let transaction = self.store_incoming(handle_id, transaction, IncomingKind::Register);
        let envelope =
            EventEnvelope::with_request(self.public_handle(handle_id), transaction.request());
        if expires_zero {
            self.emit(NuaEvent::IUnregister(envelope));
        } else {
            self.emit(NuaEvent::IRegister(envelope));
        }
        // Upstream leaves registrar policy to the application. If REGISTER is
        // administratively enabled but the application does not respond, the
        // transaction remains available through `handle.respond`.
    }

    async fn process_incoming_subscribe(&mut self, handle_id: u64, transaction: IncomingHandle) {
        let request = transaction.request();
        let event = event_package(&request).unwrap_or_else(|| "unknown".to_owned());
        let requested_expires = request
            .expires()
            .map(|expires| u32::try_from(expires.delta).unwrap_or(u32::MAX))
            .unwrap_or(3600);
        let existing_notifier = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.notifier.as_ref())
            .is_some_and(|notifier| notifier.event.eq_ignore_ascii_case(&event));
        let teardown_pending = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.notifier.as_ref())
            .is_some_and(|notifier| notifier.teardown_pending);
        if existing_notifier && teardown_pending {
            // The subscription is already terminating; its final NOTIFY is
            // queued or on the wire. Renewing it would be answered here but
            // immediately destroyed by the pending teardown, so refuse the
            // renewal exactly as if the subscription were already gone.
            let _ = transaction
                .reply(481, Some("Subscription Does Not Exist"))
                .await;
            self.forget_incoming(handle_id, transaction.id());
            return;
        }
        if existing_notifier {
            let transaction = self.store_incoming(handle_id, transaction, IncomingKind::Subscribe);
            let envelope =
                EventEnvelope::with_request(self.public_handle(handle_id), transaction.request());
            self.emit(NuaEvent::ISubscribe(envelope));
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(notifier) = &mut handle.notifier {
                    notifier.expires = requested_expires;
                }
            }
            let transaction_id = transaction.id();
            if let Err(error) = transaction.reply(200, Some("OK")).await {
                self.emit_error(
                    handle_id,
                    format!("cannot answer SUBSCRIBE refresh: {error}"),
                    false,
                );
                self.forget_incoming(handle_id, transaction_id);
                return;
            }
            self.forget_incoming(handle_id, transaction_id);
            if requested_expires != 0 {
                self.schedule_notifier_expiration(handle_id);
            }
            if requested_expires == 0 {
                let body: Bytes = if event.eq_ignore_ascii_case("refer") {
                    b"SIP/2.0 200 OK\r\n".as_slice().into()
                } else {
                    br#"<?xml version="1.0"?><presence><tuple><status><basic>closed</basic></status></tuple></presence>"#
                        .as_slice()
                        .into()
                };
                let content_type = if event.eq_ignore_ascii_case("refer") {
                    "message/sipfrag"
                } else {
                    "application/pidf+xml"
                };
                let _ = self
                    .command_notify(
                        handle_id,
                        "terminated".to_owned(),
                        content_type.to_owned(),
                        body,
                    )
                    .await;
                self.finish_or_defer_notifier_teardown(handle_id);
            }
            return;
        }
        let leg = match server_dialog_leg(&transaction) {
            Ok(leg) => leg,
            Err(error) => {
                self.emit_error(
                    handle_id,
                    format!("cannot create subscription dialog: {error}"),
                    false,
                );
                let _ = transaction.reply(500, Some("Server Internal Error")).await;
                return;
            }
        };
        self.agent.insert_leg(leg.clone());
        {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .expect("incoming handle exists");
            if handle.dialog.is_none() {
                handle.dialog = Some(DialogState::new(leg, DialogUsage::Notify));
            } else if let Some(dialog) = &mut handle.dialog {
                dialog.add_usage(DialogUsage::Notify);
            }
            handle.notifier = Some(NotifierState {
                event: event.clone(),
                expires: requested_expires,
                state: SubState::Active,
                notify_count: 0,
                notify_in_flight: false,
                notify_queue: std::collections::VecDeque::new(),
                teardown_pending: false,
                generation: 0,
            });
        }
        let transaction = self.store_incoming(handle_id, transaction, IncomingKind::Subscribe);
        let envelope =
            EventEnvelope::with_request(self.public_handle(handle_id), transaction.request());
        self.emit(NuaEvent::ISubscribe(envelope));
        let transaction_id = transaction.id();
        if let Err(error) = transaction.reply(200, Some("OK")).await {
            self.emit_error(
                handle_id,
                format!("cannot accept SUBSCRIBE: {error}"),
                false,
            );
            self.forget_incoming(handle_id, transaction_id);
            return;
        }
        self.forget_incoming(handle_id, transaction_id);
        if requested_expires != 0 {
            self.schedule_notifier_expiration(handle_id);
        }
        if requested_expires == 0 {
            self.finish_notifier_teardown(handle_id);
            return;
        }
        // RFC 6665 requires an initial NOTIFY. The integrated notifier uses a
        // minimal but well-formed event document so loopback endpoints can
        // interoperate without application glue.
        let body: Bytes = if event.eq_ignore_ascii_case("refer") {
            b"SIP/2.0 100 Trying\r\n".as_slice().into()
        } else {
            br#"<?xml version="1.0"?><presence><tuple><status><basic>open</basic></status></tuple></presence>"#
                .as_slice()
                .into()
        };
        let content_type = if event.eq_ignore_ascii_case("refer") {
            "message/sipfrag"
        } else {
            "application/pidf+xml"
        };
        if let Err(error) = self
            .command_notify(
                handle_id,
                "active".to_owned(),
                content_type.to_owned(),
                body,
            )
            .await
        {
            tracing::debug!(%error, "initial NOTIFY failed");
        }
    }

    async fn process_incoming_notify(&mut self, handle_id: u64, transaction: IncomingHandle) {
        let request = transaction.request();
        let mut terminated_usage = None;
        if let Some((state, expires, _reason, _retry)) = parse_subscription_state(&request) {
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(subscription) = &mut handle.subscription {
                    subscription.state = state;
                    if let Some(expires) = expires {
                        subscription.granted_expires = Some(expires);
                    }
                    if state == SubState::Terminated {
                        subscription.refresh_generation =
                            subscription.refresh_generation.wrapping_add(1);
                        terminated_usage = Some(if subscription.implicit_refer {
                            DialogUsage::Refer
                        } else {
                            DialogUsage::Subscribe
                        });
                    }
                }
            }
        }
        if let Some(usage) = terminated_usage {
            self.remove_dialog_usage(handle_id, usage);
        }
        let transaction = self.store_incoming(handle_id, transaction, IncomingKind::Notify);
        let envelope =
            EventEnvelope::with_request(self.public_handle(handle_id), transaction.request());
        self.emit(NuaEvent::INotify(envelope));
        let transaction_id = transaction.id();
        if let Err(error) = transaction.reply(200, Some("OK")).await {
            tracing::debug!(%error, "failed to answer NOTIFY");
        }
        self.forget_incoming(handle_id, transaction_id);
    }

    async fn process_incoming_refer(&mut self, handle_id: u64, transaction: IncomingHandle) {
        if self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.dialog.as_ref())
            .is_none()
        {
            if let Ok(leg) = server_dialog_leg(&transaction) {
                self.agent.insert_leg(leg.clone());
                if let Some(handle) = self.handles.get_mut(&handle_id) {
                    handle.dialog = Some(DialogState::new(leg, DialogUsage::Refer));
                }
            }
        } else if let Some(handle) = self.handles.get_mut(&handle_id) {
            if let Some(dialog) = &mut handle.dialog {
                dialog.add_usage(DialogUsage::Refer);
            }
        }
        {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .expect("incoming handle exists");
            handle.notifier = Some(NotifierState {
                event: "refer".to_owned(),
                expires: 120,
                state: SubState::Active,
                notify_count: 0,
                notify_in_flight: false,
                notify_queue: std::collections::VecDeque::new(),
                teardown_pending: false,
                generation: 0,
            });
        }
        let transaction = self.store_incoming(handle_id, transaction, IncomingKind::Refer);
        let envelope =
            EventEnvelope::with_request(self.public_handle(handle_id), transaction.request());
        self.emit(NuaEvent::IRefer(envelope));
        let transaction_id = transaction.id();
        if let Err(error) = transaction.reply(202, Some("Accepted")).await {
            self.emit_error(handle_id, format!("cannot accept REFER: {error}"), false);
            self.forget_incoming(handle_id, transaction_id);
            return;
        }
        self.forget_incoming(handle_id, transaction_id);
        // The integrated behavior accepts the referral locally and reports a
        // final success through the implicit refer subscription. A real
        // application can replace the target logic while keeping the same
        // typed events.
        let _ = self
            .command_notify(
                handle_id,
                "active".to_owned(),
                "message/sipfrag".to_owned(),
                b"SIP/2.0 100 Trying\r\n".as_slice().into(),
            )
            .await;
        let _ = self
            .command_notify(
                handle_id,
                "terminated".to_owned(),
                "message/sipfrag".to_owned(),
                b"SIP/2.0 200 OK\r\n".as_slice().into(),
            )
            .await;
    }

    async fn process_incoming_publish(&mut self, handle_id: u64, transaction: IncomingHandle) {
        let request = transaction.request();
        let event = event_package(&request).unwrap_or_else(|| "unknown".to_owned());
        let publisher = request
            .from()
            .map(|from| from.url.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        let key = format!("{event}|{publisher}");
        let expires = request
            .expires()
            .map(|expires| u32::try_from(expires.delta).unwrap_or(u32::MAX))
            .unwrap_or(3600);
        let if_match = request_sip_if_match(&request);
        let existing = self.publications.get(&key);
        let mut status = 200;
        let mut reason = "OK";
        let etag = if let Some(if_match) = if_match {
            if existing.is_some_and(|state| state.etag == if_match) {
                if expires == 0 {
                    self.publications.remove(&key);
                    if_match
                } else {
                    let new_etag = crate::util::unique_token();
                    if let Some(state) = self.publications.get_mut(&key) {
                        state.etag = new_etag.clone();
                        state.body = request.body.clone();
                        state.expires = expires;
                    }
                    new_etag
                }
            } else {
                // RFC 3903 assigns SIP-ETag to 2xx responses only. Echoing
                // the live entity-tag in a 412 would hand the write token
                // for the publication to any sender; the correct client
                // recovery is an initial publication without SIP-If-Match.
                status = 412;
                reason = "Conditional Request Failed";
                String::new()
            }
        } else if existing.is_some() {
            status = 412;
            reason = "Conditional Request Failed";
            String::new()
        } else if expires == 0 {
            crate::util::unique_token()
        } else {
            let new_etag = crate::util::unique_token();
            self.publications.insert(
                key.clone(),
                PublicationServerState {
                    event,
                    etag: new_etag.clone(),
                    body: request.body.clone(),
                    expires,
                    publisher,
                },
            );
            new_etag
        };

        if status < 300 && expires != 0 {
            self.schedule_timer(
                std::time::Duration::from_secs(u64::from(expires).max(1)),
                TimerMessage::PublicationServerExpire {
                    key: key.clone(),
                    etag: etag.clone(),
                },
            );
        }
        let transaction = self.store_incoming(handle_id, transaction, IncomingKind::Publish);
        let envelope =
            EventEnvelope::with_request(self.public_handle(handle_id), transaction.request());
        self.emit(NuaEvent::IPublish(envelope));
        let mut response = match build_response(
            &transaction,
            status,
            Some(reason),
            Some(&self.config.user_agent),
        ) {
            Ok(response) => response,
            Err(error) => {
                self.emit_error(
                    handle_id,
                    format!("cannot build PUBLISH response: {error}"),
                    false,
                );
                return;
            }
        };
        if !etag.is_empty() {
            response.set_typed_header(
                "SIP-ETag",
                SipHeaderValue::SipETag(EntityTag(etag.into_bytes())),
            );
        }
        if status < 300 {
            response.set_typed_header(
                "Expires",
                SipHeaderValue::Expires(crate::util::expires_header(expires)),
            );
        }
        let transaction_id = transaction.id();
        if let Err(error) = transaction.reply_message(response).await {
            tracing::debug!(%error, "failed to answer PUBLISH");
        }
        self.forget_incoming(handle_id, transaction_id);
    }

    async fn process_end_to_end_ack(&mut self, request: SipMessage, leg: Leg) {
        let Some(handle_id) = self.handle_for_leg(&leg) else {
            return;
        };
        let envelope = EventEnvelope::with_request(self.public_handle(handle_id), request);
        self.emit(NuaEvent::IAck(envelope));
        let should_activate = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.call.as_ref())
            .is_some_and(|call| matches!(call.state, CallState::Completing | CallState::Completed));
        if should_activate {
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(call) = &mut handle.call {
                    call.activate_media();
                }
            }
            self.emit_state(handle_id, CallState::Ready);
        }
    }

    async fn process_cancel_received(&mut self, transaction: IncomingHandle, request: SipMessage) {
        let Some(record) = self.incoming.get(&transaction.id()).cloned() else {
            return;
        };
        let envelope = EventEnvelope::with_request(self.public_handle(record.handle_id), request);
        self.emit(NuaEvent::ICancel(envelope));
        if let Some(handle) = self.handles.get_mut(&record.handle_id) {
            if let Some(call) = &mut handle.call {
                call.process_reject();
            }
        }
        self.forget_incoming(record.handle_id, transaction.id());
        self.remove_dialog_usage(record.handle_id, DialogUsage::Invite);
        self.emit_state(record.handle_id, CallState::Terminated);
    }

    pub(crate) async fn command_respond(
        &mut self,
        handle_id: u64,
        status: u16,
        phrase: Option<&str>,
        options: RequestOptions,
    ) -> Result<()> {
        let incoming_id = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            handle.pending_server.last().copied().ok_or_else(|| {
                NuaError::InvalidOperation(
                    "no incoming request is waiting for a response".to_owned(),
                )
            })?
        };
        let record = self.incoming.get(&incoming_id).cloned().ok_or_else(|| {
            NuaError::InvalidOperation("incoming transaction no longer exists".to_owned())
        })?;
        let mut response = build_response(
            &record.transaction,
            status,
            phrase,
            Some(&self.config.user_agent),
        )?;
        apply_common_headers(
            &mut response,
            &self.config,
            &self.contact_uri_for_requests(),
            matches!(
                record.kind,
                IncomingKind::Invite | IncomingKind::Subscribe | IncomingKind::Refer
            ),
        )?;
        let call_uas = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.call.as_ref())
            .is_some_and(|call| call.uas);
        let negotiated_timer =
            if record.kind == IncomingKind::Invite && (200..300).contains(&status) {
                apply_session_timer_response(
                    &mut response,
                    &record.transaction.request(),
                    &self.config,
                    call_uas,
                )
            } else {
                None
            };

        if record.kind == IncomingKind::Register {
            let mut contacts: Vec<_> = record
                .transaction
                .request()
                .contacts()
                .into_iter()
                .cloned()
                .collect();
            if (200..300).contains(&status) {
                let aor = record
                    .transaction
                    .request()
                    .to()
                    .map(|to| to.url.to_string())
                    .unwrap_or_else(|| self.config.from_uri.clone());
                for contact in &mut contacts {
                    let has_outbound_flow = contact
                        .params
                        .iter()
                        .any(|param| param.starts_with(b"+sip.instance="))
                        && contact
                            .params
                            .iter()
                            .any(|param| param.starts_with(b"reg-id="));
                    if has_outbound_flow
                        && !contact
                            .params
                            .iter()
                            .any(|param| param.starts_with(b"pub-gruu="))
                    {
                        contact.params.push(MsgParam::from_slice(
                            format!("pub-gruu=\"{aor};gr\"").as_bytes(),
                        ));
                    }
                }
            }
            if !contacts.is_empty() {
                response.set_typed_header("Contact", SipHeaderValue::Contact(contacts));
            }
        }

        if record.kind == IncomingKind::Invite {
            let mut media_error = None;
            {
                let handle = self
                    .handles
                    .get_mut(&handle_id)
                    .ok_or(NuaError::HandleNotFound(handle_id))?;
                if let Some(call) = &mut handle.call {
                    if (180..300).contains(&status) && call.remote_offer_pending {
                        match call.generate_answer(self.config.media_enable) {
                            Ok(Some(answer)) => {
                                if let Err(error) = set_payload(
                                    &mut response,
                                    "application/sdp",
                                    answer.into_bytes(),
                                ) {
                                    media_error =
                                        Some(format!("cannot encode SDP answer: {error}"));
                                }
                            }
                            Ok(None) => {}
                            Err(error) => {
                                media_error = Some(format!("cannot generate SDP answer: {error}"))
                            }
                        }
                    }
                }
            }
            if let Some(error) = media_error {
                self.emit_error(handle_id, error, true);
            }
        }
        if let Some(expires) = options.expires {
            response.set_typed_header(
                "Expires",
                SipHeaderValue::Expires(crate::util::expires_header(expires)),
            );
            if record.kind == IncomingKind::Register {
                if let Some(sofia_sip::SipHeader {
                    value: SipHeaderValue::Contact(contacts),
                    ..
                }) = response.header_mut("Contact")
                {
                    for contact in contacts {
                        contact.expires =
                            Some(MsgParam::from_slice(expires.to_string().as_bytes()));
                        contact
                            .params
                            .retain(|param| !param.starts_with(b"expires="));
                        contact.params.push(MsgParam::from_slice(
                            format!("expires={expires}").as_bytes(),
                        ));
                    }
                }
            }
        }
        if let (Some(content_type), Some(body)) = (options.content_type, options.body) {
            set_payload(&mut response, &content_type, body)?;
        }
        apply_extra_headers(&mut response, &options.extra_headers);

        if options.reliable_provisional && (101..=199).contains(&status) {
            record
                .transaction
                .reply_reliable_message(response)
                .await
                .map_err(NuaError::Nta)?;
        } else {
            record
                .transaction
                .reply_message(response)
                .await
                .map_err(NuaError::Nta)?;
        }
        if status >= 200 {
            self.forget_incoming(handle_id, incoming_id);
        }
        if let Some((interval, refresher)) = negotiated_timer {
            self.install_session_timer(handle_id, interval, refresher);
        }

        if record.kind == IncomingKind::Invite {
            let established = self
                .handles
                .get(&handle_id)
                .and_then(|handle| handle.call.as_ref())
                .is_some_and(|call| call.established);
            if (200..300).contains(&status) {
                if !established {
                    self.emit_state(handle_id, CallState::Completing);
                }
            } else if status >= 300 {
                if let Some(handle) = self.handles.get_mut(&handle_id) {
                    if let Some(call) = &mut handle.call {
                        call.process_reject();
                    }
                }
                if !established {
                    // Rejecting a re-INVITE only rolls its offer back; the
                    // established dialog survives. A rejected initial INVITE
                    // ends the usage.
                    self.remove_dialog_usage(handle_id, DialogUsage::Invite);
                    self.emit_state(handle_id, CallState::Terminated);
                }
            } else if (101..=199).contains(&status) && !established {
                self.emit_state(handle_id, CallState::Early);
            }
        }
        Ok(())
    }

    pub(crate) async fn process_outgoing_response(
        &mut self,
        transaction_id: u64,
        response: SipMessage,
    ) {
        let Some(pending) = self.transactions.get(&transaction_id).cloned() else {
            return;
        };
        let status = response_status(&response);
        let final_response = status >= 200;
        if final_response {
            self.transactions.remove(&transaction_id);
        }
        let handle_id = pending.handle_id;
        if final_response {
            self.mark_reap_candidate(handle_id);
        }

        if matches!(status, 401 | 407) {
            self.process_authentication_challenge(
                handle_id,
                &pending.kind,
                &response,
                pending.request.clone(),
                pending.shutdown,
            );
        }

        let authentication_challenge = matches!(status, 401 | 407);
        let mut session_timer_retried = false;
        if status == 422 && matches!(pending.kind, PendingKind::Invite | PendingKind::Update) {
            match self
                .retry_session_timer_request(
                    handle_id,
                    pending.kind.clone(),
                    pending.request.clone(),
                    &response,
                )
                .await
            {
                Ok(retried) => session_timer_retried = retried,
                Err(error) => {
                    self.emit_error(
                        handle_id,
                        format!("422 session-timer retry failed: {error}"),
                        false,
                    );
                }
            }
        }
        match pending.kind {
            PendingKind::Invite if !authentication_challenge && !session_timer_retried => {
                self.process_invite_response(handle_id, &response).await;
            }
            PendingKind::Update if !authentication_challenge && !session_timer_retried => {
                self.process_update_response(handle_id, &response).await;
            }
            PendingKind::Bye if !authentication_challenge => {
                if final_response {
                    if let Some(handle) = self.handles.get_mut(&handle_id) {
                        if let Some(call) = &mut handle.call {
                            call.terminate_media();
                        }
                    }
                    self.remove_dialog_usage(handle_id, DialogUsage::Invite);
                    self.emit_state(handle_id, CallState::Terminated);
                }
            }
            PendingKind::Register | PendingKind::Unregister if !authentication_challenge => {
                self.process_register_response(
                    handle_id,
                    &pending.kind,
                    &pending.request,
                    &response,
                )
                .await;
            }
            PendingKind::Subscribe if !authentication_challenge => {
                self.process_subscribe_response(handle_id, transaction_id, &response)
                    .await;
            }
            PendingKind::Refer if !authentication_challenge => {
                self.process_refer_response(handle_id, &response).await;
            }
            PendingKind::Publish if !authentication_challenge => {
                self.process_publish_response(handle_id, &pending.request, &response)
                    .await;
            }
            _ => {}
        }

        if (200..300).contains(&status) {
            if let Some(handle) = self.handles.get(&handle_id) {
                if let Some(dialog) = &handle.dialog {
                    if let Some(contact) = response.contacts().first() {
                        dialog.refresh_remote_target(contact);
                    }
                }
            }
        }

        let envelope =
            EventEnvelope::with_response(self.public_handle(handle_id), response.clone());
        let event = match pending.kind {
            PendingKind::Invite => Some(NuaEvent::RInvite(envelope)),
            PendingKind::Bye => Some(NuaEvent::RBye(envelope)),
            PendingKind::Update => Some(NuaEvent::RUpdate(envelope)),
            PendingKind::Prack => Some(NuaEvent::RPrack(envelope)),
            PendingKind::Options => Some(NuaEvent::ROptions(envelope)),
            PendingKind::Message => Some(NuaEvent::RMessage(envelope)),
            PendingKind::Info => Some(NuaEvent::RInfo(envelope)),
            PendingKind::Register => Some(NuaEvent::RRegister(envelope)),
            PendingKind::Unregister => Some(NuaEvent::RUnregister(envelope)),
            PendingKind::Subscribe => Some(NuaEvent::RSubscribe(envelope)),
            PendingKind::Notify => Some(NuaEvent::RNotify(envelope)),
            PendingKind::Refer => Some(NuaEvent::RRefer(envelope)),
            PendingKind::Publish => Some(NuaEvent::RPublish(envelope)),
            PendingKind::Cancel | PendingKind::Other(_) => None,
        };
        if let Some(event) = event {
            self.emit(event);
        }
        if final_response && matches!(pending.kind, PendingKind::Notify) {
            self.drain_notify_queue(handle_id).await;
        }
        if final_response && pending.shutdown {
            self.shutdown_response_finished().await;
        }
    }

    fn process_authentication_challenge(
        &mut self,
        handle_id: u64,
        kind: &PendingKind,
        response: &SipMessage,
        request_retry: SipMessage,
        shutdown: bool,
    ) {
        let mut realms = Vec::new();
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            if let Err(error) = handle.auth.add_sip_challenges(response) {
                tracing::debug!(%error, "could not parse authentication challenge");
            }
            for header in &response.headers {
                let auth = match &header.value {
                    SipHeaderValue::WwwAuthenticate(auth)
                    | SipHeaderValue::ProxyAuthenticate(auth) => auth,
                    _ => continue,
                };
                for param in &auth.params {
                    let text = String::from_utf8_lossy(param);
                    if let Some(value) = text.strip_prefix("realm=") {
                        realms.push(value.trim_matches('"').to_owned());
                    }
                }
            }
            if matches!(kind, PendingKind::Register | PendingKind::Unregister) {
                handle.pending_authentication = Some(PendingAuthentication::Register {
                    unregister: matches!(kind, PendingKind::Unregister),
                });
            } else if !matches!(
                kind,
                PendingKind::Cancel | PendingKind::Prack | PendingKind::Notify
            ) {
                handle.pending_authentication = Some(PendingAuthentication::Request {
                    kind: kind.clone(),
                    request: request_retry,
                    shutdown,
                });
            }
        }
        let envelope =
            EventEnvelope::with_response(self.public_handle(handle_id), response.clone());
        self.emit(NuaEvent::IAuthenticate(AuthenticateEvent {
            envelope,
            realms,
            proxy: response_status(response) == 407,
        }));
    }

    async fn process_invite_response(&mut self, handle_id: u64, response: &SipMessage) {
        let status = response_status(response);
        if (101..=199).contains(&status) {
            let established = self
                .handles
                .get(&handle_id)
                .and_then(|handle| handle.call.as_ref())
                .is_some_and(|call| call.established);
            if !established {
                self.emit_state(handle_id, CallState::Proceeding);
            }
            let mut prack_plan = None;
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(call) = &mut handle.call {
                    if let Some(outgoing) = &call.outgoing_invite {
                        if let Ok(leg) = self.agent.leg_from_outgoing(outgoing, response) {
                            if handle.dialog.is_none() {
                                handle.dialog =
                                    Some(DialogState::new(leg.clone(), DialogUsage::Invite));
                            }
                            if has_feature_token(response, "Require", "100rel") {
                                prack_plan = Some((leg, outgoing.clone()));
                            }
                        }
                    }
                    if let Some(sdp) = body_as_sdp(response) {
                        if call.local_offer_outstanding {
                            match call
                                .receive_remote_sdp(&sdp)
                                .and_then(|()| call.process_answer())
                            {
                                Ok(()) => {}
                                Err(error) => {
                                    let message = format!("provisional SDP answer failed: {error}");
                                    self.emit_error(handle_id, message, true);
                                }
                            }
                        }
                    }
                }
            }
            if let Some((leg, original)) = prack_plan {
                match self.agent.send_prack(&leg, &original, response).await {
                    Ok(prack) => {
                        self.track_outgoing(handle_id, PendingKind::Prack, prack, false);
                        if !established {
                            self.emit_state(handle_id, CallState::Early);
                        }
                    }
                    Err(error) => {
                        self.emit_error(handle_id, format!("failed to send PRACK: {error}"), false);
                    }
                }
            } else if !established {
                self.emit_state(handle_id, CallState::Early);
            }
            return;
        }

        if (200..300).contains(&status) {
            let mut ack_plan = None;
            let mut media_error = None;
            let mut timer_plan = None;
            let mut replaced_leg = None;
            {
                let handle = self
                    .handles
                    .get_mut(&handle_id)
                    .expect("response handle exists");
                let invite = handle.call.as_ref().and_then(|call| {
                    call.outgoing_invite
                        .as_ref()
                        .map(|outgoing| outgoing.request())
                });
                if let (Some(call), Some(invite)) = (handle.call.as_mut(), invite.clone()) {
                    if let Some(outgoing) = call.outgoing_invite.clone() {
                        match self.agent.leg_from_outgoing(&outgoing, response) {
                            Ok(leg) => {
                                let same_dialog = handle
                                    .dialog
                                    .as_ref()
                                    .is_some_and(|dialog| dialog.leg.id() == leg.id());
                                if same_dialog {
                                    let dialog =
                                        handle.dialog.as_mut().expect("dialog checked above");
                                    if let Some(remote) = leg.remote() {
                                        dialog.leg.set_remote(remote);
                                    }
                                    dialog.add_usage(DialogUsage::Invite);
                                } else {
                                    // A reused handle starts every new initial INVITE with
                                    // a fresh Call-ID. Keeping the previous dialog would
                                    // send the ACK (and every in-dialog request) with the
                                    // dead dialog's identifiers.
                                    replaced_leg = handle
                                        .dialog
                                        .replace(DialogState::new(leg, DialogUsage::Invite))
                                        .map(|dialog| dialog.leg.id());
                                }
                            }
                            Err(error) => {
                                media_error = Some(format!("cannot establish dialog: {error}"));
                            }
                        }
                    }
                    if let Some(sdp) = body_as_sdp(response) {
                        if call.local_offer_outstanding {
                            if let Err(error) = call
                                .receive_remote_sdp(&sdp)
                                .and_then(|()| call.process_answer())
                            {
                                media_error = Some(format!("final SDP answer failed: {error}"));
                            }
                        }
                    }
                    if crate::util::allows_update(response) {
                        call.peer_supports_update = true;
                    }
                    if let Some((interval, refresher)) = session_expires(response) {
                        // We sent the INVITE, so the wire role is relative to
                        // this transaction with us as its UAC; convert it into
                        // the initial-INVITE orientation before storing.
                        let wire_uac = refresher
                            .as_deref()
                            .is_some_and(|value| value.eq_ignore_ascii_case("uac"));
                        let refresher = SessionRefresher::from_wire(wire_uac, true, call.uas);
                        call.set_session_timer(interval, refresher);
                        timer_plan = call.session_timer;
                    }
                    if !call.established {
                        call.state = CallState::Completing;
                    }
                    if self.config.auto_ack {
                        if let Some(dialog) = &handle.dialog {
                            ack_plan = Some((dialog.leg.clone(), invite, response.clone()));
                        }
                    } else {
                        call.pending_ack = Some((invite, response.clone()));
                    }
                }
            }
            if let Some(leg_id) = replaced_leg {
                self.agent.remove_leg(&leg_id);
            }
            if let Some(error) = media_error {
                self.emit_error(handle_id, error, true);
            }
            if let Some((leg, invite, response)) = ack_plan {
                match self.agent.send_leg_ack(&leg, &invite, &response).await {
                    Ok(()) => {
                        if let Some(handle) = self.handles.get_mut(&handle_id) {
                            if let Some(call) = &mut handle.call {
                                call.activate_media();
                            }
                        }
                        self.emit_state(handle_id, CallState::Ready);
                    }
                    Err(error) => {
                        self.emit_error(handle_id, format!("failed to send ACK: {error}"), false);
                    }
                }
            }
            if let Some(timer) = timer_plan {
                self.schedule_session_timer(handle_id, timer);
            }
            return;
        }

        if status >= 300 {
            // `established` is stable across the re-INVITE transaction, unlike
            // the transient call state: a rejected re-INVITE rolls the offer
            // back but leaves the live dialog untouched.
            let was_established = self
                .handles
                .get(&handle_id)
                .and_then(|handle| handle.call.as_ref())
                .is_some_and(|call| call.established);
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(call) = &mut handle.call {
                    call.process_reject();
                }
            }
            if !was_established {
                self.remove_dialog_usage(handle_id, DialogUsage::Invite);
                self.emit_state(handle_id, CallState::Terminated);
            }
        }
    }

    async fn process_refer_response(&mut self, handle_id: u64, response: &SipMessage) {
        let status = response_status(response);
        let was_established = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.subscription.as_ref())
            .is_some_and(|subscription| subscription.established);
        if !(200..300).contains(&status) {
            if status >= 300 && !was_established {
                if let Some(handle) = self.handles.get_mut(&handle_id) {
                    if let Some(subscription) = &mut handle.subscription {
                        subscription.state = SubState::Terminated;
                        subscription.refresh_generation =
                            subscription.refresh_generation.wrapping_add(1);
                    }
                }
                self.remove_dialog_usage(handle_id, DialogUsage::Refer);
            }
            return;
        }
        let mut dialog_error = None;
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            let outgoing = handle
                .subscription
                .as_ref()
                .and_then(|subscription| subscription.outgoing_subscribe.clone());
            if let Some(outgoing) = outgoing {
                if let Some(dialog) = &mut handle.dialog {
                    if let Some(remote) = response.to().cloned() {
                        dialog.leg.set_remote(remote);
                    }
                    let record_routes: Vec<_> =
                        response.record_routes().into_iter().cloned().collect();
                    let target = response
                        .contacts()
                        .first()
                        .map(|contact| (*contact.url).clone());
                    if !record_routes.is_empty() || target.is_some() {
                        dialog.leg.client_route(&record_routes, target);
                    }
                    dialog.add_usage(DialogUsage::Refer);
                } else {
                    match client_dialog_leg(&outgoing, response) {
                        Ok(leg) => {
                            self.agent.insert_leg(leg.clone());
                            handle.dialog = Some(DialogState::new(leg, DialogUsage::Refer));
                        }
                        Err(error) => {
                            dialog_error = Some(format!("cannot establish REFER dialog: {error}"))
                        }
                    }
                }
            }
            if let Some(subscription) = &mut handle.subscription {
                subscription.state = SubState::Pending;
                subscription.established = true;
            }
        }
        if let Some(error) = dialog_error {
            self.emit_error(handle_id, error, false);
        }
    }

    async fn process_update_response(&mut self, handle_id: u64, response: &SipMessage) {
        let status = response_status(response);
        let mut media_error = None;
        let mut negotiated_timer = None;
        if (200..300).contains(&status) {
            if let Some((interval, refresher)) = session_expires(response) {
                let wire_uac = refresher
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case("uac"));
                negotiated_timer = Some((interval, wire_uac));
            }
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(call) = &mut handle.call {
                    if let Some(sdp) = body_as_sdp(response) {
                        if let Err(error) = call
                            .receive_remote_sdp(&sdp)
                            .and_then(|()| call.process_answer())
                        {
                            media_error = Some(format!("UPDATE answer failed: {error}"));
                        }
                    }
                }
            }
        } else if status >= 300 {
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(call) = &mut handle.call {
                    call.process_reject();
                }
            }
        }
        if let Some((interval, wire_uac)) = negotiated_timer {
            let call_uas = self
                .handles
                .get(&handle_id)
                .and_then(|handle| handle.call.as_ref())
                .is_some_and(|call| call.uas);
            let refresher = SessionRefresher::from_wire(wire_uac, true, call_uas);
            self.install_session_timer(handle_id, interval, refresher);
        }
        if let Some(error) = media_error {
            self.emit_error(handle_id, error, true);
        }
    }

    async fn process_publish_response(
        &mut self,
        handle_id: u64,
        request: &SipMessage,
        response: &SipMessage,
    ) {
        let status = response_status(response);
        let mut refresh_plan = None;
        let mut restart_plan = None;
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            if let Some(publication) = &mut handle.publication {
                if (200..300).contains(&status) {
                    let removal = request.expires().is_some_and(|expires| expires.delta == 0);
                    let granted = response
                        .expires()
                        .and_then(|expires| u32::try_from(expires.delta).ok())
                        .unwrap_or(publication.expires);
                    if let Some(etag) = response_sip_etag(response) {
                        publication.etag = (!removal).then_some(etag);
                    }
                    publication.active = !removal && granted != 0;
                    publication.refresh_generation = publication.refresh_generation.wrapping_add(1);
                    if removal {
                        publication.restart_attempts = 0;
                        publication.etag = None;
                    } else if granted > 0 {
                        publication.restart_attempts = 0;
                        publication.expires = granted;
                        refresh_plan = Some((granted, publication.refresh_generation));
                    } else if publication.restart_attempts < 2 && !publication.body.is_empty() {
                        // RFC 3903 and upstream treat an immediately expiring
                        // grant as a request to publish again without an
                        // entity-tag precondition.
                        publication.restart_attempts =
                            publication.restart_attempts.saturating_add(1);
                        publication.etag = None;
                        restart_plan = Some((publication.event.clone(), publication.body.clone()));
                    }
                } else if status == 412 {
                    publication.active = false;
                    publication.refresh_generation = publication.refresh_generation.wrapping_add(1);
                    if publication.etag.is_some()
                        && publication.restart_attempts < 2
                        && !publication.body.is_empty()
                    {
                        // A conditional refresh failed because the server lost
                        // or rejected the entity tag. Restart as an initial
                        // publication, as upstream `nua_publish.c` does.
                        publication.restart_attempts =
                            publication.restart_attempts.saturating_add(1);
                        publication.etag = None;
                        restart_plan = Some((publication.event.clone(), publication.body.clone()));
                    } else {
                        publication.etag = None;
                    }
                }
            }
        }
        if let Some((expires, generation)) = refresh_plan {
            let delay_millis = (u64::from(expires).saturating_mul(1000) * 4 / 5).max(1);
            self.schedule_timer(
                std::time::Duration::from_millis(delay_millis),
                TimerMessage::PublicationRefresh {
                    handle_id,
                    generation,
                },
            );
        }
        if let Some((event, body)) = restart_plan {
            if let Err(error) = self.send_publish(handle_id, event, body, false).await {
                self.emit_error(
                    handle_id,
                    format!("publication restart failed: {error}"),
                    false,
                );
            }
        }
    }

    async fn process_register_response(
        &mut self,
        handle_id: u64,
        kind: &PendingKind,
        request: &SipMessage,
        response: &SipMessage,
    ) {
        let status = response_status(response);
        let unregister = matches!(kind, PendingKind::Unregister);
        if status == 423 && !unregister {
            let min_expires = response_min_expires(response);
            let mut retry = false;
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(registration) = &mut handle.registration {
                    if registration.interval_retries < 2 {
                        if let Some(min_expires) = min_expires {
                            registration.requested_expires =
                                registration.requested_expires.max(min_expires);
                            registration.interval_retries += 1;
                            retry = true;
                        }
                    }
                }
            }
            if retry {
                if let Err(error) = self.send_register(handle_id, false, false).await {
                    self.emit_error(handle_id, format!("423 retry failed: {error}"), false);
                }
            }
            return;
        }
        if !(200..300).contains(&status) {
            return;
        }
        let mut refresh_plan = None;
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            if let Some(registration) = &mut handle.registration {
                if self.config.outbound.natify && self.config.outbound.use_rport {
                    if let Some(contact_template) = self.config.contact_uri.as_deref() {
                        if let Some(observed) = crate::outbound::observed_public_contact(
                            request,
                            response,
                            contact_template,
                        ) {
                            registration.nat_detected = true;
                            registration.observed_contact_uri = Some(observed);
                        }
                    }
                }
                registration.pub_gruu = crate::outbound::response_pub_gruu(response);
                let granted = granted_register_expires(response, registration.requested_expires);
                registration.complete(unregister, Some(granted));
                if !unregister {
                    refresh_plan = Some((
                        registration.refresh_delay_secs(),
                        registration.refresh_generation,
                    ));
                }
            }
        }
        if let Some((delay, generation)) = refresh_plan {
            self.schedule_timer(
                std::time::Duration::from_secs(delay),
                TimerMessage::RegisterRefresh {
                    handle_id,
                    generation,
                },
            );
        }
    }

    async fn process_subscribe_response(
        &mut self,
        handle_id: u64,
        _transaction_id: u64,
        response: &SipMessage,
    ) {
        let status = response_status(response);
        let was_established = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.subscription.as_ref())
            .is_some_and(|subscription| subscription.established);
        if status >= 300 {
            if !was_established {
                if let Some(handle) = self.handles.get_mut(&handle_id) {
                    if let Some(subscription) = &mut handle.subscription {
                        subscription.state = SubState::Terminated;
                        subscription.refresh_generation =
                            subscription.refresh_generation.wrapping_add(1);
                    }
                }
                self.remove_dialog_usage(handle_id, DialogUsage::Subscribe);
            } else {
                self.emit_error(
                    handle_id,
                    format!("SUBSCRIBE refresh rejected with status {status}"),
                    false,
                );
            }
            return;
        }
        if !(101..300).contains(&status) {
            return;
        }

        let final_success = (200..300).contains(&status);
        let mut dialog_error = None;
        let mut refresh_plan = None;
        let mut remove_usage = false;
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            let outgoing = handle
                .subscription
                .as_ref()
                .and_then(|subscription| subscription.outgoing_subscribe.clone());
            if let Some(outgoing) = outgoing {
                if let Some(dialog) = &mut handle.dialog {
                    if let Some(remote) = response.to().cloned() {
                        dialog.leg.set_remote(remote);
                    }
                    let record_routes: Vec<_> =
                        response.record_routes().into_iter().cloned().collect();
                    let target = response
                        .contacts()
                        .first()
                        .map(|contact| (*contact.url).clone());
                    if !record_routes.is_empty() || target.is_some() {
                        dialog.leg.client_route(&record_routes, target);
                    }
                    dialog.add_usage(DialogUsage::Subscribe);
                } else {
                    match client_dialog_leg(&outgoing, response) {
                        Ok(leg) => {
                            self.agent.insert_leg(leg.clone());
                            handle.dialog = Some(DialogState::new(leg, DialogUsage::Subscribe));
                        }
                        Err(error) => {
                            dialog_error =
                                Some(format!("cannot establish subscription dialog: {error}"))
                        }
                    }
                }
            }
            if let Some(subscription) = &mut handle.subscription {
                if final_success {
                    subscription.established = true;
                    subscription.state = SubState::Pending;
                    let granted = response
                        .expires()
                        .and_then(|expires| u32::try_from(expires.delta).ok())
                        .unwrap_or(subscription.requested_expires);
                    subscription.granted_expires = Some(granted);
                    if granted == 0 {
                        subscription.state = SubState::Terminated;
                        subscription.refresh_generation =
                            subscription.refresh_generation.wrapping_add(1);
                        // An unsubscription is not fully complete until the
                        // notifier's terminated NOTIFY arrives. Keep the dialog
                        // usage alive for that NOTIFY; an initial expiry-zero
                        // subscription creates no persistent notifier and can be
                        // removed immediately.
                        remove_usage = !was_established;
                    } else if !subscription.implicit_refer {
                        refresh_plan = Some((granted, subscription.refresh_generation));
                    }
                }
            }
        }
        if remove_usage {
            self.remove_dialog_usage(handle_id, DialogUsage::Subscribe);
        }
        if let Some(error) = dialog_error {
            self.emit_error(handle_id, error, false);
        }
        if let Some((expires, generation)) = refresh_plan {
            self.schedule_timer(
                std::time::Duration::from_millis(
                    (u64::from(expires).saturating_mul(1000) / 2).max(1),
                ),
                TimerMessage::SubscriptionRefresh {
                    handle_id,
                    generation,
                },
            );
        }
    }

    pub(crate) async fn process_outgoing_terminated(&mut self, transaction_id: u64) {
        if let Some(pending) = self.transactions.remove(&transaction_id) {
            self.mark_reap_candidate(pending.handle_id);
            if matches!(pending.kind, PendingKind::Notify) {
                self.drain_notify_queue(pending.handle_id).await;
            }
            if matches!(pending.kind, PendingKind::Invite | PendingKind::Update) {
                let was_established = self
                    .handles
                    .get(&pending.handle_id)
                    .and_then(|handle| handle.call.as_ref())
                    .is_some_and(|call| call.state == crate::event::CallState::Ready);
                if let Some(handle) = self.handles.get_mut(&pending.handle_id) {
                    if let Some(call) = &mut handle.call {
                        call.process_reject();
                    }
                }
                if !was_established && matches!(pending.kind, PendingKind::Invite) {
                    self.remove_dialog_usage(pending.handle_id, DialogUsage::Invite);
                    self.emit_state(pending.handle_id, crate::event::CallState::Terminated);
                }
            }
            if pending.shutdown {
                self.shutdown_response_finished().await;
            } else if !self.shutdown_started {
                self.emit_error(
                    pending.handle_id,
                    format!(
                        "{} transaction terminated without a final response",
                        pending.kind.method_name()
                    ),
                    false,
                );
            }
        }
    }
}

impl PendingKind {
    fn method_name(&self) -> &'static str {
        match self {
            Self::Invite => "INVITE",
            Self::Cancel => "CANCEL",
            Self::Bye => "BYE",
            Self::Update => "UPDATE",
            Self::Prack => "PRACK",
            Self::Options => "OPTIONS",
            Self::Message => "MESSAGE",
            Self::Info => "INFO",
            Self::Register => "REGISTER",
            Self::Unregister => "UNREGISTER",
            Self::Subscribe => "SUBSCRIBE",
            Self::Notify => "NOTIFY",
            Self::Refer => "REFER",
            Self::Publish => "PUBLISH",
            Self::Other(_) => "extension",
        }
    }
}
