//! Client-side handle operations.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use sofia_iptsec::AuthCredentials;
use sofia_msg::MsgParam;
use sofia_nta::OutgoingHandle;
use sofia_sip::{
    CallId, EntityTag, MinSE, ReferTo, SessionExpires, SipHeaderValue, SipMessage, SipMethod,
};
use sofia_url::Url;
use tracing::debug;

use crate::dialog::{DialogState, DialogUsage};
use crate::error::{NuaError, Result};
use crate::event::CallState;
use crate::options::RequestOptions;
use crate::register::RegistrationState;
use crate::session::CallSession;
use crate::simple::{PublicationState, SubscriptionClientState};
use crate::ua::{Actor, PendingAuthentication, PendingKind, TimerMessage};
use crate::util::{
    apply_common_headers, apply_extra_headers, apply_session_timer_headers, contact_from_uri,
    cseq_header, event_header, expires_header, min_se_value, parse_addr, session_expires,
    set_payload, to_addr, token_list, validate_token,
};

impl Actor {
    pub(crate) fn initial_request(
        config: &crate::config::NuaConfig,
        method: SipMethod,
        target: &str,
        to_uri: &str,
        include_contact: bool,
        contact_uri: &str,
    ) -> Result<SipMessage> {
        let mut message = SipMessage::request_str(method.clone(), target)?;
        let mut from = parse_addr(&config.from_uri)?;
        if from.tag.is_none() {
            // The dialog identity of this request is registered before it is
            // sent (NTA matches incoming requests in its own tasks, ahead of
            // response processing here), so the local tag must be stable
            // from the start rather than assigned inside the transaction
            // layer.
            let tag = crate::util::unique_token().into_bytes();
            let mut param = MsgParam::from_slice(b"tag=");
            param.extend_from_slice(&tag);
            from.params.push(param);
            from.tag = Some(MsgParam::from_slice(&tag));
        }
        message.set_typed_header("From", SipHeaderValue::From(Box::new(from)));
        message.set_typed_header("To", SipHeaderValue::To(Box::new(to_addr(to_uri)?)));
        // The Call-ID belongs to the user agent, not the transaction layer:
        // dialog identity is registered before the request is sent, and the
        // peer may answer faster than the transaction completes locally.
        message.set_typed_header(
            "Call-ID",
            SipHeaderValue::CallId(CallId {
                id: crate::util::unique_token().as_bytes().into(),
            }),
        );
        // The same holds for the opening CSeq: the early dialog leg is seeded
        // from this message, and sequence continuity inside the resulting
        // dialog depends on the leg starting exactly here. RFC 3261 Section
        // 12.1.1 recommends a randomized initial value.
        let entropy = crate::util::unique_token().into_bytes();
        let sequence =
            u32::from_be_bytes([entropy[0], entropy[1], entropy[2], entropy[3]]) % 10000 + 1;
        message.set_typed_header(
            "CSeq",
            SipHeaderValue::CSeq(cseq_header(sequence, method.clone())),
        );
        apply_common_headers(&mut message, config, contact_uri, include_contact)?;
        Ok(message)
    }

    async fn send_request_tracked(
        &mut self,
        handle_id: u64,
        message: SipMessage,
        kind: PendingKind,
        shutdown: bool,
    ) -> Result<Arc<OutgoingHandle>> {
        let outgoing = self
            .agent
            .send_request(message)
            .await
            .map_err(NuaError::Nta)?;
        Ok(self.track_outgoing(handle_id, kind, outgoing, shutdown))
    }

    async fn build_dialog_request(
        &mut self,
        handle_id: u64,
        method: SipMethod,
    ) -> Result<SipMessage> {
        let handle = self
            .handles
            .get(&handle_id)
            .ok_or(NuaError::HandleNotFound(handle_id))?;
        let dialog = handle.dialog.as_ref().ok_or(NuaError::DialogNotFound)?;
        if dialog.terminated {
            return Err(NuaError::InvalidOperation(
                "dialog is terminated".to_owned(),
            ));
        }
        Ok(dialog.leg.build_request(method, self.agent.config())?)
    }

    pub(crate) async fn command_invite(
        &mut self,
        handle_id: u64,
        options: RequestOptions,
    ) -> Result<()> {
        enum InviteForm {
            Initial,
            ReInvite,
        }
        let contact_uri = self.contact_uri_for_requests();
        // RFC 3261 Section 14.1: while an INVITE transaction is in progress
        // the UAC must not start another one in the same dialog. Offer state
        // alone cannot express this because a provisional answer completes
        // the offer/answer exchange while the transaction is still ongoing;
        // overlapping re-INVITEs would overwrite the stored request and
        // misdirect the end-to-end ACK of the first final response.
        if self.transactions.values().any(|transaction| {
            transaction.handle_id == handle_id && matches!(transaction.kind, PendingKind::Invite)
        }) {
            return Err(NuaError::InvalidOperation(
                "an INVITE transaction is still in progress".to_owned(),
            ));
        }
        let (message, form) = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            if handle.call.is_none() {
                handle.call = Some(CallSession::new(&self.config, false)?);
            }
            let call = handle.call.as_mut().expect("call initialized above");
            if call.local_offer_outstanding {
                return Err(NuaError::InvalidOperation(
                    "a session offer is already outstanding".to_owned(),
                ));
            }
            if let Some(hold) = options.hold {
                call.set_hold(hold);
            }
            if let Some(sdp) = &options.sdp {
                call.soa.set_user_sdp(sdp.clone()).map_err(NuaError::Soa)?;
            }
            let form = match call.state {
                CallState::Init | CallState::Terminated => InviteForm::Initial,
                CallState::Ready => InviteForm::ReInvite,
                state => {
                    return Err(NuaError::InvalidOperation(format!(
                        "cannot send INVITE in state {state:?}"
                    )))
                }
            };
            let offer = call.generate_offer(self.config.media_enable)?;
            let mut message = match form {
                InviteForm::Initial => {
                    if handle.remote_uri.is_empty() {
                        return Err(NuaError::InvalidOperation(
                            "INVITE handle has no target URI".to_owned(),
                        ));
                    }
                    Self::initial_request(
                        &self.config,
                        SipMethod::Invite,
                        &handle.remote_uri,
                        &handle.remote_uri,
                        true,
                        &contact_uri,
                    )?
                }
                InviteForm::ReInvite => {
                    let dialog = handle.dialog.as_ref().ok_or(NuaError::DialogNotFound)?;
                    dialog
                        .leg
                        .build_request(SipMethod::Invite, self.agent.config())?
                }
            };
            apply_common_headers(&mut message, &self.config, &contact_uri, true)?;
            let renegotiation = if matches!(form, InviteForm::ReInvite) {
                call.session_timer.map(|timer| (timer, call.uas))
            } else {
                None
            };
            apply_session_timer_headers(&mut message, &self.config, renegotiation);
            if let Some(offer) = offer {
                set_payload(&mut message, "application/sdp", offer.into_bytes())?;
            }
            apply_extra_headers(&mut message, &options.extra_headers);
            (message, form)
        };

        let kind = match form {
            InviteForm::Initial => PendingKind::Invite,
            InviteForm::ReInvite => PendingKind::Invite,
        };
        let outgoing = self
            .send_request_tracked(handle_id, message, kind, false)
            .await?;
        let is_initial = matches!(form, InviteForm::Initial);
        {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            if let Some(call) = &mut handle.call {
                call.outgoing_invite = Some(outgoing);
            }
        }
        if is_initial {
            self.emit_state(handle_id, CallState::Calling);
        }
        Ok(())
    }

    pub(crate) async fn command_update(
        &mut self,
        handle_id: u64,
        options: RequestOptions,
    ) -> Result<()> {
        let message = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            let call = handle.call.as_mut().ok_or_else(|| {
                NuaError::InvalidOperation("UPDATE requires an INVITE session".to_owned())
            })?;
            if call.state != CallState::Ready {
                return Err(NuaError::InvalidOperation(
                    "UPDATE requires an established session".to_owned(),
                ));
            }
            if call.local_offer_outstanding {
                return Err(NuaError::InvalidOperation(
                    "a session offer is already outstanding".to_owned(),
                ));
            }
            if let Some(hold) = options.hold {
                call.set_hold(hold);
            }
            if let Some(sdp) = &options.sdp {
                call.soa.set_user_sdp(sdp.clone()).map_err(NuaError::Soa)?;
            }
            let offer = call.generate_offer(self.config.media_enable)?;
            let renegotiation = call.session_timer.map(|timer| (timer, call.uas));
            let dialog = handle.dialog.as_ref().ok_or(NuaError::DialogNotFound)?;
            let mut message = dialog
                .leg
                .build_request(SipMethod::Update, self.agent.config())?;
            apply_common_headers(
                &mut message,
                &self.config,
                &self.contact_uri_for_requests(),
                true,
            )?;
            apply_session_timer_headers(&mut message, &self.config, renegotiation);
            if let Some(offer) = offer {
                set_payload(&mut message, "application/sdp", offer.into_bytes())?;
            }
            apply_extra_headers(&mut message, &options.extra_headers);
            message
        };
        self.send_request_tracked(handle_id, message, PendingKind::Update, false)
            .await?;
        Ok(())
    }

    pub(crate) async fn command_ack(&mut self, handle_id: u64) -> Result<()> {
        let (leg, invite, response) = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            let call = handle.call.as_mut().ok_or_else(|| {
                NuaError::InvalidOperation("ACK requires an INVITE session".to_owned())
            })?;
            let (invite, response) = call.pending_ack.take().ok_or_else(|| {
                NuaError::InvalidOperation("no successful INVITE is awaiting ACK".to_owned())
            })?;
            let dialog = handle.dialog.as_ref().ok_or(NuaError::DialogNotFound)?;
            (dialog.leg.clone(), invite, response)
        };
        self.agent
            .send_leg_ack(&leg, &invite, &response)
            .await
            .map_err(NuaError::Nta)?;
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            if let Some(call) = &mut handle.call {
                call.activate_media();
            }
        }
        self.emit_state(handle_id, CallState::Ready);
        Ok(())
    }

    pub(crate) async fn command_cancel(&mut self, handle_id: u64) -> Result<()> {
        self.send_cancel(handle_id, false).await
    }

    pub(crate) async fn send_cancel(&mut self, handle_id: u64, shutdown: bool) -> Result<()> {
        let outgoing = {
            let handle = self
                .handles
                .get(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            handle
                .call
                .as_ref()
                .and_then(|call| call.outgoing_invite.clone())
                .ok_or_else(|| {
                    NuaError::InvalidOperation("no outgoing INVITE to cancel".to_owned())
                })?
        };
        let cancel = outgoing.cancel().await.map_err(NuaError::Nta)?;
        self.track_outgoing(handle_id, PendingKind::Cancel, cancel, shutdown);
        Ok(())
    }

    pub(crate) async fn command_bye(&mut self, handle_id: u64) -> Result<()> {
        self.send_bye(handle_id, false).await
    }

    pub(crate) async fn send_bye(&mut self, handle_id: u64, shutdown: bool) -> Result<()> {
        let has_ready_dialog = {
            let handle = self
                .handles
                .get(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            handle.dialog.is_some()
                && handle.call.as_ref().is_some_and(|call| {
                    matches!(
                        call.state,
                        CallState::Early
                            | CallState::Completed
                            | CallState::Ready
                            | CallState::Proceeding
                    )
                })
        };
        if !has_ready_dialog {
            return self.send_cancel(handle_id, shutdown).await;
        }
        let message = self.build_dialog_request(handle_id, SipMethod::Bye).await?;
        self.send_request_tracked(handle_id, message, PendingKind::Bye, shutdown)
            .await?;
        self.emit_state(handle_id, CallState::Terminating);
        Ok(())
    }

    fn build_register_message(&mut self, handle_id: u64, unregister: bool) -> Result<SipMessage> {
        let handle = self
            .handles
            .get_mut(&handle_id)
            .ok_or(NuaError::HandleNotFound(handle_id))?;
        let registration = handle
            .registration
            .as_mut()
            .ok_or_else(|| NuaError::InvalidOperation("no registration usage exists".to_owned()))?;
        let mut message = SipMessage::request_str(SipMethod::Register, &registration.registrar)?;
        message.set_typed_header(
            "From",
            SipHeaderValue::From(Box::new(parse_addr(&self.config.from_uri)?)),
        );
        message.set_typed_header(
            "To",
            SipHeaderValue::To(Box::new(parse_addr(&self.config.from_uri)?)),
        );
        let sequence = registration.allocate_cseq();
        message.set_typed_header(
            "CSeq",
            SipHeaderValue::CSeq(cseq_header(sequence, SipMethod::Register)),
        );
        if registration.call_id.is_none() {
            registration.call_id = Some(crate::util::unique_token().into_bytes());
        }
        message.set_typed_header(
            "Call-ID",
            SipHeaderValue::CallId(CallId {
                id: registration
                    .call_id
                    .clone()
                    .expect("call id initialized")
                    .into(),
            }),
        );
        let expires = if unregister {
            0
        } else {
            registration.requested_expires
        };
        message.set_typed_header("Expires", SipHeaderValue::Expires(expires_header(expires)));
        let contact_uri = registration
            .observed_contact_uri
            .as_deref()
            .or(self.config.contact_uri.as_deref())
            .unwrap_or_default()
            .to_owned();
        let mut contact = contact_from_uri(&contact_uri)?;
        crate::outbound::apply_outbound_contact_params(&mut contact, &self.config.outbound);
        if unregister {
            contact.params.push(MsgParam::from_slice(b"expires=0"));
            contact.expires = Some(MsgParam::from_slice(b"0"));
        }
        message.set_typed_header("Contact", SipHeaderValue::Contact(vec![contact]));
        if !self.config.supported.is_empty() {
            message.set_typed_header(
                "Supported",
                SipHeaderValue::Supported(token_list(&self.config.supported)),
            );
        }
        handle.auth.authenticate_sip(&mut message)?;
        Ok(message)
    }

    pub(crate) async fn send_register(
        &mut self,
        handle_id: u64,
        unregister: bool,
        shutdown: bool,
    ) -> Result<()> {
        let message = self.build_register_message(handle_id, unregister)?;
        let kind = if unregister {
            PendingKind::Unregister
        } else {
            PendingKind::Register
        };
        self.send_request_tracked(handle_id, message, kind, shutdown)
            .await?;
        if unregister {
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(registration) = &mut handle.registration {
                    registration.unregistering = true;
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn command_register(
        &mut self,
        handle_id: u64,
        options: RequestOptions,
        _unused: bool,
    ) -> Result<()> {
        let registrar = self
            .config
            .registrar
            .clone()
            .or_else(|| {
                self.handles.get(&handle_id).and_then(|handle| {
                    (!handle.remote_uri.is_empty()).then(|| handle.remote_uri.clone())
                })
            })
            .ok_or_else(|| NuaError::InvalidOperation("no registrar URI configured".to_owned()))?;
        Url::parse(&registrar)?;
        let expires = options.expires.unwrap_or(self.config.register_expires);
        {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            match &mut handle.registration {
                Some(registration) => {
                    registration.registrar = registrar;
                    registration.requested_expires = expires;
                    registration.interval_retries = 0;
                }
                None => {
                    handle.registration = Some(RegistrationState::new(registrar, expires));
                }
            }
        }
        self.send_register(handle_id, false, false).await
    }

    pub(crate) async fn command_unregister(&mut self, handle_id: u64) -> Result<()> {
        if self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.registration.as_ref())
            .is_none()
        {
            return Err(NuaError::InvalidOperation(
                "no registration exists to unregister".to_owned(),
            ));
        }
        self.send_register(handle_id, true, false).await
    }

    pub(crate) async fn command_authenticate(
        &mut self,
        handle_id: u64,
        credentials: AuthCredentials,
    ) -> Result<()> {
        let pending = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            handle.auth.add_credentials(credentials);
            handle.pending_authentication.take()
        }
        .ok_or(NuaError::NoPendingAuthentication)?;
        match pending {
            PendingAuthentication::Register { unregister } => {
                self.send_register(handle_id, unregister, false).await
            }
            PendingAuthentication::Request {
                kind,
                mut request,
                shutdown,
            } => {
                let authenticated = {
                    let handle = self
                        .handles
                        .get_mut(&handle_id)
                        .ok_or(NuaError::HandleNotFound(handle_id))?;
                    if let Some(cseq) = request.cseq().cloned() {
                        let sequence = if let Some(dialog) = &handle.dialog {
                            // In-dialog sequence numbers are owned by the leg.
                            // Allocate the retry sequence there so a later BYE,
                            // re-INVITE, or refresh cannot reuse the same number.
                            dialog
                                .leg
                                .build_request(cseq.method.clone(), self.agent.config())?
                                .cseq()
                                .map_or_else(
                                    || cseq.sequence.saturating_add(1),
                                    |allocated| allocated.sequence,
                                )
                        } else {
                            cseq.sequence.saturating_add(1)
                        };
                        request.set_typed_header(
                            "CSeq",
                            SipHeaderValue::CSeq(crate::util::cseq_header(sequence, cseq.method)),
                        );
                    }
                    // The stored request came from the completed transaction and
                    // therefore already carries its topmost Via. A retry is a new
                    // transaction and must receive a fresh branch rather than
                    // stacking another Via on the old one.
                    request.remove_headers("Via");
                    handle.auth.authenticate_sip(&mut request)?
                };
                if !authenticated {
                    return Err(NuaError::InvalidOperation(
                        "stored credentials do not match the authentication challenge".to_owned(),
                    ));
                }
                let outgoing = self
                    .send_request_tracked(handle_id, request, kind.clone(), shutdown)
                    .await?;
                if let Some(handle) = self.handles.get_mut(&handle_id) {
                    match kind {
                        PendingKind::Invite => {
                            if let Some(call) = &mut handle.call {
                                call.outgoing_invite = Some(outgoing);
                            }
                        }
                        PendingKind::Subscribe | PendingKind::Refer => {
                            if let Some(subscription) = &mut handle.subscription {
                                subscription.outgoing_subscribe = Some(outgoing);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(())
            }
        }
    }

    pub(crate) async fn command_options(
        &mut self,
        handle_id: u64,
        options: RequestOptions,
    ) -> Result<()> {
        let mut message = if self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.dialog.as_ref())
            .is_some()
        {
            self.build_dialog_request(handle_id, SipMethod::Options)
                .await?
        } else {
            let target = self
                .handles
                .get(&handle_id)
                .map(|handle| handle.remote_uri.clone())
                .unwrap_or_default();
            if target.is_empty() {
                return Err(NuaError::InvalidOperation(
                    "OPTIONS handle has no target URI".to_owned(),
                ));
            }
            Self::initial_request(
                &self.config,
                SipMethod::Options,
                &target,
                &target,
                true,
                &self.contact_uri_for_requests(),
            )?
        };
        if let (Some(content_type), Some(body)) = (options.content_type, options.body) {
            set_payload(&mut message, &content_type, body)?;
        }
        apply_extra_headers(&mut message, &options.extra_headers);
        self.send_request_tracked(handle_id, message, PendingKind::Options, false)
            .await?;
        Ok(())
    }

    pub(crate) async fn command_payload_method(
        &mut self,
        handle_id: u64,
        method: SipMethod,
        content_type: String,
        body: Bytes,
    ) -> Result<()> {
        let kind = match method {
            SipMethod::Message => PendingKind::Message,
            SipMethod::Info => PendingKind::Info,
            _ => PendingKind::Other(method.clone()),
        };
        let mut message = if self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.dialog.as_ref())
            .is_some()
        {
            self.build_dialog_request(handle_id, method.clone()).await?
        } else {
            let target = self
                .handles
                .get(&handle_id)
                .map(|handle| handle.remote_uri.clone())
                .unwrap_or_default();
            if target.is_empty() {
                return Err(NuaError::InvalidOperation(format!(
                    "{} handle has no target URI",
                    method.as_str()
                )));
            }
            Self::initial_request(
                &self.config,
                method,
                &target,
                &target,
                true,
                &self.contact_uri_for_requests(),
            )?
        };
        set_payload(&mut message, &content_type, body)?;
        self.send_request_tracked(handle_id, message, kind, false)
            .await?;
        Ok(())
    }

    /// Installs an early client dialog immediately after a dialog-creating
    /// SUBSCRIBE or REFER is sent. The remote tag is filled in when the 2xx is
    /// processed. This lets an initial NOTIFY that overtakes the response
    /// watcher still match the dialog instead of being rejected by NTA as an
    /// unknown tagged request.
    /// Registers the client side of a dialog-creating request before the
    /// request is sent. The transaction layer matches incoming requests in
    /// its own tasks, so a fast peer's first in-dialog request (the initial
    /// NOTIFY of a subscription, for example) can arrive before the response
    /// to the dialog-creating request is processed here; without the early
    /// leg it would be rejected statelessly as a request for an unknown
    /// dialog.
    fn install_early_client_dialog(
        &mut self,
        handle_id: u64,
        message: &SipMessage,
        usage: DialogUsage,
    ) -> Option<sofia_nta::Leg> {
        let (Some(local), Some(remote), Some(call_id)) = (
            message.from().cloned(),
            message.to().cloned(),
            message.call_id().cloned(),
        ) else {
            return None;
        };
        let should_install = self
            .handles
            .get(&handle_id)
            .is_some_and(|handle| handle.dialog.is_none());
        if !should_install {
            return None;
        }
        let leg = sofia_nta::Leg::new_dialog(local, remote, call_id.id);
        if let Some(cseq) = message.cseq() {
            leg.set_local_cseq(cseq.sequence);
        }
        self.agent.insert_leg(leg.clone());
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            handle.dialog = Some(DialogState::new(leg.clone(), usage));
        }
        Some(leg)
    }

    pub(crate) async fn command_subscribe(
        &mut self,
        handle_id: u64,
        event: String,
        expires: u32,
    ) -> Result<()> {
        self.send_subscribe(handle_id, event, expires, false).await
    }

    pub(crate) async fn send_subscribe(
        &mut self,
        handle_id: u64,
        event: String,
        expires: u32,
        shutdown: bool,
    ) -> Result<()> {
        validate_token(&event, "event package")?;
        let contact_uri = self.contact_uri_for_requests();
        let mut message = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            if handle.subscription.is_none() {
                handle.subscription =
                    Some(SubscriptionClientState::new(event.clone(), expires, false));
            }
            let subscription = handle
                .subscription
                .as_mut()
                .expect("subscription initialized");
            subscription.requested_expires = expires;
            subscription.refresh_generation = subscription.refresh_generation.wrapping_add(1);
            let use_dialog = subscription.established
                && !subscription.implicit_refer
                && handle
                    .dialog
                    .as_ref()
                    .is_some_and(|dialog| dialog.has_usage(crate::dialog::DialogUsage::Subscribe));
            if use_dialog {
                let dialog = handle.dialog.as_ref().ok_or(NuaError::DialogNotFound)?;
                let message = dialog
                    .leg
                    .build_request(SipMethod::Subscribe, self.agent.config())?;
                if let Some(cseq) = message.cseq() {
                    subscription.next_cseq = cseq.sequence.wrapping_add(1).max(1);
                }
                message
            } else {
                let target = handle.remote_uri.clone();
                if target.is_empty() {
                    return Err(NuaError::InvalidOperation(
                        "SUBSCRIBE handle has no target URI".to_owned(),
                    ));
                }
                let mut message = Self::initial_request(
                    &self.config,
                    SipMethod::Subscribe,
                    &target,
                    &target,
                    true,
                    &contact_uri,
                )?;
                let cseq = subscription.next_cseq.max(1);
                subscription.next_cseq = cseq.wrapping_add(1).max(1);
                message.set_typed_header(
                    "CSeq",
                    SipHeaderValue::CSeq(cseq_header(cseq, SipMethod::Subscribe)),
                );
                message
            }
        };
        message.set_typed_header(
            "Event",
            SipHeaderValue::Event(Box::new(event_header(&event))),
        );
        message.set_typed_header("Expires", SipHeaderValue::Expires(expires_header(expires)));
        let accept = if event.eq_ignore_ascii_case("refer") {
            "message/sipfrag"
        } else {
            "application/pidf+xml"
        };
        apply_extra_headers(&mut message, &[format!("Accept: {accept}")]);
        let early_leg =
            self.install_early_client_dialog(handle_id, &message, DialogUsage::Subscribe);
        let outgoing = match self
            .send_request_tracked(handle_id, message, PendingKind::Subscribe, shutdown)
            .await
        {
            Ok(outgoing) => outgoing,
            Err(error) => {
                if let Some(leg) = early_leg {
                    self.agent.remove_leg(&leg.id());
                    if let Some(handle) = self.handles.get_mut(&handle_id) {
                        handle.dialog = None;
                    }
                }
                return Err(error);
            }
        };
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            if let Some(subscription) = &mut handle.subscription {
                subscription.outgoing_subscribe = Some(outgoing);
            }
        }
        Ok(())
    }

    pub(crate) async fn command_notify(
        &mut self,
        handle_id: u64,
        state: String,
        content_type: String,
        body: Bytes,
    ) -> Result<()> {
        self.send_notify(handle_id, state, content_type, body, false)
            .await
    }

    pub(crate) async fn send_notify(
        &mut self,
        handle_id: u64,
        state: String,
        content_type: String,
        body: Bytes,
        shutdown: bool,
    ) -> Result<()> {
        let mut queued_shutdown_refund = 0usize;
        let unqueued = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            let in_flight = handle
                .notifier
                .as_ref()
                .is_some_and(|notifier| notifier.notify_in_flight);
            if in_flight {
                // RFC 6665 leaves notification pacing to local policy.
                // Concurrent client transactions transmit in arbitrary
                // order, so a second NOTIFY can overtake the first on the
                // wire and then be legitimately rejected as a stale CSeq;
                // queueing preserves both ordering and state. Only the
                // latest state matters, so a terminating notification
                // supersedes anything still waiting.
                let notifier = handle.notifier.as_mut().expect("checked above");
                let (substate, _) = sofia_nea::SubState::parse_token(&state);
                if matches!(substate, sofia_nea::SubState::Terminated) {
                    for entry in notifier.notify_queue.drain(..) {
                        if entry.3 {
                            queued_shutdown_refund += 1;
                        }
                    }
                }
                notifier
                    .notify_queue
                    .push_back((state, content_type, body, shutdown));
                None
            } else {
                Some((state, content_type, body))
            }
        };
        let Some((state, content_type, body)) = unqueued else {
            // A queued shutdown notification is shutdown work exactly like an
            // in-flight one; the hold moves to the real transaction when the
            // queue drains.
            if shutdown {
                self.shutdown_pending = self.shutdown_pending.saturating_add(1);
            }
            self.shutdown_pending = self.shutdown_pending.saturating_sub(queued_shutdown_refund);
            return Ok(());
        };
        let (mut message, event) = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            let notifier = handle.notifier.as_mut().ok_or_else(|| {
                NuaError::InvalidOperation("no server-side subscription exists".to_owned())
            })?;
            let dialog = handle.dialog.as_ref().ok_or(NuaError::DialogNotFound)?;
            let mut message = dialog
                .leg
                .build_request(SipMethod::Notify, self.agent.config())?;
            let expires = notifier.expires;
            let (substate, extension) = sofia_nea::SubState::parse_token(&state);
            let semantic = sofia_nea::SubscriptionState {
                state: substate,
                extension,
                expires: Some(if matches!(substate, sofia_nea::SubState::Terminated) {
                    0
                } else {
                    expires
                }),
                ..sofia_nea::SubscriptionState::default()
            };
            let wire = semantic.to_sip().map_err(|error| {
                NuaError::InvalidOperation(format!("invalid Subscription-State {state:?}: {error}"))
            })?;
            message.set_typed_header(
                "Subscription-State",
                SipHeaderValue::SubscriptionState(Box::new(wire)),
            );
            notifier.notify_count = notifier.notify_count.wrapping_add(1);
            (message, notifier.event.clone())
        };
        message.set_typed_header(
            "Event",
            SipHeaderValue::Event(Box::new(event_header(&event))),
        );
        set_payload(&mut message, &content_type, body)?;
        let result = self
            .send_request_tracked(handle_id, message, PendingKind::Notify, shutdown)
            .await;
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            if let Some(notifier) = handle.notifier.as_mut() {
                notifier.notify_in_flight = result.is_ok();
            }
        }
        result?;
        Ok(())
    }

    /// Drops notifier state and its dialog usage once the terminating
    /// NOTIFY is on the wire. The transaction itself is independent of the
    /// state, so teardown does not wait for its response.
    pub(crate) fn finish_notifier_teardown(&mut self, handle_id: u64) {
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            handle.notifier = None;
        }
        self.remove_dialog_usage(handle_id, crate::dialog::DialogUsage::Notify);
    }

    /// Tears down a terminating subscription, deferring destruction while
    /// the terminating notification is still queued behind an in-flight
    /// NOTIFY; the drain completes the teardown once it transmits.
    pub(crate) fn finish_or_defer_notifier_teardown(&mut self, handle_id: u64) {
        let queued_termination = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.notifier.as_ref())
            .is_some_and(|notifier| {
                notifier.notify_queue.iter().any(|(state, ..)| {
                    let (substate, _) = sofia_nea::SubState::parse_token(state);
                    matches!(substate, sofia_nea::SubState::Terminated)
                })
            });
        if queued_termination {
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(notifier) = handle.notifier.as_mut() {
                    notifier.teardown_pending = true;
                }
            }
        } else {
            self.finish_notifier_teardown(handle_id);
        }
    }

    /// Clears the in-flight marker of a finished NOTIFY transaction and
    /// sends the oldest queued notification, if any.
    pub(crate) async fn drain_notify_queue(&mut self, handle_id: u64) {
        loop {
            let next = {
                let Some(handle) = self.handles.get_mut(&handle_id) else {
                    return;
                };
                let Some(notifier) = handle.notifier.as_mut() else {
                    return;
                };
                notifier.notify_in_flight = false;
                notifier.notify_queue.pop_front()
            };
            let Some((state, content_type, body, shutdown)) = next else {
                let teardown = self
                    .handles
                    .get(&handle_id)
                    .and_then(|handle| handle.notifier.as_ref())
                    .is_some_and(|notifier| notifier.teardown_pending);
                if teardown {
                    self.finish_notifier_teardown(handle_id);
                }
                return;
            };
            if shutdown {
                // The shutdown hold was placed when the notification was
                // queued; the transaction started below carries its own.
                self.shutdown_pending = self.shutdown_pending.saturating_sub(1);
            }
            match self
                .send_notify(handle_id, state, content_type, body, shutdown)
                .await
            {
                Ok(()) => {
                    let teardown = self
                        .handles
                        .get(&handle_id)
                        .and_then(|handle| handle.notifier.as_ref())
                        .is_some_and(|notifier| {
                            notifier.teardown_pending && notifier.notify_queue.is_empty()
                        });
                    if teardown {
                        self.finish_notifier_teardown(handle_id);
                    }
                    return;
                }
                Err(error) => {
                    tracing::debug!(%error, handle_id, "queued NOTIFY failed");
                }
            }
        }
    }

    pub(crate) async fn command_refer(&mut self, handle_id: u64, refer_to: String) -> Result<()> {
        let mut message = if self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.dialog.as_ref())
            .is_some()
        {
            self.build_dialog_request(handle_id, SipMethod::Refer)
                .await?
        } else {
            let target = self
                .handles
                .get(&handle_id)
                .map(|handle| handle.remote_uri.clone())
                .unwrap_or_default();
            if target.is_empty() {
                return Err(NuaError::InvalidOperation(
                    "REFER handle has no target URI".to_owned(),
                ));
            }
            Self::initial_request(
                &self.config,
                SipMethod::Refer,
                &target,
                &target,
                true,
                &self.contact_uri_for_requests(),
            )?
        };
        let url = Url::parse(&refer_to)?;
        message.set_typed_header(
            "Refer-To",
            SipHeaderValue::ReferTo(Box::new(ReferTo {
                display: None,
                url,
                params: Vec::new(),
            })),
        );
        {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            handle.subscription = Some(SubscriptionClientState::new("refer".to_owned(), 0, true));
        }
        let early_leg = self.install_early_client_dialog(handle_id, &message, DialogUsage::Refer);
        let outgoing = match self
            .send_request_tracked(handle_id, message, PendingKind::Refer, false)
            .await
        {
            Ok(outgoing) => outgoing,
            Err(error) => {
                if let Some(leg) = early_leg {
                    self.agent.remove_leg(&leg.id());
                    if let Some(handle) = self.handles.get_mut(&handle_id) {
                        handle.dialog = None;
                    }
                }
                return Err(error);
            }
        };
        if let Some(handle) = self.handles.get_mut(&handle_id) {
            if let Some(subscription) = &mut handle.subscription {
                subscription.outgoing_subscribe = Some(outgoing);
            }
        }
        Ok(())
    }

    pub(crate) async fn command_publish(
        &mut self,
        handle_id: u64,
        event: String,
        body: Bytes,
    ) -> Result<()> {
        self.send_publish(handle_id, event, body, false).await
    }

    pub(crate) async fn send_publish(
        &mut self,
        handle_id: u64,
        event: String,
        body: Bytes,
        shutdown: bool,
    ) -> Result<()> {
        validate_token(&event, "event package")?;
        let target = self
            .handles
            .get(&handle_id)
            .map(|handle| handle.remote_uri.clone())
            .unwrap_or_default();
        if target.is_empty() {
            return Err(NuaError::InvalidOperation(
                "PUBLISH handle has no target URI".to_owned(),
            ));
        }
        let (etag, expires) = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            if handle
                .publication
                .as_ref()
                .is_none_or(|state| state.event != event)
            {
                handle.publication = Some(PublicationState {
                    event: event.clone(),
                    etag: None,
                    expires: self.config.register_expires,
                    active: false,
                    body: Bytes::new(),
                    refresh_generation: 0,
                    restart_attempts: 0,
                });
            }
            let publication = handle
                .publication
                .as_mut()
                .expect("publication initialized");
            let removal = body.is_empty() && publication.etag.is_some();
            if !body.is_empty() {
                publication.body = body.clone();
            }
            if removal {
                publication.refresh_generation = publication.refresh_generation.wrapping_add(1);
            }
            let expires = if removal { 0 } else { publication.expires };
            (publication.etag.clone(), expires)
        };
        let mut message = Self::initial_request(
            &self.config,
            SipMethod::Publish,
            &target,
            &target,
            true,
            &self.contact_uri_for_requests(),
        )?;
        message.set_typed_header(
            "Event",
            SipHeaderValue::Event(Box::new(event_header(&event))),
        );
        message.set_typed_header("Expires", SipHeaderValue::Expires(expires_header(expires)));
        if let Some(etag) = etag {
            message.set_typed_header(
                "SIP-If-Match",
                SipHeaderValue::SipIfMatch(EntityTag(etag.into_bytes())),
            );
        }
        if !body.is_empty() {
            set_payload(&mut message, "application/pidf+xml", body)?;
        }
        self.send_request_tracked(handle_id, message, PendingKind::Publish, shutdown)
            .await?;
        Ok(())
    }

    /// Retries an INVITE or UPDATE after RFC 4028's 422 Interval Too Brief.
    /// Returns false when the response is not a usable 422 retry instruction
    /// or the bounded retry count has already been exhausted.
    pub(crate) async fn retry_session_timer_request(
        &mut self,
        handle_id: u64,
        kind: PendingKind,
        mut request: SipMessage,
        min_se_response: &SipMessage,
    ) -> Result<bool> {
        let Some(required) = min_se_value(min_se_response) else {
            return Ok(false);
        };
        let (current, refresher) = session_expires(&request).unwrap_or((0, None));
        if current >= required {
            return Ok(false);
        }
        let retries = {
            let handle = self
                .handles
                .get(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            handle
                .call
                .as_ref()
                .map_or(0, |call| call.session_timer_retries)
        };
        if retries >= 2 {
            return Ok(false);
        }

        let sequence = {
            let handle = self
                .handles
                .get_mut(&handle_id)
                .ok_or(NuaError::HandleNotFound(handle_id))?;
            if let Some(call) = &mut handle.call {
                call.session_timer_retries = call.session_timer_retries.saturating_add(1);
            }
            if let Some(cseq) = request.cseq().cloned() {
                if let Some(dialog) = &handle.dialog {
                    dialog
                        .leg
                        .build_request(cseq.method.clone(), self.agent.config())?
                        .cseq()
                        .map_or_else(
                            || cseq.sequence.saturating_add(1),
                            |allocated| allocated.sequence,
                        )
                } else {
                    cseq.sequence.saturating_add(1)
                }
            } else {
                1
            }
        };
        if let Some(cseq) = request.cseq().cloned() {
            request.set_typed_header(
                "CSeq",
                SipHeaderValue::CSeq(cseq_header(sequence, cseq.method)),
            );
        }
        request.remove_headers("Via");
        let refresher = refresher.unwrap_or_else(|| "uac".to_owned());
        request.set_typed_header(
            "Session-Expires",
            SipHeaderValue::SessionExpires(SessionExpires {
                delta: required,
                params: vec![MsgParam::from_slice(
                    format!("refresher={refresher}").as_bytes(),
                )],
                refresher: Some(refresher.as_bytes().into()),
            }),
        );
        request.set_typed_header(
            "Min-SE",
            SipHeaderValue::MinSE(MinSE {
                delta: required,
                params: Vec::new(),
            }),
        );
        let outgoing = self
            .send_request_tracked(handle_id, request, kind.clone(), false)
            .await?;
        if kind == PendingKind::Invite {
            if let Some(handle) = self.handles.get_mut(&handle_id) {
                if let Some(call) = &mut handle.call {
                    call.outgoing_invite = Some(outgoing);
                }
            }
        }
        Ok(true)
    }

    pub(crate) async fn begin_shutdown(&mut self) -> Result<()> {
        if self.shutdown_started {
            return Ok(());
        }
        self.shutdown_started = true;
        let shutdown_handle = self.allocate_handle(String::new());
        self.emit(crate::event::NuaEvent::IShutdown(
            crate::event::EventEnvelope::new(shutdown_handle),
        ));
        let handle_ids: Vec<u64> = self.handles.keys().copied().collect();
        for handle_id in handle_ids {
            let needs_unregister = self
                .handles
                .get(&handle_id)
                .and_then(|handle| handle.registration.as_ref())
                .is_some_and(|registration| registration.active || registration.unregistering);
            if needs_unregister {
                if let Err(error) = self.send_register(handle_id, true, true).await {
                    debug!(%error, handle_id, "shutdown unregistration could not be sent");
                }
            }
            let subscription_plan = self
                .handles
                .get(&handle_id)
                .and_then(|handle| handle.subscription.as_ref())
                .and_then(|subscription| {
                    (subscription.established
                        && !subscription.implicit_refer
                        && subscription.state != sofia_nea::SubState::Terminated)
                        .then(|| subscription.event.clone())
                });
            if let Some(event) = subscription_plan {
                if let Err(error) = self.send_subscribe(handle_id, event, 0, true).await {
                    debug!(%error, handle_id, "shutdown unsubscription could not be sent");
                }
            }
            let publication_event = self
                .handles
                .get(&handle_id)
                .and_then(|handle| handle.publication.as_ref())
                .and_then(|publication| {
                    (publication.active && publication.etag.is_some())
                        .then(|| publication.event.clone())
                });
            if let Some(event) = publication_event {
                if let Err(error) = self
                    .send_publish(handle_id, event, Bytes::new(), true)
                    .await
                {
                    debug!(%error, handle_id, "shutdown publication removal could not be sent");
                }
            }
            let notifier_plan = self
                .handles
                .get(&handle_id)
                .and_then(|handle| handle.notifier.as_ref())
                .map(|notifier| notifier.event.clone());
            if let Some(event) = notifier_plan {
                let (content_type, body): (&str, Bytes) = if event.eq_ignore_ascii_case("refer") {
                    (
                        "message/sipfrag",
                        b"SIP/2.0 200 OK
"
                        .as_slice()
                        .into(),
                    )
                } else {
                    (
                        "application/pidf+xml",
                        br#"<?xml version="1.0"?><presence><tuple><status><basic>closed</basic></status></tuple></presence>"#
                            .as_slice()
                            .into(),
                    )
                };
                if let Err(error) = self
                    .send_notify(
                        handle_id,
                        "terminated".to_owned(),
                        content_type.to_owned(),
                        body,
                        true,
                    )
                    .await
                {
                    debug!(%error, handle_id, "shutdown terminated NOTIFY could not be sent");
                }
            }
            let call_state = self
                .handles
                .get(&handle_id)
                .and_then(|handle| handle.call.as_ref())
                .map(|call| call.state);
            match call_state {
                Some(CallState::Calling | CallState::Proceeding) => {
                    if let Err(error) = self.send_cancel(handle_id, true).await {
                        debug!(%error, handle_id, "shutdown CANCEL could not be sent");
                    }
                }
                Some(CallState::Early | CallState::Completed | CallState::Ready) => {
                    if let Err(error) = self.send_bye(handle_id, true).await {
                        debug!(%error, handle_id, "shutdown BYE could not be sent");
                    }
                }
                _ => {}
            }
        }
        self.schedule_timer(Duration::from_millis(900), TimerMessage::ShutdownFinalize);
        if self.shutdown_pending == 0 {
            self.schedule_timer(Duration::from_millis(60), TimerMessage::ShutdownFinalize);
        }
        Ok(())
    }

    pub(crate) async fn process_notifier_expiration(
        &mut self,
        handle_id: u64,
        event: &str,
        generation: u64,
    ) {
        let expired = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.notifier.as_ref())
            .is_some_and(|notifier| {
                notifier.event.eq_ignore_ascii_case(event) && notifier.generation == generation
            });
        if !expired || self.shutdown_started {
            return;
        }
        let (content_type, body): (&str, Bytes) = if event.eq_ignore_ascii_case("refer") {
            (
                "message/sipfrag",
                b"SIP/2.0 200 OK
"
                .as_slice()
                .into(),
            )
        } else {
            (
                "application/pidf+xml",
                br#"<?xml version="1.0"?><presence><tuple><status><basic>closed</basic></status></tuple></presence>"#
                    .as_slice()
                    .into(),
            )
        };
        if let Err(error) = self
            .send_notify(
                handle_id,
                "terminated".to_owned(),
                content_type.to_owned(),
                body,
                false,
            )
            .await
        {
            debug!(%error, handle_id, "expiration NOTIFY could not be sent");
        }
        self.finish_or_defer_notifier_teardown(handle_id);
    }

    pub(crate) async fn process_register_timer(&mut self, handle_id: u64, generation: u64) {
        let should_refresh = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.registration.as_ref())
            .is_some_and(|registration| {
                registration.active
                    && !registration.unregistering
                    && registration.refresh_generation == generation
            });
        if !should_refresh || self.shutdown_started {
            return;
        }
        if let Err(error) = self.send_register(handle_id, false, false).await {
            tracing::warn!(%error, handle_id, "registration refresh failed to send");
            self.emit_error(
                handle_id,
                format!("registration refresh failed: {error}"),
                false,
            );
        }
    }

    pub(crate) async fn process_subscription_timer(&mut self, handle_id: u64, generation: u64) {
        let refresh = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.subscription.as_ref())
            .and_then(|subscription| {
                (subscription.refresh_generation == generation
                    && subscription.established
                    && !subscription.implicit_refer
                    && subscription.state != sofia_nea::SubState::Terminated
                    && subscription.requested_expires > 0)
                    .then(|| (subscription.event.clone(), subscription.requested_expires))
            });
        let Some((event, expires)) = refresh else {
            return;
        };
        if self.shutdown_started {
            return;
        }
        if let Err(error) = self.command_subscribe(handle_id, event, expires).await {
            self.emit_error(
                handle_id,
                format!("subscription refresh failed: {error}"),
                false,
            );
        }
    }

    pub(crate) async fn process_publication_timer(&mut self, handle_id: u64, generation: u64) {
        let refresh = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.publication.as_ref())
            .and_then(|publication| {
                (publication.active
                    && publication.etag.is_some()
                    && publication.refresh_generation == generation)
                    .then(|| (publication.event.clone(), publication.body.clone()))
            });
        let Some((event, body)) = refresh else {
            return;
        };
        if self.shutdown_started {
            return;
        }
        if let Err(error) = self.send_publish(handle_id, event, body, false).await {
            self.emit_error(
                handle_id,
                format!("publication refresh failed: {error}"),
                false,
            );
        }
    }

    pub(crate) async fn process_session_timer(&mut self, handle_id: u64, generation: u64) {
        let local_refresher = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.call.as_ref())
            .and_then(|call| {
                call.session_timer.and_then(|timer| {
                    (timer.generation == generation && call.state == CallState::Ready).then_some({
                        matches!(
                            (call.uas, timer.refresher),
                            (true, crate::session::SessionRefresher::Uas)
                                | (false, crate::session::SessionRefresher::Uac)
                        )
                    })
                })
            })
            .unwrap_or(false);
        if !local_refresher || self.shutdown_started {
            return;
        }
        // RFC 4028 Section 7.4: UPDATE is the recommended refresh only when
        // the peer advertised it in Allow; otherwise the refresh must be a
        // re-INVITE, which every INVITE dialog is required to support.
        let peer_update = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.call.as_ref())
            .is_some_and(|call| call.peer_supports_update);
        let result = if peer_update {
            self.command_update(handle_id, RequestOptions::default())
                .await
        } else {
            self.command_invite(handle_id, RequestOptions::default())
                .await
        };
        if let Err(error) = result {
            tracing::warn!(%error, handle_id, "session refresh failed");
            self.emit_error(handle_id, format!("session refresh failed: {error}"), false);
        }
    }
    pub(crate) async fn process_session_expiration(&mut self, handle_id: u64, generation: u64) {
        let expired = self
            .handles
            .get(&handle_id)
            .and_then(|handle| handle.call.as_ref())
            .is_some_and(|call| {
                call.session_timer.is_some_and(|timer| {
                    timer.generation == generation && call.state == CallState::Ready
                })
            });
        if !expired || self.shutdown_started {
            return;
        }
        self.emit_error(
            handle_id,
            "session expired without a successful RFC 4028 refresh".to_owned(),
            false,
        );
        if let Err(error) = self.send_bye(handle_id, false).await {
            self.emit_error(
                handle_id,
                format!("session-expiry BYE failed: {error}"),
                false,
            );
        }
    }
}
