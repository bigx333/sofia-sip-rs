//! Typed application events emitted by the user agent.

use sofia_sip::SipMessage;

use crate::handle::NuaHandle;

/// High-level call state machine state.
///
/// The names mirror upstream Sofia's `nua_callstate` values while using Rust
/// enum conventions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallState {
    /// No call has been initiated or received.
    #[default]
    Init,
    /// An outgoing INVITE is awaiting its first response.
    Calling,
    /// An outgoing INVITE has received a provisional response.
    Proceeding,
    /// A final success response is being completed or acknowledged.
    Completing,
    /// An incoming INVITE has been received but not finally answered.
    Received,
    /// An early dialog exists (normally after a reliable provisional or 180).
    Early,
    /// A final response has completed the INVITE transaction.
    Completed,
    /// The session is established and ready for in-dialog requests.
    Ready,
    /// Termination has been requested or is in progress.
    Terminating,
    /// The session is terminated.
    Terminated,
}

/// Common event payload.
#[derive(Clone, Debug)]
pub struct EventEnvelope {
    /// Handle associated with the request, response, or dialog.
    pub handle: NuaHandle,
    /// SIP status for response events or automatic stack responses.
    pub status: Option<u16>,
    /// Reason phrase accompanying `status`.
    pub phrase: Option<String>,
    /// Full received SIP message when one is available. For response events
    /// this is the response; for indication events it is the request.
    pub message: Option<SipMessage>,
}

impl EventEnvelope {
    pub(crate) fn new(handle: NuaHandle) -> Self {
        Self {
            handle,
            status: None,
            phrase: None,
            message: None,
        }
    }

    pub(crate) fn with_response(handle: NuaHandle, response: SipMessage) -> Self {
        let line = response.status_line().cloned();
        Self {
            handle,
            status: line.as_ref().map(|line| line.status),
            phrase: line.map(|line| String::from_utf8_lossy(&line.reason).into_owned()),
            message: Some(response),
        }
    }

    pub(crate) fn with_request(handle: NuaHandle, request: SipMessage) -> Self {
        Self {
            handle,
            status: None,
            phrase: None,
            message: Some(request),
        }
    }
}

/// Payload for `NuaEvent::IState`.
#[derive(Clone, Debug)]
pub struct StateEvent {
    /// Common handle/message metadata.
    pub envelope: EventEnvelope,
    /// New state.
    pub state: CallState,
    /// State before the transition.
    pub previous_state: CallState,
}

/// Payload for `NuaEvent::IError` and `NuaEvent::IMediaError`.
#[derive(Clone, Debug)]
pub struct ErrorEvent {
    /// Common handle metadata.
    pub envelope: EventEnvelope,
    /// Human-readable error description.
    pub error: String,
}

/// Payload for `NuaEvent::IAuthenticate`.
#[derive(Clone, Debug)]
pub struct AuthenticateEvent {
    /// Common handle metadata. The message is the 401 or 407 response.
    pub envelope: EventEnvelope,
    /// Realms offered by the stored challenges, when they could be parsed.
    pub realms: Vec<String>,
    /// Whether the final response was 407 proxy authentication rather than
    /// a server 401.
    pub proxy: bool,
}

/// Typed user-agent events corresponding to upstream `nua_event_t` values
/// used by the high-level API.
#[derive(Clone, Debug)]
pub enum NuaEvent {
    /// Incoming INVITE.
    IInvite(EventEnvelope),
    /// Response to outgoing INVITE or re-INVITE.
    RInvite(EventEnvelope),
    /// Incoming end-to-end ACK.
    IAck(EventEnvelope),
    /// Incoming CANCEL or automatic cancellation indication.
    ICancel(EventEnvelope),
    /// Incoming BYE.
    IBye(EventEnvelope),
    /// Response to outgoing BYE.
    RBye(EventEnvelope),
    /// Incoming OPTIONS.
    IOptions(EventEnvelope),
    /// Response to outgoing OPTIONS.
    ROptions(EventEnvelope),
    /// Incoming MESSAGE.
    IMessage(EventEnvelope),
    /// Response to outgoing MESSAGE.
    RMessage(EventEnvelope),
    /// Incoming REGISTER.
    IRegister(EventEnvelope),
    /// Response to outgoing REGISTER.
    RRegister(EventEnvelope),
    /// Incoming unregister request (REGISTER with zero expiration).
    IUnregister(EventEnvelope),
    /// Response to outgoing unregister.
    RUnregister(EventEnvelope),
    /// Incoming SUBSCRIBE.
    ISubscribe(EventEnvelope),
    /// Response to outgoing SUBSCRIBE.
    RSubscribe(EventEnvelope),
    /// Incoming NOTIFY.
    INotify(EventEnvelope),
    /// Response to outgoing NOTIFY.
    RNotify(EventEnvelope),
    /// Incoming REFER.
    IRefer(EventEnvelope),
    /// Response to outgoing REFER.
    RRefer(EventEnvelope),
    /// Incoming PUBLISH.
    IPublish(EventEnvelope),
    /// Response to outgoing PUBLISH.
    RPublish(EventEnvelope),
    /// Incoming INFO.
    IInfo(EventEnvelope),
    /// Response to outgoing INFO.
    RInfo(EventEnvelope),
    /// Incoming PRACK.
    IPrack(EventEnvelope),
    /// Response to outgoing PRACK.
    RPrack(EventEnvelope),
    /// Incoming UPDATE.
    IUpdate(EventEnvelope),
    /// Response to outgoing UPDATE.
    RUpdate(EventEnvelope),
    /// Call state changed.
    IState(StateEvent),
    /// Graceful shutdown has started.
    IShutdown(EventEnvelope),
    /// Graceful shutdown completed.
    RShutdown(EventEnvelope),
    /// General user-agent error.
    IError(ErrorEvent),
    /// SDP/media negotiation error.
    IMediaError(ErrorEvent),
    /// A 401 or 407 response requires credentials before retrying.
    IAuthenticate(AuthenticateEvent),
}

impl NuaEvent {
    /// Returns the common event envelope.
    #[must_use]
    pub fn envelope(&self) -> &EventEnvelope {
        match self {
            Self::IInvite(event)
            | Self::RInvite(event)
            | Self::IAck(event)
            | Self::ICancel(event)
            | Self::IBye(event)
            | Self::RBye(event)
            | Self::IOptions(event)
            | Self::ROptions(event)
            | Self::IMessage(event)
            | Self::RMessage(event)
            | Self::IRegister(event)
            | Self::RRegister(event)
            | Self::IUnregister(event)
            | Self::RUnregister(event)
            | Self::ISubscribe(event)
            | Self::RSubscribe(event)
            | Self::INotify(event)
            | Self::RNotify(event)
            | Self::IRefer(event)
            | Self::RRefer(event)
            | Self::IPublish(event)
            | Self::RPublish(event)
            | Self::IInfo(event)
            | Self::RInfo(event)
            | Self::IPrack(event)
            | Self::RPrack(event)
            | Self::IUpdate(event)
            | Self::RUpdate(event)
            | Self::IShutdown(event)
            | Self::RShutdown(event) => event,
            Self::IState(event) => &event.envelope,
            Self::IError(event) | Self::IMediaError(event) => &event.envelope,
            Self::IAuthenticate(event) => &event.envelope,
        }
    }

    /// Returns the handle associated with any event variant.
    #[must_use]
    pub fn handle(&self) -> &NuaHandle {
        &self.envelope().handle
    }

    /// Returns the SIP status carried by the event, when one is present.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        self.envelope().status
    }

    /// Returns the request or response message carried by the event, when one
    /// is present.
    #[must_use]
    pub fn message(&self) -> Option<&sofia_sip::SipMessage> {
        self.envelope().message.as_ref()
    }
}
