//! INVITE session state and SDP offer/answer integration.

use std::sync::Arc;

use sofia_nta::{IncomingHandle, OutgoingHandle};
use sofia_sip::SipMessage;
use sofia_soa::{SoaConfig, SoaSession};

use crate::config::NuaConfig;
use crate::error::{NuaError, Result};
use crate::event::CallState;

/// Which endpoint is responsible for RFC 4028 session refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionRefresher {
    /// The user-agent client refreshes the session.
    Uac,
    /// The user-agent server refreshes the session.
    Uas,
}

impl SessionRefresher {
    /// Converts the refresher role negotiated on the wire for one INVITE or
    /// UPDATE transaction into the initial-INVITE orientation used in
    /// [`SessionTimerState`]. RFC 4028 expresses `uac`/`uas` relative to the
    /// transaction carrying the header, so the value flips meaning when the
    /// original callee is the one sending the re-INVITE or UPDATE.
    /// `transaction_uac` is whether this endpoint was the UAC of that
    /// transaction; `call_uas` is whether it was the UAS of the initial
    /// INVITE.
    pub(crate) fn from_wire(wire_uac: bool, transaction_uac: bool, call_uas: bool) -> Self {
        let we_refresh = wire_uac == transaction_uac;
        if we_refresh != call_uas {
            Self::Uac
        } else {
            Self::Uas
        }
    }

    /// Wire token this endpoint should send in a session refresh request it
    /// originates: `uac` when it currently performs refreshes, `uas` when
    /// its peer does, preserving the roles across the renegotiation as RFC
    /// 4028 Section 7.4 recommends.
    pub(crate) fn wire_token(self, call_uas: bool) -> &'static str {
        let we_refresh = matches!((self, call_uas), (Self::Uac, false) | (Self::Uas, true));
        if we_refresh {
            "uac"
        } else {
            "uas"
        }
    }
}

/// Negotiated RFC 4028 session timer state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionTimerState {
    /// Negotiated expiration interval in seconds.
    pub interval: u64,
    /// Refreshing role from this endpoint's perspective. `Uac` means this
    /// user agent is the client-side refresher; `Uas` means it is the
    /// server-side refresher.
    pub refresher: SessionRefresher,
    /// Generation incremented whenever the timer is renegotiated, used to
    /// discard stale timer tasks.
    pub generation: u64,
}

/// State for one INVITE usage.
///
/// The transaction handles are reference-counted because response watcher
/// tasks and the user-agent actor both need access to them. SIP dialog state
/// itself remains in `crate::dialog::DialogState`.
#[derive(Clone, Debug)]
pub struct CallSession {
    /// Current high-level state.
    pub state: CallState,
    /// Whether this endpoint is the UAS for the initial INVITE.
    pub uas: bool,
    /// Static SDP offer/answer engine.
    pub soa: SoaSession,
    /// Currently outstanding or most recently completed client INVITE
    /// transaction.
    pub outgoing_invite: Option<Arc<OutgoingHandle>>,
    /// Currently unanswered or most recently accepted server INVITE
    /// transaction.
    pub incoming_invite: Option<Arc<IncomingHandle>>,
    /// Original INVITE and 2xx response awaiting a manual end-to-end ACK.
    pub pending_ack: Option<(SipMessage, SipMessage)>,
    /// Whether a local re-offer is outstanding. Simultaneous peer re-offers
    /// are glare and receive 491.
    pub local_offer_outstanding: bool,
    /// Whether a remote offer is waiting for a local answer.
    pub remote_offer_pending: bool,
    /// Whether the remote endpoint has sent an initial offer.
    pub remote_offer_received: bool,
    /// Negotiated session timer, if RFC 4028 is active.
    pub session_timer: Option<SessionTimerState>,
    /// Automatic 422 retries used for the current offer.
    pub session_timer_retries: u8,
    /// Whether the peer advertised UPDATE in an Allow header. RFC 4028
    /// Section 7.4 recommends refreshing with UPDATE only when the peer
    /// supports it; otherwise the refresh must be a re-INVITE.
    pub peer_supports_update: bool,
    /// Whether the INVITE usage has been established with a successful
    /// initial transaction. Unlike `state`, which tracks individual
    /// transactions, this stays true across re-INVITE and UPDATE
    /// renegotiation so error handling can distinguish a failed initial
    /// INVITE from a failed re-INVITE on a live call.
    pub established: bool,
}

impl CallSession {
    /// Creates a call session and its static SOA engine.
    pub fn new(config: &NuaConfig, uas: bool) -> Result<Self> {
        let local_address = config.bind_addr.ip().to_string();
        let mut soa_config = SoaConfig {
            local_address: Some(local_address),
            ..SoaConfig::default()
        };
        if config.media_enable {
            let sdp = config.default_local_sdp();
            soa_config.user_sdp = Some(sdp.clone());
            soa_config.caps_sdp = Some(sdp);
        }
        let mut soa = SoaSession::new(soa_config).map_err(NuaError::Soa)?;
        if config.media_enable && soa.user_sdp().is_none() {
            soa.set_user_sdp(config.default_local_sdp())
                .map_err(NuaError::Soa)?;
        }
        Ok(Self {
            state: CallState::Init,
            uas,
            soa,
            outgoing_invite: None,
            incoming_invite: None,
            pending_ack: None,
            local_offer_outstanding: false,
            remote_offer_pending: false,
            remote_offer_received: false,
            session_timer: None,
            session_timer_retries: 0,
            peer_supports_update: false,
            established: false,
        })
    }

    /// Applies hold/resume intent to the user SDP template.
    pub fn set_hold(&mut self, hold: bool) {
        self.soa.set_hold(hold.then_some("*"));
    }

    /// Generates a local SDP offer and returns it in wire form.
    pub fn generate_offer(&mut self, media_enable: bool) -> Result<Option<String>> {
        if !media_enable {
            return Ok(None);
        }
        self.soa.generate_offer().map_err(|error| {
            NuaError::MediaNegotiation(format!("cannot generate offer: {error}"))
        })?;
        self.local_offer_outstanding = true;
        self.session_timer_retries = 0;
        if let Some(offer) = self.soa.local_sdp_str() {
            sofia_sdp::SdpParser::parse_lenient(offer).map_err(|error| {
                NuaError::MediaNegotiation(format!("generated SDP offer is invalid: {error}"))
            })?;
        }
        Ok(self.soa.local_sdp_str().map(str::to_owned))
    }

    /// Stores a remote SDP offer or answer without yet completing the state
    /// machine step.
    pub fn receive_remote_sdp(&mut self, sdp: &str) -> Result<()> {
        sofia_sdp::SdpParser::parse_lenient(sdp).map_err(|error| {
            NuaError::MediaNegotiation(format!("invalid remote SDP syntax: {error}"))
        })?;
        self.soa
            .set_remote_sdp(sdp)
            .map_err(|error| NuaError::MediaNegotiation(format!("invalid remote SDP: {error}")))?;
        self.remote_offer_received = true;
        Ok(())
    }

    /// Generates a local answer to a previously stored remote offer.
    pub fn generate_answer(&mut self, media_enable: bool) -> Result<Option<String>> {
        if !media_enable {
            return Ok(None);
        }
        self.soa.generate_answer().map_err(|error| {
            NuaError::MediaNegotiation(format!("cannot generate answer: {error}"))
        })?;
        self.remote_offer_pending = false;
        self.local_offer_outstanding = false;
        if let Some(answer) = self.soa.local_sdp_str() {
            sofia_sdp::SdpParser::parse_lenient(answer).map_err(|error| {
                NuaError::MediaNegotiation(format!("generated SDP answer is invalid: {error}"))
            })?;
        }
        Ok(self.soa.local_sdp_str().map(str::to_owned))
    }

    /// Completes a previously generated local offer with the stored remote
    /// answer.
    pub fn process_answer(&mut self) -> Result<()> {
        self.soa.process_answer().map_err(|error| {
            NuaError::MediaNegotiation(format!("cannot process answer: {error}"))
        })?;
        self.local_offer_outstanding = false;
        self.remote_offer_pending = false;
        self.session_timer_retries = 0;
        Ok(())
    }

    /// Rolls back a rejected local offer.
    pub fn process_reject(&mut self) {
        if self.local_offer_outstanding {
            if let Err(error) = self.soa.process_reject() {
                tracing::debug!(%error, "offer rollback after rejection failed");
            }
        }
        self.local_offer_outstanding = false;
        self.remote_offer_pending = false;
    }

    /// Marks the session established.
    pub fn activate(&mut self) {
        self.activate_media();
        self.state = CallState::Ready;
    }

    /// Terminates media state.
    pub fn terminate(&mut self) {
        self.terminate_media();
        self.state = CallState::Terminated;
    }

    /// Activates media without changing the high-level state.
    pub(crate) fn activate_media(&mut self) {
        self.soa.activate();
        self.established = true;
    }

    /// Terminates media without changing the high-level state.
    pub(crate) fn terminate_media(&mut self) {
        self.soa.terminate();
        self.local_offer_outstanding = false;
        self.remote_offer_pending = false;
        self.session_timer = None;
        self.established = false;
    }

    /// Transitions state and returns the previous state.
    pub fn transition(&mut self, state: CallState) -> CallState {
        let previous = self.state;
        self.state = state;
        previous
    }

    /// Records or renegotiates session-timer state.
    pub fn set_session_timer(&mut self, interval: u64, refresher: SessionRefresher) {
        let generation = self
            .session_timer
            .map_or(1, |timer| timer.generation.wrapping_add(1));
        self.session_timer = Some(SessionTimerState {
            interval,
            refresher,
            generation,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> NuaConfig {
        NuaConfig::fast_test()
    }

    #[test]
    fn offer_answer_completes_and_activate_marks_ready() {
        let mut uac = CallSession::new(&config(), false).unwrap();
        let mut uas = CallSession::new(&config(), true).unwrap();
        let offer = uac.generate_offer(true).unwrap().expect("offer");
        assert!(uac.local_offer_outstanding);
        uas.receive_remote_sdp(&offer).unwrap();
        let answer = uas.generate_answer(true).unwrap().expect("answer");
        uac.receive_remote_sdp(&answer).unwrap();
        uac.process_answer().unwrap();
        assert!(!uac.local_offer_outstanding);
        uac.activate();
        assert_eq!(uac.state, CallState::Ready);
    }

    #[test]
    fn rejected_offer_rolls_back_outstanding_state() {
        let mut call = CallSession::new(&config(), false).unwrap();
        call.generate_offer(true).unwrap();
        call.process_reject();
        assert!(!call.local_offer_outstanding);
        assert!(!call.remote_offer_pending);
    }

    #[test]
    fn hold_is_reflected_in_generated_offer() {
        let mut call = CallSession::new(&config(), false).unwrap();
        call.set_hold(true);
        let offer = call.generate_offer(true).unwrap().expect("offer");
        assert!(offer.contains("a=sendonly"), "{offer}");
    }

    #[test]
    fn session_timer_generation_increments() {
        let mut call = CallSession::new(&config(), false).unwrap();
        call.set_session_timer(90, SessionRefresher::Uac);
        let first = call.session_timer.unwrap();
        call.set_session_timer(120, SessionRefresher::Uas);
        let second = call.session_timer.unwrap();
        assert_eq!(second.interval, 120);
        assert!(second.generation > first.generation);
    }
}
