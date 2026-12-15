//! Static RFC 3264 SDP offer/answer engine.
//!
//! The implementation in this module follows `soa.c` and `soa_static.c`
//! from upstream Sofia-SIP, while replacing the C memory-home, callback, and
//! tagged-varargs interfaces with owned Rust values and `Result` returns.

use std::net::{IpAddr, Ipv6Addr};

use sofia_bnf::{host_is_ip4_address, host_is_ip6_address, host_is_ip6_reference, host_is_local};
use sofia_sdp::{
    parse_sdp, print_sdp, sdp_connection_cmp, sdp_media_connections, sdp_media_match_with,
    sdp_media_uses_rtp, sdp_rtpmap_find_matching, sdp_rtpmap_match, sdp_session_cmp, static_rtpmap,
    SdpAttribute, SdpConnection, SdpMedia, SdpMediaType, SdpMode, SdpOrigin, SdpParseFlags,
    SdpPrintFlags, SdpRtpmap, SdpSession,
};
use sofia_su::string::su_strcasestr;

use crate::config::{SoaAddressFamily, SoaConfig, SoaRtpSelect, SoaRtpSort};
use crate::error::SoaError;

const U2S_NOT_USED: Option<usize> = None;
const ACTIVE_REJECTED: i8 = -8;
const ACTIVE_DISABLED: i8 = -4;

/// High-level RFC 3264 offer/answer state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SoaState {
    /// No offer is currently outstanding.
    #[default]
    Idle,
    /// A local offer has been generated and its answer is outstanding.
    OfferSent,
    /// A remote offer has been received and a local answer is outstanding.
    OfferReceived,
    /// The most recent offer/answer exchange completed successfully.
    Completed,
    /// The session has been terminated and its negotiated media state was
    /// discarded. User and capability templates are retained.
    Terminated,
}

/// Coarse negotiated status for a media type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SoaMediaStatus {
    /// Media is negotiated bidirectionally.
    Active,
    /// Media is negotiated but inactive in both directions.
    Inactive,
    /// Media is negotiated unidirectionally, including hold-like
    /// `sendonly` and `recvonly` modes.
    Hold,
    /// Media was rejected with a zero port.
    Rejected,
    /// Media has not been negotiated or is absent from the current session.
    #[default]
    Unchanged,
}

/// Directional activity of a negotiated media type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SoaMediaActivity {
    /// Media was rejected during negotiation.
    Rejected,
    /// Media is not present in the negotiated session.
    #[default]
    Disabled,
    /// Media is inactive in both directions.
    Inactive,
    /// Media is send-only from the viewpoint being queried.
    SendOnly,
    /// Media is receive-only from the viewpoint being queried.
    RecvOnly,
    /// Media is bidirectional.
    SendRecv,
}

impl SoaMediaActivity {
    fn from_raw(raw: i8) -> Self {
        match raw {
            ACTIVE_REJECTED => Self::Rejected,
            ACTIVE_DISABLED => Self::Disabled,
            0 => Self::Inactive,
            1 => Self::SendOnly,
            2 => Self::RecvOnly,
            3 => Self::SendRecv,
            _ => Self::Disabled,
        }
    }

    fn status(self) -> SoaMediaStatus {
        match self {
            Self::Rejected => SoaMediaStatus::Rejected,
            Self::Disabled => SoaMediaStatus::Unchanged,
            Self::Inactive => SoaMediaStatus::Inactive,
            Self::SendOnly | Self::RecvOnly => SoaMediaStatus::Hold,
            Self::SendRecv => SoaMediaStatus::Active,
        }
    }
}

/// Owned SDP input accepted by the session-description setters.
///
/// Text input is parsed with Sofia's configuration mode for user and
/// capability descriptions and with remote/wire mode for remote SDP.
/// Structured input is cloned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdpInput {
    /// Textual SDP, either complete or in Sofia's permissive configuration
    /// form when the target setter accepts configuration input.
    Text(String),
    /// Already parsed session description.
    Session(Box<SdpSession>),
}

impl From<&str> for SdpInput {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<&String> for SdpInput {
    fn from(value: &String) -> Self {
        Self::Text(value.clone())
    }
}

impl From<String> for SdpInput {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<SdpSession> for SdpInput {
    fn from(value: SdpSession) -> Self {
        Self::Session(Box::new(value))
    }
}

impl From<&SdpSession> for SdpInput {
    fn from(value: &SdpSession) -> Self {
        Self::Session(Box::new(value.clone()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Description {
    sdp: SdpSession,
    printed: String,
    unparsed: String,
}

impl Description {
    fn new(sdp: &SdpSession, unparsed: Option<&str>) -> Result<Self, SoaError> {
        let printed = print_sdp(sdp, SdpPrintFlags::empty())
            .map_err(|error| SoaError::internal(error.to_string()))?;
        let unparsed = unparsed.unwrap_or(&printed).to_owned();
        Ok(Self {
            sdp: sdp.clone(),
            printed,
            unparsed,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ActivitySet {
    audio: i8,
    video: i8,
    image: i8,
    chat: i8,
}

impl ActivitySet {
    fn disabled() -> Self {
        Self {
            audio: ACTIVE_DISABLED,
            video: ACTIVE_DISABLED,
            image: ACTIVE_DISABLED,
            chat: ACTIVE_DISABLED,
        }
    }

    fn get(&self, media_type: SdpMediaType) -> i8 {
        match media_type {
            SdpMediaType::Audio => self.audio,
            SdpMediaType::Video => self.video,
            SdpMediaType::Image => self.image,
            SdpMediaType::Message => self.chat,
            _ => ACTIVE_DISABLED,
        }
    }

    fn slot(&mut self, media_type: SdpMediaType) -> Option<&mut i8> {
        match media_type {
            SdpMediaType::Audio => Some(&mut self.audio),
            SdpMediaType::Video => Some(&mut self.video),
            SdpMediaType::Image => Some(&mut self.image),
            SdpMediaType::Message => Some(&mut self.chat),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfferAnswerAction {
    GenerateOffer,
    GenerateAnswer,
    ProcessAnswer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActivityTarget {
    Local,
    Remote,
    Session,
}

/// RFC 3264 SDP offer/answer session.
///
/// The session distinguishes three descriptions:
///
/// * user SDP: the application-supplied media template,
/// * remote SDP: the most recently received offer or answer,
/// * local SDP: the generated offer or answer representing the negotiated
///   local session.
///
/// All descriptions are owned by the session. Accessors borrow them without
/// exposing interior mutability.
#[derive(Debug, Clone)]
pub struct SoaSession {
    config: SoaConfig,
    state: SoaState,

    capabilities: Option<Description>,
    user: Option<Description>,
    remote: Option<Description>,
    local: Option<Description>,
    previous: Option<Description>,

    user_version: u64,
    remote_version: u64,
    local_user_version: u64,
    local_remote_version: u64,
    previous_user_version: u64,
    previous_remote_version: u64,

    user_to_session: Vec<Option<usize>>,
    session_to_user: Vec<Option<usize>>,
    previous_user_to_session: Vec<Option<usize>>,
    previous_session_to_user: Vec<Option<usize>>,
    latest_generated: Option<SdpSession>,
    highest_origin_version: Option<u64>,

    active: bool,
    complete: bool,
    unprocessed_remote: bool,
    offer_sent: bool,
    answer_received: bool,
    offer_received: bool,
    answer_sent: bool,
    terminated: u64,
    oa_rounds: u64,

    local_activity: ActivitySet,
    remote_activity: ActivitySet,

    last_error: Option<SoaError>,
    warning: Option<(u16, String)>,
}

impl Default for SoaSession {
    fn default() -> Self {
        Self::default_session()
    }
}

impl SoaSession {
    /// Create a static offer/answer session.
    ///
    /// Textual `user_sdp` and `caps_sdp` embedded in `config` are applied
    /// immediately. If only user SDP is supplied, it also becomes the initial
    /// capability description, matching upstream's parameter convenience.
    ///
    /// # Errors
    ///
    /// Returns [`SoaError`] when either embedded SDP template cannot be
    /// parsed or rendered.
    pub fn new(config: SoaConfig) -> Result<Self, SoaError> {
        let user_sdp = config.user_sdp.clone();
        let caps_sdp = config.caps_sdp.clone();

        let mut session = Self {
            config,
            state: SoaState::Idle,
            capabilities: None,
            user: None,
            remote: None,
            local: None,
            previous: None,
            user_version: 0,
            remote_version: 0,
            local_user_version: 0,
            local_remote_version: 0,
            previous_user_version: 0,
            previous_remote_version: 0,
            user_to_session: Vec::new(),
            session_to_user: Vec::new(),
            previous_user_to_session: Vec::new(),
            previous_session_to_user: Vec::new(),
            latest_generated: None,
            highest_origin_version: None,
            active: false,
            complete: false,
            unprocessed_remote: false,
            offer_sent: false,
            answer_received: false,
            offer_received: false,
            answer_sent: false,
            terminated: 0,
            oa_rounds: 0,
            local_activity: ActivitySet::disabled(),
            remote_activity: ActivitySet::disabled(),
            last_error: None,
            warning: None,
        };

        if let Some(caps) = caps_sdp {
            session.set_capability_sdp(caps)?;
        }
        if let Some(user) = user_sdp {
            session.set_user_sdp(user.clone())?;
            if session.capabilities.is_none() {
                session.set_capability_sdp(user)?;
            }
        }

        Ok(session)
    }

    /// Create a session with upstream default configuration and no SDP
    /// templates.
    pub fn default_session() -> Self {
        Self::new(SoaConfig::default()).expect("empty default configuration is valid")
    }

    /// Return the current high-level offer/answer state.
    pub fn state(&self) -> SoaState {
        self.state
    }

    /// Borrow the active configuration.
    pub fn config(&self) -> &SoaConfig {
        &self.config
    }

    /// Replace the negotiation configuration.
    ///
    /// Embedded `user_sdp` and `caps_sdp` strings are constructor conveniences
    /// and are not re-applied here. Use the explicit SDP setters to change
    /// those descriptions. Changing negotiation-affecting fields increments
    /// the user-SDP version, causing the next offer to be regenerated.
    pub fn set_config(&mut self, config: SoaConfig) {
        let negotiation_changed = self.config.local_address != config.local_address
            || self.config.hold != config.hold
            || self.config.af != config.af
            || self.config.srtp != config.srtp
            || self.config.ordered_user != config.ordered_user
            || self.config.reuse_rejected != config.reuse_rejected
            || self.config.select_codecs != config.select_codecs
            || self.config.rtp_select != config.rtp_select
            || self.config.rtp_sort != config.rtp_sort
            || self.config.rtp_mismatch != config.rtp_mismatch
            || self.config.tag_audio_aux != config.tag_audio_aux;

        self.config = config;
        if negotiation_changed {
            self.user_version = self.user_version.wrapping_add(1);
        }
    }

    /// Mutate the configuration atomically with upstream-style version
    /// invalidation.
    pub fn update_config(&mut self, update: impl FnOnce(&mut SoaConfig)) {
        let mut config = self.config.clone();
        update(&mut config);
        self.set_config(config);
    }

    /// Convenience setter for the hold specification.
    pub fn set_hold(&mut self, hold: Option<&str>) {
        self.update_config(|config| config.hold = hold.map(str::to_owned));
    }

    /// Store user SDP. Returns `true` when this is a new version.
    ///
    /// Text is parsed with Sofia's permissive configuration grammar, so a
    /// minimal template consisting only of media lines is accepted.
    pub fn set_user_sdp(&mut self, input: impl Into<SdpInput>) -> Result<bool, SoaError> {
        let flags = SdpParseFlags::CONFIG | SdpParseFlags::ANYNET;
        let (sdp, original, new_version) = self.prepare_input(input, flags, self.user.as_ref())?;
        if !new_version {
            return Ok(false);
        }

        self.user_version = self.user_version.wrapping_add(1);
        self.user = Some(self.store_description(&sdp, original.as_deref())?);
        Ok(true)
    }

    /// Store capability SDP. Returns `true` when this is a new version.
    ///
    /// Capability descriptions are canonicalized for OPTIONS-style use:
    /// mandatory origin/subject/time fields are generated and all media ports
    /// are zeroed.
    pub fn set_capability_sdp(&mut self, input: impl Into<SdpInput>) -> Result<bool, SoaError> {
        let flags = SdpParseFlags::CONFIG | SdpParseFlags::ANYNET;
        let (mut sdp, original, new_version) =
            self.prepare_input(input, flags, self.capabilities.as_ref())?;
        if !new_version {
            return Ok(false);
        }

        let mut origin = sdp.origin.clone().unwrap_or_else(empty_origin);
        self.initialize_origin(&mut origin, Some(&sdp))?;
        sdp.origin = Some(origin);
        if sdp.subject.is_none() {
            sdp.subject = Some("-".to_owned());
        }
        sdp.times = vec![Default::default()];
        for media in &mut sdp.media {
            media.port = 0;
        }
        if sdp.connection.is_none() && sdp.media.iter().any(|media| media.connections.is_empty()) {
            sdp.connection = sdp.origin.as_ref().map(|origin| origin.address.clone());
        }

        self.capabilities = Some(self.store_description(&sdp, original.as_deref())?);
        Ok(true)
    }

    /// Store a remote offer or answer. Returns `true` when the SDP differs
    /// from the previously stored remote description.
    ///
    /// Even a repeated identical description is marked unprocessed, matching
    /// upstream behavior needed for retransmitted answers.
    pub fn set_remote_sdp(&mut self, input: impl Into<SdpInput>) -> Result<bool, SoaError> {
        let flags = SdpParseFlags::ANYNET | SdpParseFlags::MODE_0000;
        let (sdp, original, new_version) =
            self.prepare_input(input, flags, self.remote.as_ref())?;

        self.unprocessed_remote = true;
        if !new_version {
            return Ok(false);
        }

        self.set_activity(&sdp, ActivityTarget::Remote);
        self.remote_version = self.remote_version.wrapping_add(1);
        self.remote = Some(self.store_description(&sdp, original.as_deref())?);
        if !self.offer_sent && matches!(self.state, SoaState::Idle | SoaState::Completed) {
            self.state = SoaState::OfferReceived;
        }
        Ok(true)
    }

    /// Mark the current remote SDP as ignored or consumed without deleting
    /// the stored copy.
    pub fn clear_remote_sdp(&mut self) {
        self.unprocessed_remote = false;
        if matches!(self.state, SoaState::OfferReceived) {
            self.state = if self.complete {
                SoaState::Completed
            } else {
                SoaState::Idle
            };
        }
    }

    /// Borrow the user SDP template.
    pub fn user_sdp(&self) -> Option<&SdpSession> {
        self.user.as_ref().map(|description| &description.sdp)
    }

    /// Borrow the capability SDP.
    pub fn capability_sdp(&self) -> Option<&SdpSession> {
        self.capabilities
            .as_ref()
            .map(|description| &description.sdp)
    }

    /// Borrow the capability SDP. This is a short alias for
    /// [`Self::capability_sdp`] matching the `caps_sdp` configuration field.
    pub fn caps_sdp(&self) -> Option<&SdpSession> {
        self.capability_sdp()
    }

    /// Borrow the remote SDP.
    pub fn remote_sdp(&self) -> Option<&SdpSession> {
        self.remote.as_ref().map(|description| &description.sdp)
    }

    /// Borrow the generated local SDP.
    pub fn local_sdp(&self) -> Option<&SdpSession> {
        self.local.as_ref().map(|description| &description.sdp)
    }

    /// Canonical printed form of the generated local SDP.
    pub fn local_sdp_str(&self) -> Option<&str> {
        self.local
            .as_ref()
            .map(|description| description.printed.as_str())
    }

    /// Canonical printed form of the user SDP template.
    pub fn user_sdp_str(&self) -> Option<&str> {
        self.user
            .as_ref()
            .map(|description| description.printed.as_str())
    }

    /// Canonical printed form of the capability SDP.
    pub fn capability_sdp_str(&self) -> Option<&str> {
        self.capabilities
            .as_ref()
            .map(|description| description.printed.as_str())
    }

    /// Canonical printed form of the capability SDP, aliasing
    /// [`Self::capability_sdp_str`].
    pub fn caps_sdp_str(&self) -> Option<&str> {
        self.capability_sdp_str()
    }

    /// Canonical printed form of the remote SDP.
    ///
    /// The original received text is retained internally for upstream-compatible
    /// repeated-SDP version detection, but this accessor returns the normalized
    /// representation just like upstream `soa_get_remote_sdp()`.
    pub fn remote_sdp_str(&self) -> Option<&str> {
        self.remote
            .as_ref()
            .map(|description| description.printed.as_str())
    }

    /// Sequence number incremented for each distinct user SDP or relevant
    /// configuration change. Numbering starts at zero.
    pub fn user_version(&self) -> u64 {
        self.user_version
    }

    /// Sequence number incremented for each distinct remote SDP.
    pub fn remote_version(&self) -> u64 {
        self.remote_version
    }

    /// `o=` version of the current generated local session description.
    pub fn session_version(&self) -> Option<u64> {
        self.local_sdp()
            .and_then(|sdp| sdp.origin.as_ref())
            .map(|origin| origin.version)
    }

    /// Generate a local SDP offer.
    ///
    /// # Errors
    ///
    /// Returns [`SoaError::Protocol`] if an answer to a previous local offer
    /// is outstanding, if a remote offer must be answered first, or if remote
    /// SDP has not been processed. Returns [`SoaError::MissingUserSdp`] if no
    /// user template exists.
    pub fn generate_offer(&mut self) -> Result<(), SoaError> {
        if self.offer_received && !self.answer_sent {
            return Err(self.protocol_error("received offer must be answered first"));
        }
        if self.unprocessed_remote {
            return Err(self.protocol_error("received SDP has not been processed"));
        }
        if self.offer_sent && !self.answer_received {
            return Err(self.protocol_error("an offer is already outstanding"));
        }

        self.offer_answer_step(OfferAnswerAction::GenerateOffer)?;
        let Some(local) = self
            .local
            .as_ref()
            .map(|description| description.sdp.clone())
        else {
            return Err(self.internal_error("generated offer missing"));
        };
        self.set_activity(&local, ActivityTarget::Local);
        self.offer_sent = true;
        self.answer_received = false;
        self.state = SoaState::OfferSent;
        Ok(())
    }

    /// Process a previously stored remote offer and generate a local answer.
    pub fn generate_answer(&mut self) -> Result<(), SoaError> {
        if self.offer_sent && !self.answer_received {
            return Err(self.protocol_error("cannot answer while a local offer is outstanding"));
        }
        if !self.unprocessed_remote {
            return Err(self.protocol_error("no unprocessed remote offer"));
        }

        self.offer_answer_step(OfferAnswerAction::GenerateAnswer)?;
        let Some(local) = self
            .local
            .as_ref()
            .map(|description| description.sdp.clone())
        else {
            return Err(self.internal_error("generated answer missing"));
        };
        self.set_activity(&local, ActivityTarget::Session);
        self.offer_received = true;
        self.answer_sent = true;
        self.complete = true;
        self.unprocessed_remote = false;
        self.oa_rounds = self.oa_rounds.wrapping_add(1);
        self.state = SoaState::Completed;
        Ok(())
    }

    /// Complete the outstanding local offer using the stored remote answer.
    pub fn process_answer(&mut self) -> Result<(), SoaError> {
        if !self.offer_sent || self.answer_received {
            return Err(self.protocol_error("no outstanding offer awaiting an answer"));
        }
        if !self.unprocessed_remote {
            return Err(self.protocol_error("no unprocessed remote answer"));
        }

        self.offer_answer_step(OfferAnswerAction::ProcessAnswer)?;
        let Some(local) = self
            .local
            .as_ref()
            .map(|description| description.sdp.clone())
        else {
            return Err(self.internal_error("negotiated local SDP missing"));
        };
        self.set_activity(&local, ActivityTarget::Session);
        self.answer_received = true;
        self.complete = true;
        self.unprocessed_remote = false;
        self.oa_rounds = self.oa_rounds.wrapping_add(1);
        self.state = SoaState::Completed;
        Ok(())
    }

    /// Roll back a rejected local offer to the previously negotiated local
    /// session state.
    pub fn process_reject(&mut self) -> Result<(), SoaError> {
        if !self.offer_sent || self.answer_received {
            return Err(self.protocol_error("no outstanding offer can be rejected"));
        }

        self.offer_sent = false;
        if let Some(previous) = self.previous.take() {
            self.local = Some(previous);
            self.local_user_version = self.previous_user_version;
            self.local_remote_version = self.previous_remote_version;
            self.user_to_session = std::mem::take(&mut self.previous_user_to_session);
            self.session_to_user = std::mem::take(&mut self.previous_session_to_user);
        } else if !self.complete {
            // There was no earlier completed session to roll back to. In
            // particular, rejection of the initial offer leaves no active
            // local description at all.
            self.local = None;
            self.local_user_version = 0;
            self.local_remote_version = 0;
            self.user_to_session.clear();
            self.session_to_user.clear();
        }
        self.previous_user_version = 0;
        self.previous_remote_version = 0;
        self.previous_user_to_session.clear();
        self.previous_session_to_user.clear();

        if let Some(local) = self
            .local
            .as_ref()
            .map(|description| description.sdp.clone())
        {
            self.set_activity(&local, ActivityTarget::Session);
        }
        self.state = if self.complete {
            SoaState::Completed
        } else {
            SoaState::Idle
        };
        Ok(())
    }

    /// Mark the media session active.
    pub fn activate(&mut self) {
        self.active = true;
    }

    /// Mark the media session inactive without changing the negotiated SDP
    /// state.
    pub fn deactivate(&mut self) {
        self.active = false;
    }

    /// Whether the application marked the session active.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Terminate the negotiated session. User and capability templates are
    /// retained; local, remote, rollback, and codec-mapping state is cleared.
    pub fn terminate(&mut self) {
        self.active = false;
        self.terminated = self.terminated.wrapping_add(1);
        self.local = None;
        self.previous = None;
        self.remote = None;
        self.user_to_session.clear();
        self.session_to_user.clear();
        self.previous_user_to_session.clear();
        self.previous_session_to_user.clear();
        self.latest_generated = None;
        self.highest_origin_version = None;
        self.local_user_version = 0;
        self.local_remote_version = 0;
        self.previous_user_version = 0;
        self.previous_remote_version = 0;
        self.init_offer_answer();
        self.oa_rounds = 0;
        self.local_activity = ActivitySet::disabled();
        self.remote_activity = ActivitySet::disabled();
        self.state = SoaState::Terminated;
    }

    /// Reset offer/answer protocol flags and return whether the previous
    /// exchange was complete.
    pub fn init_offer_answer(&mut self) -> bool {
        let complete = self.complete;
        self.complete = false;
        self.offer_sent = false;
        self.offer_received = false;
        self.answer_sent = false;
        self.answer_received = false;
        self.unprocessed_remote = false;
        if !matches!(self.state, SoaState::Terminated) {
            self.state = SoaState::Idle;
        }
        complete
    }

    /// Whether the latest offer/answer negotiation completed.
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Number of completed offer/answer rounds since creation or termination.
    pub fn offer_answer_rounds(&self) -> u64 {
        self.oa_rounds
    }

    /// Local directional activity for a media type.
    pub fn local_media_activity(&self, media_type: SdpMediaType) -> SoaMediaActivity {
        SoaMediaActivity::from_raw(self.local_activity.get(media_type))
    }

    /// Remote directional activity for a media type.
    pub fn remote_media_activity(&self, media_type: SdpMediaType) -> SoaMediaActivity {
        SoaMediaActivity::from_raw(self.remote_activity.get(media_type))
    }

    /// Coarse local media status.
    pub fn local_media_status(&self, media_type: SdpMediaType) -> SoaMediaStatus {
        self.local_media_activity(media_type).status()
    }

    /// Coarse remote media status.
    pub fn remote_media_status(&self, media_type: SdpMediaType) -> SoaMediaStatus {
        self.remote_media_activity(media_type).status()
    }

    /// Local audio activity.
    pub fn is_audio_active(&self) -> SoaMediaActivity {
        self.local_media_activity(SdpMediaType::Audio)
    }

    /// Local video activity.
    pub fn is_video_active(&self) -> SoaMediaActivity {
        self.local_media_activity(SdpMediaType::Video)
    }

    /// Local image activity.
    pub fn is_image_active(&self) -> SoaMediaActivity {
        self.local_media_activity(SdpMediaType::Image)
    }

    /// Local chat/message activity.
    pub fn is_chat_active(&self) -> SoaMediaActivity {
        self.local_media_activity(SdpMediaType::Message)
    }

    /// Remote audio activity.
    pub fn is_remote_audio_active(&self) -> SoaMediaActivity {
        self.remote_media_activity(SdpMediaType::Audio)
    }

    /// Remote video activity.
    pub fn is_remote_video_active(&self) -> SoaMediaActivity {
        self.remote_media_activity(SdpMediaType::Video)
    }

    /// Remote image activity.
    pub fn is_remote_image_active(&self) -> SoaMediaActivity {
        self.remote_media_activity(SdpMediaType::Image)
    }

    /// Remote chat/message activity.
    pub fn is_remote_chat_active(&self) -> SoaMediaActivity {
        self.remote_media_activity(SdpMediaType::Message)
    }

    /// Most recent operation error retained by the session.
    pub fn last_error(&self) -> Option<&SoaError> {
        self.last_error.as_ref()
    }

    /// Last media warning as a SIP warning code and text.
    pub fn warning(&self) -> Option<(u16, &str)> {
        self.warning
            .as_ref()
            .map(|(code, text)| (*code, text.as_str()))
    }

    fn protocol_error(&mut self, message: &'static str) -> SoaError {
        let error = SoaError::Protocol(message);
        self.last_error = Some(error.clone());
        error
    }

    fn internal_error(&mut self, message: impl Into<String>) -> SoaError {
        let error = SoaError::internal(message);
        self.last_error = Some(error.clone());
        error
    }

    fn prepare_input(
        &self,
        input: impl Into<SdpInput>,
        flags: SdpParseFlags,
        existing: Option<&Description>,
    ) -> Result<(SdpSession, Option<String>, bool), SoaError> {
        match input.into() {
            SdpInput::Session(sdp) => {
                let new_version = existing.map_or(true, |description| {
                    sdp_session_cmp(sdp.as_ref(), &description.sdp) != 0
                });
                Ok((*sdp, None, new_version))
            }
            SdpInput::Text(text) => {
                let new_version = existing.map_or(true, |description| description.unparsed != text);
                if !new_version {
                    let sdp = existing
                        .expect("new_version is always true when existing is absent")
                        .sdp
                        .clone();
                    return Ok((sdp, Some(text), false));
                }
                let sdp = parse_sdp(&text, flags).map_err(SoaError::BadSessionDescription)?;
                Ok((sdp, Some(text), true))
            }
        }
    }

    fn store_description(
        &self,
        sdp: &SdpSession,
        original: Option<&str>,
    ) -> Result<Description, SoaError> {
        Description::new(sdp, original)
    }

    fn offer_answer_step(&mut self, action: OfferAnswerAction) -> Result<(), SoaError> {
        let Some(user_description) = self.user.clone() else {
            let error = SoaError::MissingUserSdp;
            self.last_error = Some(error.clone());
            return Err(error);
        };
        let user = user_description.sdp;
        let user_version = self.user_version;

        let remote_version = self.remote_version;
        let mut remote = match action {
            OfferAnswerAction::GenerateOffer => None,
            _ => {
                let Some(remote_description) = self.remote.as_ref() else {
                    let error = SoaError::MissingRemoteSdp;
                    self.last_error = Some(error.clone());
                    return Err(error);
                };
                Some(remote_description.sdp.clone())
            }
        };

        let existing_local = self
            .local
            .as_ref()
            .map(|description| description.sdp.clone());
        let mut local = existing_local.clone();
        let mut fresh = false;

        if let (Some(existing), Some(remote_sdp)) = (existing_local.as_ref(), remote.as_ref()) {
            if matches!(
                action,
                OfferAnswerAction::GenerateAnswer | OfferAnswerAction::ProcessAnswer
            ) && remote_sdp.media.len() < existing.media.len()
            {
                remote = Some(expand_media(remote_sdp, existing));
            }
        }

        if local.is_none() {
            match action {
                OfferAnswerAction::GenerateOffer | OfferAnswerAction::GenerateAnswer => {
                    fresh = true;
                    let mut generated = user.clone();
                    generated.media.clear();
                    local = Some(generated);
                }
                OfferAnswerAction::ProcessAnswer => {
                    return Err(self.internal_error("local offer missing while processing answer"));
                }
            }
        }

        let mut local = local.expect("local session was initialized above");
        let mut new_mappings = None;

        let upgrade_needed = match action {
            OfferAnswerAction::GenerateOffer => fresh || self.local_user_version != user_version,
            OfferAnswerAction::GenerateAnswer => {
                fresh
                    || self.local_user_version != user_version
                    || self.local_remote_version != remote_version
            }
            OfferAnswerAction::ProcessAnswer => false,
        };

        if upgrade_needed {
            let (user_to_session, session_to_user) = sdp_upgrade(
                &self.config,
                &self.user_to_session,
                &mut local,
                &user,
                remote.as_ref(),
            )?;
            new_mappings = Some((user_to_session, session_to_user));
        }

        let remote_version_changed = self.local_remote_version != remote_version;
        let apply_remote_answer = action == OfferAnswerAction::ProcessAnswer;
        if (action == OfferAnswerAction::GenerateAnswer && remote_version_changed)
            || apply_remote_answer
        {
            let remote_sdp = remote.as_ref().expect("remote checked above");
            if reject_is_needed(&local, remote_sdp) {
                reject_media(&mut local, remote_sdp);
            }
        }

        let mapping_for_mode = new_mappings
            .as_ref()
            .map(|(_, session_to_user)| session_to_user.clone())
            .unwrap_or_else(|| self.session_to_user.clone());
        if mode_set(
            &user,
            &mapping_for_mode,
            &mut local,
            remote.as_ref(),
            self.config.hold.as_deref(),
            true,
        ) {
            mode_set(
                &user,
                &mapping_for_mode,
                &mut local,
                remote.as_ref(),
                self.config.hold.as_deref(),
                false,
            );
        }

        if action == OfferAnswerAction::ProcessAnswer {
            let remote_sdp = remote.as_ref().expect("remote checked above");
            session_upgrade_rtpmaps(&self.config, &mut local, remote_sdp);
        }

        if fresh {
            let mut origin = empty_origin();
            if let Some(user_origin) = user.origin.as_ref() {
                origin.username = user_origin.username.clone();
                origin.address = user_origin.address.clone();
                if user_origin.id != 0 {
                    origin.id = user_origin.id;
                }
                if user_origin.version != 0 && user_origin.version != origin.version {
                    origin.version = user_origin.version.saturating_sub(1);
                }
            }
            self.initialize_origin(&mut origin, Some(&local))?;
            local.origin = Some(origin);
        }

        if matches!(
            action,
            OfferAnswerAction::GenerateOffer | OfferAnswerAction::GenerateAnswer
        ) {
            let mut generated_connection = None;
            if self.local_user_version != user_version {
                synchronize_session_ice_credentials(&mut local, &user);
            }
            let user_connection = user
                .connection
                .as_ref()
                .filter(|connection| valid_connection(connection));
            let needs_session_connection =
                local.media.iter().any(|media| media.connections.is_empty());
            if user_connection.is_none() && needs_session_connection {
                let current = local
                    .connection
                    .clone()
                    .or_else(|| local.origin.as_ref().map(|origin| origin.address.clone()));
                generated_connection = Some(choose_local_connection(
                    &self.config,
                    current.as_ref(),
                    Some(&local),
                )?);
            }
            update_connection_inheritance(
                &mut local,
                &user,
                self.local_user_version != user_version,
                generated_connection.as_ref(),
            );
        }

        let changed = self.local.as_ref().map_or(true, |description| {
            sdp_session_cmp(&description.sdp, &local) != 0
        });
        let generates_description = matches!(
            action,
            OfferAnswerAction::GenerateOffer | OfferAnswerAction::GenerateAnswer
        );
        let bump = generates_description
            && self
                .latest_generated
                .as_ref()
                .map_or(true, |latest| sdp_session_cmp(&local, latest) != 0);

        let mut stored_local = local;
        let mut stored_description = None;
        if changed || bump {
            if bump {
                if stored_local.origin.is_none() {
                    let mut origin = empty_origin();
                    self.initialize_origin(&mut origin, Some(&stored_local))?;
                    stored_local.origin = Some(origin);
                }
                let origin = stored_local
                    .origin
                    .as_mut()
                    .expect("origin initialized immediately above");
                const ORIGIN_VERSION_MASK: u64 = (1_u64 << 63) - 1;
                let mut version = origin.version.wrapping_add(1) & ORIGIN_VERSION_MASK;
                if let Some(highest) = self.highest_origin_version {
                    if version <= highest {
                        if highest == ORIGIN_VERSION_MASK {
                            return Err(self.internal_error("origin version space exhausted"));
                        }
                        version = highest + 1;
                    }
                }
                origin.version = version;
                self.highest_origin_version = Some(
                    self.highest_origin_version
                        .map_or(version, |highest| highest.max(version)),
                );
            }
            if stored_local.subject.is_none() {
                stored_local.subject = Some("-".to_owned());
            }
            if stored_local.times.is_empty() {
                stored_local.times = vec![Default::default()];
            }
            stored_description = Some(self.store_description(&stored_local, None)?);
        }

        let prior_user_to_session = self.user_to_session.clone();
        let prior_session_to_user = self.session_to_user.clone();

        if let Some((user_to_session, session_to_user)) = new_mappings {
            self.user_to_session = user_to_session;
            self.session_to_user = session_to_user;
        }

        match action {
            OfferAnswerAction::GenerateOffer => {
                self.previous = if changed || bump {
                    self.local.clone()
                } else {
                    None
                };
                self.previous_user_version = self.local_user_version;
                self.previous_remote_version = self.local_remote_version;
                self.previous_user_to_session = prior_user_to_session;
                self.previous_session_to_user = prior_session_to_user;
                self.local_user_version = user_version;
                self.latest_generated = Some(stored_local.clone());
            }
            OfferAnswerAction::GenerateAnswer => {
                self.previous = None;
                self.previous_user_to_session.clear();
                self.previous_session_to_user.clear();
                self.local_user_version = user_version;
                self.local_remote_version = remote_version;
                self.latest_generated = Some(stored_local.clone());
            }
            OfferAnswerAction::ProcessAnswer => {
                self.previous = None;
                self.previous_user_to_session.clear();
                self.previous_session_to_user.clear();
                self.local_remote_version = remote_version;
            }
        }

        if let Some(description) = stored_description {
            self.local = Some(description);
        }

        Ok(())
    }

    fn initialize_origin(
        &self,
        origin: &mut SdpOrigin,
        session: Option<&SdpSession>,
    ) -> Result<(), SoaError> {
        if origin.username.is_empty() {
            origin.username = "-".to_owned();
        }
        if origin.id == 0 {
            origin.id = sofia_su::uniqueid::su_random64();
        }
        origin.id &= (1_u64 << 63) - 1;
        if origin.version == 0 {
            origin.version = sofia_su::uniqueid::su_random64();
        }
        origin.version &= (1_u64 << 63) - 1;

        if !valid_connection(&origin.address) || host_is_local(&origin.address.address) {
            origin.address = choose_local_connection(&self.config, Some(&origin.address), session)?;
        }
        Ok(())
    }

    fn set_activity(&mut self, session: &SdpSession, target: ActivityTarget) {
        let mut local = ActivitySet::disabled();
        let mut remote = ActivitySet::disabled();

        for media in &session.media {
            let Some(local_slot) = local.slot(media.media_type) else {
                continue;
            };
            let Some(remote_slot) = remote.slot(media.media_type) else {
                continue;
            };

            if media.rejected {
                if *local_slot < 0 {
                    *local_slot = ACTIVE_REJECTED;
                }
                if *remote_slot < 0 {
                    *remote_slot = ACTIVE_REJECTED;
                }
                continue;
            }

            let mode = media.mode.bits() as i8;
            let swapped = ((media.mode.bits() << 1) & 2) | ((media.mode.bits() >> 1) & 1);
            let multicast = sdp_media_connections(session, media)
                .first()
                .is_some_and(|connection| connection.multicast);

            let local_bits = if multicast {
                swapped
            } else {
                media.mode.bits()
            } as i8;
            let remote_bits = if multicast {
                media.mode.bits()
            } else {
                swapped
            } as i8;

            match target {
                ActivityTarget::Local => {
                    accumulate_activity(local_slot, local_bits);
                }
                ActivityTarget::Remote => {
                    // Upstream assigns rather than accumulates remote
                    // activity, so the last non-rejected line of a media
                    // type determines the reported remote mode.
                    *remote_slot = remote_bits;
                }
                ActivityTarget::Session => {
                    let session_bits = if multicast { swapped } else { mode as u8 } as i8;
                    accumulate_activity(local_slot, session_bits);
                    *remote_slot = session_bits;
                }
            }
        }

        if matches!(target, ActivityTarget::Local | ActivityTarget::Session) {
            self.local_activity = local;
        }
        if matches!(target, ActivityTarget::Remote | ActivityTarget::Session) {
            self.remote_activity = remote;
        }
    }
}

fn empty_origin() -> SdpOrigin {
    SdpOrigin {
        username: "-".to_owned(),
        id: 0,
        version: 0,
        address: SdpConnection::default(),
    }
}

fn accumulate_activity(slot: &mut i8, bits: i8) {
    let current = if *slot < 0 { 0 } else { *slot & 3 };
    *slot = current | bits;
}

fn valid_connection(connection: &SdpConnection) -> bool {
    connection.net_type == sofia_sdp::SdpNetType::Internet
        && !connection.address.is_empty()
        && connection.address != "0.0.0.0"
        && connection.address != "::"
}

fn synchronize_session_ice_credentials(local: &mut SdpSession, user: &SdpSession) {
    let is_credential = |attribute: &SdpAttribute| {
        attribute.name.eq_ignore_ascii_case("ice-ufrag")
            || attribute.name.eq_ignore_ascii_case("ice-pwd")
    };
    let credentials: Vec<SdpAttribute> = user
        .attributes
        .iter()
        .filter(|attribute| is_credential(attribute))
        .cloned()
        .collect();
    local
        .attributes
        .retain(|attribute| !is_credential(attribute));
    local.attributes.extend(credentials);
}

fn update_connection_inheritance(
    local: &mut SdpSession,
    user: &SdpSession,
    user_changed: bool,
    generated_connection: Option<&SdpConnection>,
) {
    let user_connection = user
        .connection
        .as_ref()
        .filter(|connection| valid_connection(connection));
    let local_connection = local
        .connection
        .as_ref()
        .filter(|connection| valid_connection(connection));

    let user_differs = match (user_connection, local_connection) {
        (Some(user), Some(local)) => sdp_connection_cmp(user, local) != 0,
        (Some(_), None) => true,
        (None, _) => false,
    };
    let generated_differs = match (generated_connection, local_connection) {
        (Some(generated), Some(local)) => sdp_connection_cmp(generated, local) != 0,
        (Some(_), None) => true,
        (None, _) => false,
    };

    if !(user_changed || local_connection.is_none() || user_differs || generated_differs) {
        return;
    }

    let chosen = user_connection.cloned().or_else(|| {
        generated_connection.cloned().or_else(|| {
            local
                .origin
                .as_ref()
                .filter(|origin| valid_connection(&origin.address))
                .map(|origin| origin.address.clone())
        })
    });
    let Some(chosen) = chosen else {
        return;
    };

    if local.media.iter().any(|media| media.connections.is_empty()) {
        local.connection = Some(chosen);
    }
}

fn expand_media(truncated: &SdpSession, complete: &SdpSession) -> SdpSession {
    let mut expanded = truncated.clone();
    while expanded.media.len() < complete.media.len() {
        let index = expanded.media.len();
        expanded
            .media
            .push(make_rejected_media(&complete.media[index], false));
    }
    expanded
}

fn make_rejected_media(media: &SdpMedia, include_all_codecs: bool) -> SdpMedia {
    let mut rejected = SdpMedia {
        media_type: media.media_type,
        type_name: media.type_name.clone(),
        port: 0,
        number_of_ports: 0,
        proto: media.proto,
        proto_name: media.proto_name.clone(),
        rejected: true,
        mode: SdpMode::INACTIVE,
        ..SdpMedia::default()
    };
    if include_all_codecs {
        if media.rtpmaps.is_empty() {
            rejected.formats = media.formats.clone();
        } else {
            rejected.rtpmaps = media.rtpmaps.clone();
        }
    }
    rejected
}

fn reject_existing_media(media: &mut SdpMedia) {
    media.rejected = true;
    media.mode = SdpMode::INACTIVE;
    media.port = 0;
    media.number_of_ports = 1;
    media.formats.truncate(1);
    media.rtpmaps.truncate(1);
    media.information = None;
    media.connections.truncate(1);
    media.bandwidths.clear();
    media.key = None;
    media.attributes.clear();
}

fn reject_is_needed(session: &SdpSession, remote: &SdpSession) -> bool {
    for (index, local_media) in session.media.iter().enumerate() {
        let remote_media = remote.media.get(index);
        match remote_media {
            Some(remote_media) if remote_media.rejected => {
                if !local_media.rejected {
                    return true;
                }
            }
            Some(remote_media) => {
                let remote_receives = remote_media.mode.contains(SdpMode::RECVONLY);
                let local_sends = local_media.mode.contains(SdpMode::SENDONLY);
                if remote_receives != local_sends {
                    return true;
                }
            }
            None => return true,
        }
    }
    false
}

fn reject_media(session: &mut SdpSession, remote: &SdpSession) {
    for (index, media) in session.media.iter_mut().enumerate() {
        if remote
            .media
            .get(index)
            .map_or(true, |remote_media| remote_media.rejected)
        {
            reject_existing_media(media);
        }
    }
}

fn is_auxiliary_codec(rtpmap: &SdpRtpmap, auxiliary: Option<&str>) -> bool {
    let Some(auxiliary) = auxiliary else {
        return false;
    };
    if rtpmap.encoding.is_empty() || rtpmap.encoding.len() > auxiliary.len() {
        return false;
    }

    let codec = rtpmap.encoding.as_bytes();
    let haystack = auxiliary.as_bytes();
    let mut start = 0;
    while let Some(relative) =
        su_strcasestr(&auxiliary[start.min(auxiliary.len())..], &rtpmap.encoding)
    {
        let index = start + relative;
        let after = haystack.get(index + codec.len()).copied();
        let before = index
            .checked_sub(1)
            .and_then(|before| haystack.get(before))
            .copied();
        let bad_after = after.is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        let bad_before = before.is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        if !bad_after && !bad_before {
            return true;
        }
        start = index + 1;
        if start >= auxiliary.len() {
            break;
        }
    }
    false
}

fn soa_media_uses_rtp(media: &SdpMedia) -> bool {
    sdp_media_uses_rtp(media) || media.proto == sofia_sdp::SdpProto::ExtendedRtp
}

fn effective_proto_name(media: &SdpMedia) -> &str {
    if !media.proto_name.is_empty() {
        return media.proto_name.as_str();
    }
    match media.proto {
        sofia_sdp::SdpProto::Tcp => "tcp",
        sofia_sdp::SdpProto::Udp => "udp",
        sofia_sdp::SdpProto::Rtp => "RTP/AVP",
        sofia_sdp::SdpProto::Srtp => "RTP/SAVP",
        sofia_sdp::SdpProto::Udptl => "udptl",
        sofia_sdp::SdpProto::Msrp => "TCP/MSRP",
        sofia_sdp::SdpProto::Msrps => "TCP/TLS/MSRP",
        sofia_sdp::SdpProto::ExtendedSrtp => "RTP/SAVPF",
        sofia_sdp::SdpProto::ExtendedRtp => "RTP/AVPF",
        sofia_sdp::SdpProto::Tls => "tls",
        sofia_sdp::SdpProto::Any => "*",
        sofia_sdp::SdpProto::Unknown => "",
    }
}

fn soa_media_match_with(a: &SdpMedia, b: &SdpMedia) -> bool {
    if !sdp_media_match_with(a, b) {
        return false;
    }
    if a.proto == sofia_sdp::SdpProto::Any || b.proto == sofia_sdp::SdpProto::Any {
        return true;
    }
    effective_proto_name(a).eq_ignore_ascii_case(effective_proto_name(b))
}

fn media_has_matching_codec(config: &SoaConfig, query: &SdpMedia, candidate: &SdpMedia) -> bool {
    let auxiliary = if query.media_type == SdpMediaType::Audio && query.rtpmaps.len() > 1 {
        config.tag_audio_aux.as_deref()
    } else {
        None
    };

    candidate.rtpmaps.iter().any(|candidate_map| {
        if is_auxiliary_codec(candidate_map, auxiliary) {
            return false;
        }
        sdp_rtpmap_find_matching(&query.rtpmaps, candidate_map).is_some()
    })
}

fn media_is_compatible_with_remote(
    config: &SoaConfig,
    user_media: &SdpMedia,
    remote_media: &SdpMedia,
) -> bool {
    if !soa_media_match_with(user_media, remote_media) {
        return false;
    }
    !soa_media_uses_rtp(remote_media)
        || config.rtp_mismatch
        || media_has_matching_codec(config, remote_media, user_media)
}

fn matching_media_index(
    config: &SoaConfig,
    available: &[Option<SdpMedia>],
    query: &SdpMedia,
) -> (Option<usize>, bool) {
    let uses_rtp = soa_media_uses_rtp(query);
    let mut mismatch_fallback = None;

    for (index, candidate) in available.iter().enumerate() {
        let Some(candidate) = candidate else {
            continue;
        };
        if !soa_media_match_with(candidate, query) {
            continue;
        }
        if !uses_rtp || media_has_matching_codec(config, query, candidate) {
            return (Some(index), false);
        }
        if mismatch_fallback.is_none() {
            mismatch_fallback = Some(index);
        }
    }

    (mismatch_fallback, true)
}

fn set_rtpmap_payload_types(local: &mut SdpMedia, remote: &SdpMedia) -> usize {
    let mut local_codecs = 0usize;
    let mut common_codecs = 0usize;
    let mut retained = Vec::with_capacity(local.rtpmaps.len());

    for mut rtpmap in std::mem::take(&mut local.rtpmaps) {
        if rtpmap.any {
            continue;
        }
        local_codecs += 1;
        if sdp_rtpmap_find_matching(&remote.rtpmaps, &rtpmap).is_some() {
            common_codecs += 1;
        } else {
            rtpmap.any = true;
        }
        retained.push(rtpmap);
    }
    local.rtpmaps = retained;

    if local_codecs == common_codecs {
        return common_codecs;
    }

    let mut dynamic = [false; 128];
    for rtpmap in &local.rtpmaps {
        if !rtpmap.any {
            dynamic[usize::from(rtpmap.pt)] = true;
        }
    }
    for rtpmap in &remote.rtpmaps {
        dynamic[usize::from(rtpmap.pt)] = true;
    }

    let mut final_rtpmaps = Vec::with_capacity(local.rtpmaps.len());
    for mut rtpmap in std::mem::take(&mut local.rtpmaps) {
        if !rtpmap.any {
            final_rtpmaps.push(rtpmap);
            continue;
        }
        rtpmap.any = false;
        let mut pt = usize::from(rtpmap.pt);
        if dynamic[pt] {
            pt = (96..128).find(|pt| !dynamic[*pt]).unwrap_or(128);
            if pt == 128 {
                pt = (0..128)
                    .find(|pt| static_rtpmap(*pt as u8).is_none() && !dynamic[*pt])
                    .unwrap_or(128);
            }
            if pt == 128 {
                pt = (0..128).find(|pt| !dynamic[*pt]).unwrap_or(128);
            }
            if pt == 128 {
                continue;
            }
            rtpmap.pt = pt as u8;
            rtpmap.predef = false;
        }
        dynamic[pt] = true;
        final_rtpmaps.push(rtpmap);
    }
    local.rtpmaps = final_rtpmaps;

    common_codecs
}

fn sort_rtpmaps(
    rtpmaps: &mut Vec<SdpRtpmap>,
    remote: &[SdpRtpmap],
    auxiliary: Option<&str>,
) -> usize {
    let auxiliary = if remote.len() == 1 { None } else { auxiliary };
    let mut input = std::mem::take(rtpmaps);
    let mut sorted = Vec::new();
    let mut auxiliary_codecs = Vec::new();
    let mut common = 0usize;

    for remote_map in remote {
        if input.is_empty() {
            break;
        }
        let Some(index) = input
            .iter()
            .position(|local_map| sdp_rtpmap_match(remote_map, local_map))
        else {
            continue;
        };
        let local_map = input.remove(index);
        if is_auxiliary_codec(remote_map, auxiliary) {
            auxiliary_codecs.push(local_map);
        } else {
            common += 1;
            sorted.push(local_map);
        }
    }

    sorted.extend(auxiliary_codecs);
    sorted.extend(input);
    *rtpmaps = sorted;
    common
}

fn select_rtpmaps(
    rtpmaps: &mut Vec<SdpRtpmap>,
    remote: &[SdpRtpmap],
    auxiliary: Option<&str>,
    select_single: bool,
) -> usize {
    let input = std::mem::take(rtpmaps);
    let mut selected = Vec::new();
    let mut auxiliary_codecs = Vec::new();
    let mut common = 0usize;

    for rtpmap in input {
        if is_auxiliary_codec(&rtpmap, auxiliary) {
            auxiliary_codecs.push(rtpmap);
        } else if !(select_single && common > 0)
            && sdp_rtpmap_find_matching(remote, &rtpmap).is_some()
        {
            common += 1;
            selected.push(rtpmap);
        }
    }

    selected.extend(auxiliary_codecs);
    *rtpmaps = selected;
    common
}

fn media_upgrade_rtpmaps(config: &SoaConfig, local: &mut SdpMedia, remote: &SdpMedia) -> usize {
    let common = set_rtpmap_payload_types(local, remote);
    let auxiliary = if remote.media_type == SdpMediaType::Audio {
        config.tag_audio_aux.as_deref()
    } else {
        None
    };

    if config.rtp_sort == SoaRtpSort::Remote
        || (config.rtp_sort == SoaRtpSort::Default && remote.mode == SdpMode::RECVONLY)
    {
        sort_rtpmaps(&mut local.rtpmaps, &remote.rtpmaps, auxiliary);
    }

    if common != 0 && config.select_codecs {
        match config.rtp_select {
            SoaRtpSelect::Single => {
                select_rtpmaps(&mut local.rtpmaps, &remote.rtpmaps, auxiliary, true);
            }
            SoaRtpSelect::Common => {
                select_rtpmaps(&mut local.rtpmaps, &remote.rtpmaps, auxiliary, false);
            }
            SoaRtpSelect::All => {}
        }
    }

    common
}

fn session_upgrade_rtpmaps(config: &SoaConfig, session: &mut SdpSession, remote: &SdpSession) {
    for (index, media) in session.media.iter_mut().enumerate() {
        let Some(remote_media) = remote.media.get(index) else {
            break;
        };
        if !media.rejected && soa_media_uses_rtp(media) {
            media_upgrade_rtpmaps(config, media, remote_media);
        }
    }
}

type MediaMappings = (Vec<Option<usize>>, Vec<Option<usize>>);

fn sdp_upgrade(
    config: &SoaConfig,
    previous_user_to_session: &[Option<usize>],
    session: &mut SdpSession,
    user: &SdpSession,
    remote: Option<&SdpSession>,
) -> Result<MediaMappings, SoaError> {
    let session_count = session.media.len();
    let user_count = user.media.len();
    let remote_count = remote.map_or(0, |remote| remote.media.len());
    let max_count = if remote.is_none() {
        session_count + user_count
    } else {
        session_count.max(remote_count)
    };

    let old_media = session.media.clone();
    let mut session_slots: Vec<Option<SdpMedia>> = vec![None; max_count];
    let mut user_slots: Vec<Option<SdpMedia>> = user.media.iter().cloned().map(Some).collect();
    let mut user_to_session = vec![U2S_NOT_USED; user_count];
    let mut session_to_user = vec![U2S_NOT_USED; max_count];

    if config.ordered_user {
        for (user_index, previous_session_index) in previous_user_to_session.iter().enumerate() {
            let Some(session_index) = previous_session_index else {
                continue;
            };
            if user_index >= user_count || *session_index >= session_count {
                continue;
            }
            if session_slots[*session_index].is_none() && user_slots[user_index].is_some() {
                session_slots[*session_index] = user_slots[user_index].take();
                user_to_session[user_index] = Some(*session_index);
                session_to_user[*session_index] = Some(user_index);
            }
        }
    }

    if let Some(remote) = remote {
        for (index, remote_media) in remote.media.iter().enumerate() {
            if session_slots[index].is_some() && !remote_media.rejected {
                let preseeded_incompatible = {
                    let media = session_slots[index].as_ref().expect("slot checked above");
                    !media_is_compatible_with_remote(config, media, remote_media)
                };
                if preseeded_incompatible {
                    let previous_user = session_to_user[index];
                    let media = session_slots[index].take();
                    session_to_user[index] = None;
                    if let Some(user_index) = previous_user {
                        user_to_session[user_index] = None;
                        if user_slots[user_index].is_none() {
                            user_slots[user_index] = media;
                        }
                    }
                }
            }

            if session_slots[index].is_none() {
                let (matching_index, codec_mismatch) = if remote_media.rejected {
                    (None, false)
                } else {
                    matching_media_index(config, &user_slots, remote_media)
                };

                let Some(user_index) = matching_index else {
                    session_slots[index] = Some(make_rejected_media(remote_media, false));
                    continue;
                };

                if codec_mismatch && !config.rtp_mismatch {
                    let user_media = user_slots[user_index]
                        .as_ref()
                        .expect("matching index always denotes available media");
                    let mut rejected = make_rejected_media(user_media, true);
                    set_rtpmap_payload_types(&mut rejected, remote_media);
                    session_slots[index] = Some(rejected);
                    continue;
                }

                session_slots[index] = user_slots[user_index].take();
                user_to_session[user_index] = Some(index);
                session_to_user[index] = Some(user_index);
            }

            if soa_media_uses_rtp(remote_media) {
                if let Some(media) = session_slots[index].as_mut() {
                    media_upgrade_rtpmaps(config, media, remote_media);
                }
            }
        }
    } else {
        if config.ordered_user {
            if !config.reuse_rejected {
                for index in 0..session_count {
                    if session_slots[index].is_none() {
                        session_slots[index] = Some(make_rejected_media(&old_media[index], false));
                    }
                }
            }

            for user_index in 0..user_count {
                if user_slots[user_index].is_none() {
                    continue;
                }
                if let Some(session_index) = session_slots.iter().position(Option::is_none) {
                    session_slots[session_index] = user_slots[user_index].take();
                    user_to_session[user_index] = Some(session_index);
                    session_to_user[session_index] = Some(user_index);
                }
            }
        }

        for index in 0..session_count {
            if session_slots[index].is_some() {
                continue;
            }
            let (matching_index, _) = matching_media_index(config, &user_slots, &old_media[index]);
            if let Some(user_index) = matching_index {
                session_slots[index] = user_slots[user_index].take();
                user_to_session[user_index] = Some(index);
                session_to_user[index] = Some(user_index);
            } else {
                session_slots[index] = Some(make_rejected_media(&old_media[index], false));
            }
        }

        let mut append_index = session_count;
        for user_index in 0..user_count {
            if user_slots[user_index].is_none() {
                continue;
            }
            if append_index >= max_count {
                return Err(SoaError::internal("media slot mapping overflow"));
            }
            session_slots[append_index] = user_slots[user_index].take();
            user_to_session[user_index] = Some(append_index);
            session_to_user[append_index] = Some(user_index);
            append_index += 1;
        }
    }

    let mut media = Vec::new();
    let mut final_count = 0usize;
    for slot in session_slots {
        let Some(slot) = slot else {
            break;
        };
        media.push(slot);
        final_count += 1;
    }
    session.media = media;
    session_to_user.truncate(final_count);

    for (user_index, session_index) in user_to_session.iter().enumerate() {
        if let Some(session_index) = session_index {
            if *session_index >= final_count || session_to_user[*session_index] != Some(user_index)
            {
                return Err(SoaError::internal(
                    "inconsistent user-to-session media mapping",
                ));
            }
        }
    }

    Ok((user_to_session, session_to_user))
}

fn mode_set(
    user: &SdpSession,
    session_to_user: &[Option<usize>],
    session: &mut SdpSession,
    remote: Option<&SdpSession>,
    hold: Option<&str>,
    dry_run: bool,
) -> bool {
    let mut changed = false;
    let hold_all = hold == Some("*");
    let inactive_all = hold == Some("#");

    for (index, media) in session.media.iter_mut().enumerate() {
        if media.rejected {
            continue;
        }

        let user_media = session_to_user
            .get(index)
            .copied()
            .flatten()
            .and_then(|user_index| user.media.get(user_index));

        let Some(user_media) = user_media else {
            if dry_run {
                return true;
            }
            changed = true;
            media.rejected = true;
            media.mode = SdpMode::INACTIVE;
            media.port = 0;
            continue;
        };

        let remote_media = remote.and_then(|remote| remote.media.get(index));
        let mut send_mode = if user_media.mode != SdpMode::INACTIVE {
            if user_media.mode.contains(SdpMode::SENDONLY) {
                SdpMode::SENDONLY
            } else {
                SdpMode::INACTIVE
            }
        } else {
            SdpMode::INACTIVE
        };
        if let Some(remote_media) = remote_media {
            if !remote_media.mode.contains(SdpMode::RECVONLY) {
                send_mode = SdpMode::INACTIVE;
            }
        }

        let mut receive_mode = if user_media.mode.contains(SdpMode::RECVONLY) {
            SdpMode::RECVONLY
        } else {
            SdpMode::INACTIVE
        };
        if let Some(remote_media) = remote_media {
            if !remote_media.mode.contains(SdpMode::SENDONLY) {
                receive_mode = SdpMode::INACTIVE;
            }
        }

        if remote_media.is_some_and(|remote_media| remote_media.mode == SdpMode::INACTIVE)
            || inactive_all
        {
            send_mode = SdpMode::INACTIVE;
            receive_mode = SdpMode::INACTIVE;
        } else if hold_all {
            receive_mode = SdpMode::INACTIVE;
        } else if let Some(hold) = hold {
            if let Some(position) = su_strcasestr(hold, &media.type_name) {
                receive_mode = SdpMode::INACTIVE;
                let after_type = &hold[position + media.type_name.len()..];
                let after_space = after_type.trim_start_matches([' ', '\t']);
                if let Some(after_equals) = after_space.strip_prefix('=') {
                    let value = after_equals.trim_start_matches([' ', '\t']);
                    if value
                        .get(..8)
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("inactive"))
                    {
                        send_mode = SdpMode::INACTIVE;
                        receive_mode = SdpMode::INACTIVE;
                    }
                }
            }
        }

        let mode = send_mode | receive_mode;
        if media.mode != mode {
            if dry_run {
                return true;
            }
            changed = true;
            media.mode = mode;
        }
    }

    changed
}

fn parse_ip_address(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    if host_is_ip6_reference(text) && text.len() >= 2 {
        return text[1..text.len() - 1]
            .parse::<Ipv6Addr>()
            .ok()
            .map(IpAddr::V6);
    }
    text.parse::<IpAddr>().ok()
}

fn connection_from_ip(ip: IpAddr) -> SdpConnection {
    let (addr_type, address) = match ip {
        IpAddr::V4(ip) => (sofia_sdp::SdpAddrType::Ip4, ip.to_string()),
        IpAddr::V6(ip) => (sofia_sdp::SdpAddrType::Ip6, ip.to_string()),
    };
    SdpConnection {
        net_type: sofia_sdp::SdpNetType::Internet,
        addr_type,
        address,
        ttl: 0,
        multicast: false,
        groups: 1,
    }
}

fn family_weights(af: SoaAddressFamily) -> (u8, u8) {
    match af {
        SoaAddressFamily::Any => (1, 1),
        SoaAddressFamily::Ip4Only => (1, 0),
        SoaAddressFamily::Ip6Only => (0, 1),
        SoaAddressFamily::Ip4Ip6 => (2, 1),
        SoaAddressFamily::Ip6Ip4 => (1, 2),
    }
}

fn weight_for(ip: IpAddr, weights: (u8, u8)) -> u8 {
    match ip {
        IpAddr::V4(_) => weights.0,
        IpAddr::V6(_) => weights.1,
    }
}

fn configured_addresses(configured: &str) -> Vec<IpAddr> {
    configured
        .split([',', ' ', '\t'])
        .filter_map(parse_ip_address)
        .collect()
}

fn session_family_hint(
    session: Option<&SdpSession>,
    current: Option<&SdpConnection>,
) -> Option<bool> {
    fn is_v4(connection: &SdpConnection) -> Option<bool> {
        match connection.addr_type {
            sofia_sdp::SdpAddrType::Ip4 => Some(true),
            sofia_sdp::SdpAddrType::Ip6 => Some(false),
            sofia_sdp::SdpAddrType::Unknown => {
                parse_ip_address(&connection.address).map(|ip| ip.is_ipv4())
            }
        }
    }

    if let Some(session) = session {
        if let Some(connection) = session.connection.as_ref() {
            if let Some(v4) = is_v4(connection) {
                return Some(v4);
            }
        }
        let mut v4_seen = false;
        let mut v6_seen = false;
        for media in &session.media {
            if media.rejected {
                continue;
            }
            for connection in &media.connections {
                match is_v4(connection) {
                    Some(true) => v4_seen = true,
                    Some(false) => v6_seen = true,
                    None => {}
                }
            }
        }
        if v4_seen != v6_seen {
            return Some(v4_seen);
        }
    }
    current.and_then(is_v4)
}

fn choose_weighted_address(
    candidates: impl IntoIterator<Item = IpAddr>,
    weights: (u8, u8),
) -> Option<IpAddr> {
    let mut best = None;
    let mut best_weight = 0;
    for ip in candidates {
        let weight = weight_for(ip, weights);
        if weight > best_weight {
            best = Some(ip);
            best_weight = weight;
        }
    }
    best
}

fn choose_local_connection(
    config: &SoaConfig,
    current: Option<&SdpConnection>,
    session: Option<&SdpSession>,
) -> Result<SdpConnection, SoaError> {
    let mut weights = family_weights(config.af);
    if weights.0 != 0 && weights.1 != 0 {
        if let Some(v4_hint) = session_family_hint(session, current) {
            if v4_hint {
                weights = (2, 1);
            } else {
                weights = (1, 2);
            }
        }
    }

    let interfaces = sofia_su::net::local_interfaces().map_err(|error| {
        SoaError::internal(format!("local interface enumeration failed: {error}"))
    })?;
    let interface_addresses: Vec<IpAddr> = interfaces
        .iter()
        .filter(|info| info.scope != sofia_su::net::AddressScope::Link)
        .map(|info| info.address)
        .collect();
    let is_local = |ip: IpAddr| interface_addresses.contains(&ip);

    if let Some(configured) = config.local_address.as_deref() {
        // A single application-supplied literal is used verbatim. This is
        // upstream's SOATAG_ADDRESS() behavior and intentionally permits
        // public/NAT addresses that are not assigned to a local interface.
        if host_is_ip4_address(configured)
            || host_is_ip6_address(configured)
            || host_is_ip6_reference(configured)
        {
            if let Some(ip) = parse_ip_address(configured) {
                return Ok(connection_from_ip(ip));
            }
        }

        let listed = configured_addresses(configured);
        if let Some(ip) =
            choose_weighted_address(listed.iter().copied().filter(|ip| is_local(*ip)), weights)
        {
            return Ok(connection_from_ip(ip));
        }

        if let Some(session) = session {
            let mut in_session = Vec::new();
            if let Some(connection) = session.connection.as_ref() {
                if let Some(ip) = parse_ip_address(&connection.address) {
                    if listed.contains(&ip) {
                        in_session.push(ip);
                    }
                }
            }
            for media in &session.media {
                if media.rejected {
                    continue;
                }
                for connection in &media.connections {
                    if let Some(ip) = parse_ip_address(&connection.address) {
                        if listed.contains(&ip) {
                            in_session.push(ip);
                        }
                    }
                }
            }
            if let Some(ip) = choose_weighted_address(in_session, weights) {
                return Ok(connection_from_ip(ip));
            }
        }

        // Like upstream, fall back to a listed literal even when it is not a
        // local interface address. The family preference still selects the
        // best entry in the list.
        if let Some(ip) = choose_weighted_address(listed, weights) {
            return Ok(connection_from_ip(ip));
        }
    }

    if let Some(connection) = current.filter(|connection| valid_connection(connection)) {
        if let Some(ip) = parse_ip_address(&connection.address) {
            if is_local(ip) && weight_for(ip, weights) != 0 {
                return Ok(connection.clone());
            }
        }
    }

    if let Some(session) = session {
        if let Some(connection) = session.connection.as_ref().filter(|c| valid_connection(c)) {
            if let Some(ip) = parse_ip_address(&connection.address) {
                if is_local(ip) && weight_for(ip, weights) != 0 {
                    return Ok(connection.clone());
                }
            }
        }

        let mut media_addresses = Vec::new();
        for media in &session.media {
            if media.rejected {
                continue;
            }
            for connection in &media.connections {
                if valid_connection(connection) {
                    if let Some(ip) = parse_ip_address(&connection.address) {
                        if is_local(ip) {
                            media_addresses.push(ip);
                        }
                    }
                }
            }
        }
        if let Some(ip) = choose_weighted_address(media_addresses, weights) {
            return Ok(connection_from_ip(ip));
        }

        if let Some(origin) = session.origin.as_ref() {
            if valid_connection(&origin.address) {
                if let Some(ip) = parse_ip_address(&origin.address.address) {
                    if is_local(ip) && weight_for(ip, weights) != 0 {
                        return Ok(origin.address.clone());
                    }
                }
            }
        }
    }

    if let Some(ip) = choose_weighted_address(interface_addresses, weights) {
        return Ok(connection_from_ip(ip));
    }

    Err(SoaError::NoLocalAddress)
}
