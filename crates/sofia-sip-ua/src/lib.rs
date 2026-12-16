//! Umbrella crate for the Rust port of the Sofia SIP user-agent stack.
//!
//! `sofia-sip-ua` aggregates the eighteen library crates ported from
//! `libsofia-sip-ua` in [`freeswitch/sofia-sip`](https://github.com/freeswitch/sofia-sip)
//! at upstream commit `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`. Depending on
//! this crate is the convenient way to embed the complete stack; applications
//! that need a smaller dependency graph can depend on the individual crates
//! instead.
//!
//! # Layer overview
//!
//! - [`su`], [`ipt`], [`features`], and [`bnf`] provide platform primitives,
//!   encodings, feature metadata, and grammar helpers.
//! - [`url`], [`msg`], [`sip`], [`http`], and [`sdp`] provide typed URI,
//!   message, protocol-header, and session-description representations.
//! - [`sresolv`], [`stun`], and [`tport`] provide DNS resolution, NAT
//!   discovery, and UDP/TCP/TLS/WebSocket transports.
//! - [`nta`], [`nth`], [`nea`], [`iptsec`], and [`soa`] provide the SIP and
//!   HTTP transaction engines, event subscriptions, authentication, and SDP
//!   offer/answer negotiation.
//! - [`nua`] is the high-level asynchronous user-agent API for registration,
//!   calls, in-dialog requests, messaging, publication, and subscriptions.
//!
//! # Prelude
//!
//! Most applications start with [`prelude`]:
//!
//! ```no_run
//! use sofia_sip_ua::prelude::*;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let mut config = NuaConfig::default();
//! config.from_uri = "sip:alice@example.com".to_owned();
//! let (ua, mut events) = Nua::start(config).await?;
//!
//! let call = ua.handle("sip:bob@example.com");
//! call.invite(Default::default()).await?;
//! # drop(events);
//! ua.shutdown().await?;
//! # Ok(())
//! # }
//! ```
//!
//! All implementation code in the workspace is safe Rust; this crate forbids
//! unsafe code and re-exports the safe public APIs without changing their
//! semantics.

#![forbid(unsafe_code)]

pub use sofia_bnf as bnf;
pub use sofia_features as features;
pub use sofia_http as http;
pub use sofia_ipt as ipt;
pub use sofia_iptsec as iptsec;
pub use sofia_msg as msg;
pub use sofia_nea as nea;
pub use sofia_nta as nta;
pub use sofia_nth as nth;
pub use sofia_nua as nua;
pub use sofia_sdp as sdp;
pub use sofia_sip as sip;
pub use sofia_soa as soa;
pub use sofia_sresolv as sresolv;
pub use sofia_stun as stun;
pub use sofia_su as su;
pub use sofia_tport as tport;
pub use sofia_url as url;

/// Commonly used user-facing types from across the stack.
///
/// The prelude intentionally contains types rather than glob-importing whole
/// modules, so method-specific names remain available through their layer
/// modules (for example [`nea::EventPackage`] or [`sdp::SdpParseFlags`]).
pub mod prelude {
    pub use crate::http::HttpMessage;
    pub use crate::iptsec::{AuthClient, AuthCredentials, AuthModule};
    pub use crate::nea::{
        Authorization, AuthorizationPolicy, EventPackage, EventUpdate, NeaClient, NeaClientConfig,
        NeaServer, NeaServerConfig, ServerEvent, SubState, SubscribeKind, SubscribeRequest,
        SubscriberEvent,
    };
    pub use crate::nta::{NtaAgent, NtaConfig};
    pub use crate::nth::{NthClient, NthClientConfig, NthServer, NthServerConfig};
    pub use crate::nua::{CallState, Nua, NuaConfig, NuaEvent, NuaHandle, RequestOptions};
    pub use crate::sdp::SdpSession as SessionDescription;
    pub use crate::sip::SipMessage;
    pub use crate::soa::SoaSession;
    pub use crate::sresolv::{SresConfig, SresResolver, SresSipResolver as SipResolver};
    pub use crate::stun::{StunClient, StunClientConfig, StunMiniServer, StunMiniServerConfig};
    pub use crate::tport::{TpName, TportConfig, TportManager, TransportProtocol};
    pub use crate::url::Url;
}
