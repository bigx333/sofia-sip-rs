//! High-level SIP user-agent API.
//!
//! `sofia-nua` is the safe Rust port of Sofia-SIP's high-level user-agent
//! layer. It combines the transaction engine in `sofia-nta`, the SDP
//! offer/answer machine in `sofia-soa`, Digest authentication in
//! `sofia-iptsec`, and the event-state vocabulary of `sofia-nea` into one
//! asynchronous user-agent API.
//!
//! The implementation covers SIP INVITE sessions (including re-INVITE,
//! UPDATE, PRACK, CANCEL, BYE, and RFC 4028 refresh), registration with
//! authentication and refresh, SIMPLE methods, event subscriptions,
//! referrals, and RFC 3903 publication.

#![forbid(unsafe_code)]

mod client;
pub mod config;
pub mod dialog;
pub mod error;
pub mod event;
pub mod handle;
pub mod options;
pub mod outbound;
pub mod register;
mod server;
pub mod session;
pub mod simple;
pub mod ua;
pub(crate) mod util;

pub use config::NuaConfig;
pub use dialog::{DialogState, DialogUsage};
pub use error::{NuaError, Result};
pub use event::{AuthenticateEvent, CallState, ErrorEvent, EventEnvelope, NuaEvent, StateEvent};
pub use handle::NuaHandle;
pub use options::RequestOptions;
pub use outbound::OutboundConfig;
pub use register::RegistrationState;
pub use session::{CallSession, SessionRefresher, SessionTimerState};
pub use ua::Nua;

pub use sofia_iptsec::AuthCredentials;
