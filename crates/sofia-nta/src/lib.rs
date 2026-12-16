//! SIP transaction engine.
//!
//! `sofia-nta` is the safe Rust port of Sofia-SIP's `nta` transaction layer.
//! It implements RFC 3261 client and server transaction state machines,
//! RFC 3262 reliable provisional responses, RFC 3263 target resolution and
//! failover, dialog routing legs, stateless forwarding helpers, and incoming
//! request validation helpers on top of `sofia-tport` and `sofia-sresolv`.

#![forbid(unsafe_code)]

pub mod agent;
pub mod branch;
pub mod check;
pub mod config;
pub mod error;
pub mod incoming;
pub mod leg;
pub mod outgoing;
pub mod stateless;
mod types;

pub use agent::{NtaAgent, NtaEvent};
pub use check::{
    check_accept, check_method, check_required, check_session_content, check_session_expires,
    check_supported, SessionExpiresCheck,
};
pub use config::{NtaConfig, TransactionTimerOverrides};
pub use error::{NtaError, Result};
pub use incoming::{IncomingHandle, ReliableProvisional, ServerTransactionState};
pub use leg::{Leg, LegId, LegTable};
pub use outgoing::{
    build_ack, build_cancel, ClientTransactionState, OutgoingEvent, OutgoingHandle,
    TerminationReason,
};
pub use types::{MessageTransport, OutboundTarget};
