//! SIP event notification agent.
//!
//! This crate ports Sofia-SIP's NEA event-notification architecture to safe
//! Rust. It provides RFC 3265/RFC 6665 subscription state machinery, event
//! package payload views, a notifier server, and an event subscriber client on
//! top of `sofia-nta`.

#![forbid(unsafe_code)]

pub mod error;
pub mod event;
pub mod server;
pub mod state;
pub mod subscriber;
mod util;

pub use error::{NeaError, Result};
pub use event::{
    default_content_type, EventPackage, EventUpdate, EventView, NeaEvent, PayloadAudience,
};
pub use server::{
    Authorization, AuthorizationPolicy, NeaServer, NeaServerConfig, NeaSubNode, ServerEvent,
    WatcherAuthorizer, WatcherInfo,
};
pub use state::{SubState, SubscriptionState, TerminationReason};
pub use subscriber::{
    NeaClient, NeaClientConfig, NeaSubscription, SubscribeKind, SubscribeRequest, SubscriberEvent,
    SubscriberNotification, NEA_DEFAULT_EXPIRES,
};
