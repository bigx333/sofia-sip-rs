//! HTTP transaction handling.
//!
//! `sofia-nth` is a safe asynchronous Rust port of Sofia-SIP's `nth` HTTP
//! transaction layer. It combines `sofia-http` typed messages with method-aware
//! HTTP/1.x framing, persistent client connections, TLS, hierarchical server
//! sites, automatic response framing, timeouts, and graceful shutdown.
//!
//! The implementation keeps the protocol-visible behavior of upstream
//! `libsofia-sip-ua/nth` while replacing its event-loop and tagged-varargs API
//! with Tokio streams, builder-style client requests, and asynchronous server
//! handler closures. `sofia-tport` supplies the shared rustls configuration
//! and loopback-identity machinery; NTH owns its byte streams directly because
//! correct response framing to `HEAD` requires outbound-method context that
//! the transport crate's protocol-neutral message parser intentionally does
//! not have.

#![forbid(unsafe_code)]

pub mod client;
pub mod config;
pub mod error;
pub mod response;
pub mod server;

mod io;
mod wire;

pub use client::{NthClient, NthEngine, NthRequestBuilder};
pub use config::{NthClientConfig, NthServerConfig};
pub use error::{NthError, Result};
pub use response::NthResponse;
pub use server::{NthHandler, NthHandlerFuture, NthRequest, NthServer, NthSite};
