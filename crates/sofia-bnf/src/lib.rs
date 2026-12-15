//! Low-level grammar and parser primitives ported from Sofia-SIP `bnf`.
//!
//! The crate is byte-oriented because SIP, HTTP, and URI grammars are defined
//! in terms of octets rather than Unicode scalar values. Public span functions
//! accept common string and byte-slice inputs through [`BnfInput`] and return
//! prefix lengths in bytes.
//!
//! Upstream C scanner functions canonize IP addresses and strip selected
//! trailing domain dots in place. The corresponding Rust functions accept
//! mutable byte slices and preserve that wire-visible behavior without unsafe
//! code. See [`ScanOutcome`] for the exact mutation model.

#![forbid(unsafe_code)]

mod classes;
mod host;
mod input;
mod spans;

pub use classes::*;
pub use host::*;
pub use input::BnfInput;
pub use spans::*;
