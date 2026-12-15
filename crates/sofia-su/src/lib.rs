//! Core utility primitives for the Rust port of Sofia SIP.
//!
//! This crate ports the lower-level `libsofia-sip-ua/su` facilities into
//! safe, idiomatic Rust.  The upstream C library mixes a number of small
//! utility subsystems; the modules in this crate keep those subsystems
//! separate while using Rust types and ownership instead of the C memory
//! home, tagged-varargs, and event-loop APIs.
//!
//! The implementation is based on `freeswitch/sofia-sip` commit
//! `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`.

#![forbid(unsafe_code)]

pub mod error;
pub mod log;
pub mod md5;
pub mod net;
pub mod reactor;
pub mod string;
pub mod tag;
pub mod time;
pub mod uniqueid;

pub use error::{Result, SuError};
pub use log::SuLogLevel;
pub use md5::SuMd5;
pub use net::{AddressScope, LocalInfo};
pub use reactor::{SuRoot, SuTimer, TimerHandle};
pub use string::{BoyerMoore, StrList};
pub use tag::{TagKey, TagList, TagValue, TagValueType};
pub use time::{NtpTime, SuTime};
pub use uniqueid::SuGuid;
