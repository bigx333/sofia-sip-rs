//! Authentication and SIP security helpers.
//!
//! This crate ports the Digest/Basic authentication core of upstream
//! `libsofia-sip-ua/iptsec` into safe Rust. It operates directly on the typed
//! `sofia-sip` and `sofia-http` message representations and does not depend on
//! the transaction-layer API.
//!
//! The implementation intentionally tightens a few upstream behaviors with
//! security or RFC-conformance impact: server nonce keys are random unless
//! explicitly configured, nonce MACs are not truncated, qop nonce-count replay
//! is enforced, and the server requires the response digest URI, algorithm,
//! and qop to match the challenge/request rather than silently accepting
//! downgrades or cross-target credentials.

#![forbid(unsafe_code)]

pub mod basic;
pub mod client;
pub mod digest;
pub mod error;
pub mod module;
mod util;

pub use basic::{auth_basic_credentials, auth_basic_decode, auth_basic_verify};
pub use client::{
    auth_client_add_challenge, auth_client_authenticate_http, auth_client_authenticate_sip,
    AuthClient, AuthCredentials, AuthTarget,
};
pub use digest::{
    auth_digest_a1, auth_digest_a1sess, auth_digest_challenge_from_msg_auth,
    auth_digest_challenge_get, auth_digest_credentials, auth_digest_response,
    auth_digest_response_from_msg_auth, auth_digest_response_get, auth_digest_sessionkey,
    auth_digest_verify, auth_digest_verify_with_a1, auth_unquote, digest_eq_constant_time,
    AuthChallenge, AuthResponse, DigestAlgorithm, Qop,
};
pub use error::{IptsecError, Result};
pub use module::{
    auth_mod_challenge, auth_mod_challenge_at, auth_mod_check_http, auth_mod_check_http_at,
    auth_mod_check_sip, auth_mod_check_sip_at, AuthModule, AuthPasswd, AuthPasswdStore, AuthScheme,
    AuthStatus,
};
