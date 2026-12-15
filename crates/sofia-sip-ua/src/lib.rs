//! Umbrella crate for the Rust port of Sofia SIP UA.
//!
//! This crate is a Wave 0 placeholder. Implementation modules are ported in
//! later waves and re-exported here for downstream users.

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
