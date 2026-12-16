//! Command-line utilities ported from the upstream Sofia-SIP `utils` tools.
//!
//! The binary wrappers in `src/bin/` are intentionally thin. Argument
//! normalization, output formatting, DNS/SIP/STUN operations, and loopback
//! integration points live in these library modules so they can be tested
//! without depending on external Internet services.

#![forbid(unsafe_code)]

mod cli_common;
pub mod sip_date;
pub mod sip_dig;
pub mod sip_options;
pub mod stunc;
