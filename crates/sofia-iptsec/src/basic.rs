//! HTTP/SIP Basic authentication helpers.

use sofia_msg::MsgAuth;

use crate::error::{IptsecError, Result};
use crate::util::constant_time_eq_bytes;

/// Creates a complete Basic authorization value for `username` and `password`.
///
/// The returned string includes the `Basic ` scheme prefix.
#[must_use]
pub fn auth_basic_credentials(username: &str, password: &str) -> String {
    let mut userpass = Vec::with_capacity(username.len() + password.len() + 1);
    userpass.extend_from_slice(username.as_bytes());
    userpass.push(b':');
    userpass.extend_from_slice(password.as_bytes());
    format!("Basic {}", sofia_ipt::base64::encode(&userpass))
}

/// Decodes a Basic authorization header into `(username, password)`.
pub fn auth_basic_decode(auth: &MsgAuth) -> Result<(String, String)> {
    if !auth.scheme.eq_ignore_ascii_case(b"Basic") {
        return Err(IptsecError::InvalidAuthHeader(format!(
            "expected Basic credentials, got {}",
            String::from_utf8_lossy(&auth.scheme)
        )));
    }
    let Some(encoded) = auth.params.first() else {
        return Err(IptsecError::InvalidBasicCredentials);
    };
    let decoded = sofia_ipt::base64::decode(encoded);
    let Some(colon) = decoded.iter().position(|byte| *byte == b':') else {
        return Err(IptsecError::InvalidBasicCredentials);
    };
    let username =
        String::from_utf8(decoded[..colon].to_vec()).map_err(|_| IptsecError::InvalidUtf8 {
            context: "Basic username",
        })?;
    let password =
        String::from_utf8(decoded[colon + 1..].to_vec()).map_err(|_| IptsecError::InvalidUtf8 {
            context: "Basic password",
        })?;
    Ok((username, password))
}

/// Verifies Basic credentials against an expected username and password.
pub fn auth_basic_verify(auth: &MsgAuth, username: &str, password: &str) -> Result<bool> {
    let Some(encoded) = auth.params.first() else {
        return Err(IptsecError::InvalidBasicCredentials);
    };
    if !auth.scheme.eq_ignore_ascii_case(b"Basic") {
        return Err(IptsecError::InvalidAuthHeader(format!(
            "expected Basic credentials, got {}",
            String::from_utf8_lossy(&auth.scheme)
        )));
    }

    let decoded = sofia_ipt::base64::decode(encoded);
    let mut expected = Vec::with_capacity(username.len() + password.len() + 1);
    expected.extend_from_slice(username.as_bytes());
    expected.push(b':');
    expected.extend_from_slice(password.as_bytes());
    Ok(constant_time_eq_bytes(&decoded, &expected))
}
