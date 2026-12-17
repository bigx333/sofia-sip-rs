//! Generic HTTP/SIP authentication headers.
//!
//! This module models the common header-body syntax used by
//! `Authorization`, `Proxy-Authorization`, `WWW-Authenticate`, and
//! `Proxy-Authenticate` in upstream `msg_auth.c`.

use sofia_bnf::{is_lws, span_token};

use crate::error::{MsgError, Result};
use crate::parser_util::{msg_commalist_d, MsgParam};

/// Parsed authentication scheme and comma-separated credential or challenge
/// parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MsgAuth {
    /// Authentication scheme token, preserving wire case.
    pub scheme: Vec<u8>,
    /// Canonical comma-list items. Quoted values retain their wire quoting.
    pub params: Vec<MsgParam>,
}

impl MsgAuth {
    /// Creates an authentication value from a scheme token and parameters.
    pub fn new(scheme: impl Into<Vec<u8>>, params: Vec<MsgParam>) -> Self {
        Self {
            scheme: scheme.into(),
            params,
        }
    }

    /// Parses an authentication header body.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let (auth, consumed) = msg_auth_d(input)?;
        if consumed != trim_trailing_nul_len(input) {
            return Err(MsgError::TrailingInput);
        }
        Ok(auth)
    }

    /// Encodes using a comma followed by one space between parameters.
    pub fn encode(&self) -> Vec<u8> {
        msg_auth_e(self, false)
    }

    /// Encodes using compact commas without spaces between parameters.
    pub fn encode_compact(&self) -> Vec<u8> {
        msg_auth_e(self, true)
    }

    /// Returns the scheme as UTF-8 when it is valid UTF-8.
    pub fn scheme_str(&self) -> Result<&str> {
        std::str::from_utf8(&self.scheme).map_err(|_| MsgError::InvalidUtf8 {
            context: "authentication scheme",
        })
    }
}

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

fn trim_trailing_nul_len(input: &[u8]) -> usize {
    input.iter().position(|&b| b == 0).unwrap_or(input.len())
}

/// Parses an authentication header body using upstream `msg_auth_d()` rules.
///
/// The returned consumed count includes whitespace following the scheme and
/// all input belonging to the parameter list.
pub fn msg_auth_d(input: &[u8]) -> Result<(MsgAuth, usize)> {
    let input = match input.iter().position(|&b| b == 0) {
        Some(nul) => &input[..nul],
        None => input,
    };

    // Unlike msg_token_d(), upstream msg_auth_d() uses skip_token() and then
    // consumes exactly one whitespace byte itself. The comma-list parser is
    // responsible for any remaining linear whitespace.
    let scheme_len = span_token(input);
    if scheme_len == 0 {
        return Err(MsgError::InvalidToken);
    }
    let scheme = &input[..scheme_len];
    let mut pos = scheme_len;
    if !is_lws(byte_at(input, pos)) {
        return Err(MsgError::InvalidToken);
    }
    pos += 1;

    let (params, params_consumed) = msg_commalist_d(&input[pos..])?;
    pos += params_consumed;

    Ok((
        MsgAuth {
            scheme: scheme.to_vec(),
            params,
        },
        pos,
    ))
}

/// Encodes an authentication header body.
pub fn msg_auth_e(auth: &MsgAuth, compact: bool) -> Vec<u8> {
    let mut out = auth.scheme.clone();
    if !auth.params.is_empty() {
        out.push(b' ');
        for (index, param) in auth.params.iter().enumerate() {
            if index > 0 {
                out.push(b',');
                if !compact {
                    out.push(b' ');
                }
            }
            out.extend_from_slice(param);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_auth_vector() {
        let input =
            b"Basic foo = \"bar==\" ,, bar=baari,baz=\"bof,\\\\ \\\" baff\", base\t64/ - is== ,,";
        let (auth, consumed) = msg_auth_d(input).unwrap();
        assert_eq!(consumed, input.len());
        assert_eq!(auth.scheme, b"Basic");
        assert_eq!(
            auth.params
                .iter()
                .map(|param| param.as_slice())
                .collect::<Vec<_>>(),
            vec![
                &b"foo=\"bar==\""[..],
                &b"bar=baari"[..],
                &b"baz=\"bof,\\\\ \\\" baff\""[..],
                &b"base 64/- is=="[..],
            ]
        );
    }

    #[test]
    fn encodes_auth_compact_and_spaced() {
        let auth = MsgAuth::new(
            b"Digest".to_vec(),
            vec![
                MsgParam::from_slice(b"realm=\"example\""),
                MsgParam::from_slice(b"nonce=abc"),
            ],
        );
        assert_eq!(auth.encode(), b"Digest realm=\"example\", nonce=abc");
        assert_eq!(auth.encode_compact(), b"Digest realm=\"example\",nonce=abc");
    }

    #[test]
    fn scheme_requires_whitespace_but_list_may_be_empty() {
        assert!(msg_auth_d(b"Basic").is_err());
        let (auth, consumed) = msg_auth_d(b"Basic ").unwrap();
        assert_eq!(consumed, 6);
        assert!(auth.params.is_empty());
    }
}
