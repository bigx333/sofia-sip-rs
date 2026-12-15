//! HTTP methods, protocol versions, request lines, and status lines.

use std::fmt;
use std::str::FromStr;

use sofia_bnf::{is_digit, is_lws, is_unreserved, span_token};
use sofia_msg::msg_firstline_d;
use sofia_url::Url;

use crate::error::{invalid_url, HttpError, Result};

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

fn trim_end_lws(mut value: &[u8]) -> &[u8] {
    while matches!(value.last(), Some(byte) if is_lws(*byte)) {
        value = &value[..value.len() - 1];
    }
    value
}

fn skip_lws(bytes: &[u8], mut pos: usize) -> usize {
    while is_lws(byte_at(bytes, pos)) {
        pos += 1;
    }
    pos
}

/// HTTP request method.
///
/// Well-known methods are canonicalized case-insensitively like upstream
/// `http_method_d()`. Other syntactically valid method names are preserved in
/// [`HttpMethod::Extension`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `HEAD`.
    Head,
    /// `OPTIONS`.
    Options,
    /// `PUT`.
    Put,
    /// `DELETE`.
    Delete,
    /// `TRACE`.
    Trace,
    /// `CONNECT`.
    Connect,
    /// Extension method with its wire capitalization preserved.
    Extension(String),
}

impl HttpMethod {
    /// Parses a complete method token.
    pub fn parse(input: impl AsRef<[u8]>) -> Result<Self> {
        let input = trim_end_lws(input.as_ref());
        if input.is_empty() || !input.iter().copied().all(is_unreserved) {
            return Err(HttpError::InvalidMethod);
        }

        if input.eq_ignore_ascii_case(b"GET") {
            Ok(Self::Get)
        } else if input.eq_ignore_ascii_case(b"POST") {
            Ok(Self::Post)
        } else if input.eq_ignore_ascii_case(b"HEAD") {
            Ok(Self::Head)
        } else if input.eq_ignore_ascii_case(b"OPTIONS") {
            Ok(Self::Options)
        } else if input.eq_ignore_ascii_case(b"PUT") {
            Ok(Self::Put)
        } else if input.eq_ignore_ascii_case(b"DELETE") {
            Ok(Self::Delete)
        } else if input.eq_ignore_ascii_case(b"TRACE") {
            Ok(Self::Trace)
        } else if input.eq_ignore_ascii_case(b"CONNECT") {
            Ok(Self::Connect)
        } else {
            let name = std::str::from_utf8(input).map_err(|_| HttpError::InvalidMethod)?;
            Ok(Self::Extension(name.to_owned()))
        }
    }

    /// Returns the wire representation of this method.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Trace => "TRACE",
            Self::Connect => "CONNECT",
            Self::Extension(name) => name,
        }
    }

    /// Returns true when this is an extension method.
    #[must_use]
    pub fn is_extension(&self) -> bool {
        matches!(self, Self::Extension(_))
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for HttpMethod {
    type Err = HttpError;

    fn from_str(input: &str) -> Result<Self> {
        Self::parse(input.as_bytes())
    }
}

/// HTTP protocol version.
///
/// `Http09` is the empty version string used by upstream for HTTP/0.9 simple
/// requests. Custom versions retain the compacted `token[/token]` form.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum HttpVersion {
    /// HTTP/0.9, represented upstream by an empty string.
    Http09,
    /// HTTP/1.0.
    Http10,
    /// HTTP/1.1.
    #[default]
    Http11,
    /// Another syntactically valid version, compacted around `/` when present.
    Custom(String),
}

impl HttpVersion {
    /// Parses a complete version field. An empty field means HTTP/0.9.
    pub fn parse(input: impl AsRef<[u8]>) -> Result<Self> {
        let input = input.as_ref();
        let (version, consumed) = scan_http_version(input, true)?;
        if consumed != input.len() {
            return Err(HttpError::InvalidVersion);
        }
        Ok(version)
    }

    /// Returns the canonical wire form. HTTP/0.9 is the empty string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Http09 => "",
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
            Self::Custom(version) => version,
        }
    }

    /// Returns true when this is HTTP/0.9's empty version.
    #[must_use]
    pub fn is_http09(&self) -> bool {
        matches!(self, Self::Http09)
    }
}

impl fmt::Display for HttpVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for HttpVersion {
    type Err = HttpError;

    fn from_str(input: &str) -> Result<Self> {
        Self::parse(input.as_bytes())
    }
}

/// Scans one version token or token/token pair and following LWS.
///
/// This is shared with the `Via` parser. It compacts whitespace around the
/// slash, matching upstream `http_version_d()`.
pub(crate) fn scan_http_version(input: &[u8], allow_empty: bool) -> Result<(HttpVersion, usize)> {
    if input.is_empty() {
        return if allow_empty {
            Ok((HttpVersion::Http09, 0))
        } else {
            Err(HttpError::InvalidVersion)
        };
    }

    let first_len = span_token(input);
    if first_len == 0 {
        return Err(HttpError::InvalidVersion);
    }

    let mut pos = first_len;
    pos = skip_lws(input, pos);

    let mut second: Option<&[u8]> = None;
    if byte_at(input, pos) == b'/' {
        pos += 1;
        pos = skip_lws(input, pos);
        let second_len = span_token(&input[pos.min(input.len())..]);
        if second_len == 0 {
            return Err(HttpError::InvalidVersion);
        }
        second = Some(&input[pos..pos + second_len]);
        pos += second_len;
        pos = skip_lws(input, pos);
    }

    let first = &input[..first_len];
    let mut canonical = Vec::with_capacity(first.len() + second.map_or(0, |s| s.len() + 1));
    canonical.extend_from_slice(first);
    if let Some(second) = second {
        canonical.push(b'/');
        canonical.extend_from_slice(second);
    }

    let version = if canonical.eq_ignore_ascii_case(b"HTTP/1.1") {
        HttpVersion::Http11
    } else if canonical.eq_ignore_ascii_case(b"HTTP/1.0") {
        HttpVersion::Http10
    } else {
        let custom = String::from_utf8(canonical).map_err(|_| HttpError::InvalidVersion)?;
        HttpVersion::Custom(custom)
    };

    Ok((version, pos))
}

/// Parsed HTTP request line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequestLine {
    /// Request method.
    pub method: HttpMethod,
    /// Parsed request target URL.
    pub url: Url,
    /// Protocol version. [`HttpVersion::Http09`] encodes as the upstream empty
    /// version string.
    pub version: HttpVersion,
}

impl HttpRequestLine {
    /// Creates a request line from typed parts.
    #[must_use]
    pub fn new(method: HttpMethod, url: Url, version: HttpVersion) -> Self {
        Self {
            method,
            url,
            version,
        }
    }

    /// Parses one request line without its line ending.
    pub fn parse(input: impl AsRef<[u8]>) -> Result<Self> {
        let input = trim_end_lws(input.as_ref());
        let (method, target, version) =
            msg_firstline_d(input).map_err(|_| HttpError::InvalidRequestLine)?;
        if target.is_empty() {
            return Err(HttpError::InvalidRequestLine);
        }

        let method = HttpMethod::parse(method)?;
        let target = std::str::from_utf8(target).map_err(|_| HttpError::InvalidRequestLine)?;
        let url = Url::parse(target).map_err(|source| invalid_url("request target", source))?;
        let version = HttpVersion::parse(version)?;

        Ok(Self {
            method,
            url,
            version,
        })
    }

    /// Encodes the request line without a line ending.
    ///
    /// As in upstream `http_request_e()`, the separator space before the
    /// version is emitted even when HTTP/0.9's version is the empty string.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.method.as_str().as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.url.to_string().as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.version.as_str().as_bytes());
        out
    }
}

/// Parsed HTTP status line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpStatusLine {
    /// Protocol version.
    pub version: HttpVersion,
    /// Numeric status code. Upstream accepts values outside the RFC's
    /// three-digit range, so this is intentionally a `u32`.
    pub status: u32,
    /// Reason phrase bytes with surrounding whitespace removed.
    pub reason: Vec<u8>,
}

impl HttpStatusLine {
    /// Creates a status line from typed parts.
    #[must_use]
    pub fn new(version: HttpVersion, status: u32, reason: impl Into<Vec<u8>>) -> Self {
        Self {
            version,
            status,
            reason: reason.into(),
        }
    }

    /// Parses one status line without its line ending.
    pub fn parse(input: impl AsRef<[u8]>) -> Result<Self> {
        let input = trim_end_lws(input.as_ref());
        let (version, status, reason) =
            msg_firstline_d(input).map_err(|_| HttpError::InvalidStatusLine)?;
        if status.is_empty() || !status.iter().copied().all(is_digit) {
            return Err(HttpError::InvalidStatusLine);
        }

        let mut value = 0u32;
        for &digit in status {
            let digit = u32::from(digit - b'0');
            value = value
                .checked_mul(10)
                .and_then(|value| value.checked_add(digit))
                .ok_or(HttpError::InvalidStatusLine)?;
        }

        Ok(Self {
            version: HttpVersion::parse(version)?,
            status: value,
            reason: reason.to_vec(),
        })
    }

    /// Encodes the status line without a line ending. The status uses a
    /// minimum width of three digits, matching upstream `%03u` formatting.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.version.as_str().as_bytes());
        out.push(b' ');
        out.extend_from_slice(format!("{:03}", self.status).as_bytes());
        out.push(b' ');
        out.extend_from_slice(&self.reason);
        out
    }

    /// Returns the reason phrase as UTF-8 when valid.
    pub fn reason_str(&self) -> Result<&str> {
        std::str::from_utf8(&self.reason).map_err(|_| HttpError::InvalidUtf8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_methods_case_insensitively_and_preserves_extensions() {
        assert_eq!(HttpMethod::parse(b"get").unwrap(), HttpMethod::Get);
        assert_eq!(HttpMethod::parse(b"CONNECT").unwrap(), HttpMethod::Connect);
        assert_eq!(
            HttpMethod::parse(b"MKCOL").unwrap(),
            HttpMethod::Extension("MKCOL".into())
        );
        assert!(HttpMethod::parse(b"BAD METHOD").is_err());
    }

    #[test]
    fn parses_and_compacts_versions() {
        assert_eq!(HttpVersion::parse(b"").unwrap(), HttpVersion::Http09);
        assert_eq!(
            HttpVersion::parse(b"http/1.0").unwrap(),
            HttpVersion::Http10
        );
        assert_eq!(
            HttpVersion::parse(b"HTTP / 1.1").unwrap(),
            HttpVersion::Http11
        );
        assert_eq!(
            HttpVersion::parse(b"HTTP/1.2").unwrap(),
            HttpVersion::Custom("HTTP/1.2".into())
        );
        assert!(HttpVersion::parse(b"HTTP/").is_err());
    }

    #[test]
    fn request_line_upstream_vectors() {
        let line = HttpRequestLine::parse(b"GET / HTTP/1.0").unwrap();
        assert_eq!(line.method, HttpMethod::Get);
        assert_eq!(line.url.to_string(), "/");
        assert_eq!(line.version, HttpVersion::Http10);

        let line = HttpRequestLine::parse(b"GET /foo").unwrap();
        assert_eq!(line.url.to_string(), "/foo");
        assert_eq!(line.version, HttpVersion::Http09);
        assert_eq!(line.encode(), b"GET /foo ");
    }

    #[test]
    fn status_line_upstream_vectors() {
        let line = HttpStatusLine::parse(b"HTTP/1.1  200  Ok ").unwrap();
        assert_eq!(line.version, HttpVersion::Http11);
        assert_eq!(line.status, 200);
        assert_eq!(line.reason, b"Ok");

        let line = HttpStatusLine::parse(b"HTTP  99  Ok ").unwrap();
        assert_eq!(line.version, HttpVersion::Custom("HTTP".into()));
        assert_eq!(line.status, 99);
        assert_eq!(line.reason, b"Ok");
    }
}
