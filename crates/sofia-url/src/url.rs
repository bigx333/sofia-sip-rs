//! Structured URL representation and canonical serialization.

use std::fmt;
use std::str::FromStr;

use bytes::BufMut;
use compact_str::CompactString;

use crate::error::UrlError;
use crate::parser::parse_url;
use crate::scheme::UrlScheme;

struct BufWriter<'a, B: BufMut> {
    out: &'a mut B,
}

impl<B: BufMut> fmt::Write for BufWriter<'_, B> {
    fn write_str(&mut self, input: &str) -> fmt::Result {
        self.out.put_slice(input.as_bytes());
        Ok(())
    }
}

/// Parsed URL with RFC 3986/RFC 3261 components.
///
/// `path`, `params`, `headers`, and `fragment` do not contain their leading
/// delimiters. `root` records whether serialization writes the path-leading
/// slash and, when an authority is present, the `//` authority introducer.
///
/// `scheme` is the classified scheme. `scheme_text` preserves the canonical
/// percent-encoding and letter case seen on the wire, matching upstream
/// Sofia-SIP's `url_scheme` string. Constructors populate it from the
/// classified scheme; when manually changing `scheme`, call
/// [`Url::set_scheme`] to keep the two representations synchronized.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Url {
    /// Classified URL scheme.
    pub scheme: UrlScheme,
    /// Scheme text without the trailing colon, as canonized by the parser.
    /// This is `None` for a schemeless URL.
    pub scheme_text: Option<CompactString>,
    /// User part.
    pub user: Option<CompactString>,
    /// Password part.
    pub password: Option<CompactString>,
    /// Host part. Brackets are retained for IPv6 references.
    pub host: Option<CompactString>,
    /// Port string. Sofia-SIP intentionally keeps this as text and also
    /// permits the wildcard port `"*"` in selected schemes.
    pub port: Option<CompactString>,
    /// Path part without the leading slash.
    pub path: Option<CompactString>,
    /// Parameter string without the leading semicolon. Additional semicolons
    /// inside the string separate individual parameters.
    pub params: Option<CompactString>,
    /// Header/query string without the leading question mark.
    pub headers: Option<CompactString>,
    /// Fragment without the leading number sign.
    pub fragment: Option<CompactString>,
    /// Whether the URL has a root slash (`//` before an authority, or `/`
    /// before an absolute path).
    pub root: bool,
}

impl Url {
    /// Creates an empty URL of the specified scheme.
    #[must_use]
    pub fn new(scheme: UrlScheme) -> Self {
        let scheme_text = scheme.as_str().map(CompactString::from);
        Self {
            scheme,
            scheme_text,
            ..Self::default()
        }
    }

    /// Creates the wildcard URL `*`.
    #[must_use]
    pub fn any() -> Self {
        Self::new(UrlScheme::Any)
    }

    /// Parses a URL string using Sofia-SIP's `url_d()` behavior.
    pub fn parse(input: &str) -> Result<Self, UrlError> {
        parse_url(input)
    }

    /// Updates the classified scheme and its canonical text together.
    pub fn set_scheme(&mut self, scheme: UrlScheme) {
        self.scheme_text = scheme.as_str().map(CompactString::from);
        self.scheme = scheme;
    }

    /// Returns the wire scheme text without the trailing colon.
    #[must_use]
    pub fn scheme_str(&self) -> Option<&str> {
        self.scheme_text.as_deref().or_else(|| self.scheme.as_str())
    }

    /// Returns the exact length of [`Url::as_string`] in bytes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        let mut len = 0usize;
        if let Some(scheme) = self.scheme_str().filter(|scheme| !scheme.is_empty()) {
            len += scheme.len() + usize::from(self.scheme != UrlScheme::Any);
        }
        if self.root && (self.host.is_some() || self.user.is_some()) {
            len += 2;
        }
        if let Some(user) = &self.user {
            len += user.len();
            if let Some(password) = &self.password {
                len += 1 + password.len();
            }
            len += usize::from(self.host.is_some());
        }
        if let Some(host) = &self.host {
            len += host.len();
            if let Some(port) = &self.port {
                len += 1 + port.len();
            }
        }
        if let Some(path) = &self.path {
            len += usize::from(self.root) + path.len();
        }
        if let Some(params) = &self.params {
            len += 1 + params.len();
        }
        if let Some(headers) = &self.headers {
            len += 1 + headers.len();
        }
        if let Some(fragment) = &self.fragment {
            len += 1 + fragment.len();
        }
        len
    }

    /// Serializes this URL into a newly allocated string.
    #[must_use]
    pub fn as_string(&self) -> String {
        let mut out = String::with_capacity(self.encoded_len());
        self.write_to(&mut out)
            .expect("writing a URL to a String cannot fail");
        out
    }

    /// Appends the serialized URL to a byte buffer without an intermediate string.
    pub fn append_to(&self, out: &mut impl BufMut) {
        let mut writer = BufWriter { out };
        self.write_to(&mut writer)
            .expect("writing a URL to a byte buffer cannot fail");
    }

    pub(crate) fn write_to(&self, writer: &mut impl fmt::Write) -> fmt::Result {
        // URL_PRINT_ARGS: the scheme text is always printed when present;
        // the colon is suppressed only for the wildcard type.
        if let Some(scheme) = self.scheme_str().filter(|scheme| !scheme.is_empty()) {
            writer.write_str(scheme)?;
            if self.scheme != UrlScheme::Any {
                writer.write_str(":")?;
            }
        }

        if self.root && (self.host.is_some() || self.user.is_some()) {
            writer.write_str("//")?;
        }

        if let Some(user) = &self.user {
            writer.write_str(user)?;
            if let Some(password) = &self.password {
                writer.write_str(":")?;
                writer.write_str(password)?;
            }
            if self.host.is_some() {
                writer.write_str("@")?;
            }
        }

        if let Some(host) = &self.host {
            writer.write_str(host)?;
            if let Some(port) = &self.port {
                writer.write_str(":")?;
                writer.write_str(port)?;
            }
        }

        if let Some(path) = &self.path {
            if self.root {
                writer.write_str("/")?;
            }
            writer.write_str(path)?;
        }

        if let Some(params) = &self.params {
            writer.write_str(";")?;
            writer.write_str(params)?;
        }
        if let Some(headers) = &self.headers {
            writer.write_str("?")?;
            writer.write_str(headers)?;
        }
        if let Some(fragment) = &self.fragment {
            writer.write_str("#")?;
            writer.write_str(fragment)?;
        }

        Ok(())
    }

    /// Returns true when this is the wildcard URL.
    #[must_use]
    pub fn is_any(&self) -> bool {
        matches!(self.scheme, UrlScheme::Any)
    }
}

impl fmt::Display for Url {
    /// Serializes using the same conditional component rules as upstream
    /// `url_e()` and `URL_PRINT_ARGS`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_to(formatter)
    }
}

impl FromStr for Url {
    type Err = UrlError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}
