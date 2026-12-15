//! Structured URL representation and canonical serialization.

use std::fmt;
use std::str::FromStr;

use crate::error::UrlError;
use crate::parser::parse_url;
use crate::scheme::UrlScheme;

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
    pub scheme_text: Option<String>,
    /// User part.
    pub user: Option<String>,
    /// Password part.
    pub password: Option<String>,
    /// Host part. Brackets are retained for IPv6 references.
    pub host: Option<String>,
    /// Port string. Sofia-SIP intentionally keeps this as text and also
    /// permits the wildcard port `"*"` in selected schemes.
    pub port: Option<String>,
    /// Path part without the leading slash.
    pub path: Option<String>,
    /// Parameter string without the leading semicolon. Additional semicolons
    /// inside the string separate individual parameters.
    pub params: Option<String>,
    /// Header/query string without the leading question mark.
    pub headers: Option<String>,
    /// Fragment without the leading number sign.
    pub fragment: Option<String>,
    /// Whether the URL has a root slash (`//` before an authority, or `/`
    /// before an absolute path).
    pub root: bool,
}

impl Url {
    /// Creates an empty URL of the specified scheme.
    #[must_use]
    pub fn new(scheme: UrlScheme) -> Self {
        let scheme_text = scheme.as_str().map(str::to_owned);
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
        self.scheme_text = scheme.as_str().map(str::to_owned);
        self.scheme = scheme;
    }

    /// Returns the wire scheme text without the trailing colon.
    #[must_use]
    pub fn scheme_str(&self) -> Option<&str> {
        self.scheme_text.as_deref().or_else(|| self.scheme.as_str())
    }

    /// Serializes this URL into a newly allocated string.
    #[must_use]
    pub fn as_string(&self) -> String {
        self.to_string()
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
        // URL_PRINT_ARGS: the scheme text is always printed when present;
        // the colon is suppressed only for the wildcard type.
        if let Some(scheme) = self.scheme_str().filter(|scheme| !scheme.is_empty()) {
            formatter.write_str(scheme)?;
            if self.scheme != UrlScheme::Any {
                formatter.write_str(":")?;
            }
        }

        if self.root && (self.host.is_some() || self.user.is_some()) {
            formatter.write_str("//")?;
        }

        if let Some(user) = &self.user {
            formatter.write_str(user)?;
            if let Some(password) = &self.password {
                formatter.write_str(":")?;
                formatter.write_str(password)?;
            }
            if self.host.is_some() {
                formatter.write_str("@")?;
            }
        }

        if let Some(host) = &self.host {
            formatter.write_str(host)?;
            if let Some(port) = &self.port {
                formatter.write_str(":")?;
                formatter.write_str(port)?;
            }
        }

        if let Some(path) = &self.path {
            if self.root {
                formatter.write_str("/")?;
            }
            formatter.write_str(path)?;
        }

        if let Some(params) = &self.params {
            formatter.write_str(";")?;
            formatter.write_str(params)?;
        }
        if let Some(headers) = &self.headers {
            formatter.write_str("?")?;
            formatter.write_str(headers)?;
        }
        if let Some(fragment) = &self.fragment {
            formatter.write_str("#")?;
            formatter.write_str(fragment)?;
        }

        Ok(())
    }
}

impl FromStr for Url {
    type Err = UrlError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}
