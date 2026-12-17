//! Complete SIP message representation and builder/mutation helpers.

use std::borrow::Cow;

use bytes::{Bytes, BytesMut};
use sofia_msg::{ContentLength, RawMessage, StartLine};
use sofia_url::Url;

use crate::addr::{Contact, RouteEntry, Via};
use crate::core::{CSeq, CallId, Date, Expires, MaxForwards, TokenList};
use crate::error::{HeaderParseError, Result, SipError};
use crate::ext::Event;
use crate::headers::{canonical_header_name, SipHeader, SipHeaderValue};
use crate::method::{RequestLine, SipMethod, SipStartLine, SipVersion, StatusLine};

/// A parsed or programmatically constructed SIP message.
///
/// Headers remain in wire order. Comma-list entries belonging to one header
/// field remain grouped in that field, while repeated header fields remain
/// separate entries. Malformed known headers are preserved as unknown raw
/// values and reported in [`SipMessage::errors`], matching upstream Sofia's
/// error-list model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipMessage {
    /// Request or status line.
    pub start_line: SipStartLine,
    /// Header fields in wire order.
    pub headers: Vec<SipHeader>,
    /// Message body. No MIME multipart parsing is implicitly required.
    pub body: Bytes,
    /// Non-fatal typed-header parse failures.
    pub errors: Vec<HeaderParseError>,
}

fn line_ending_len(line: &[u8]) -> usize {
    if line.ends_with(b"\r\n") {
        2
    } else if line.ends_with(b"\n") || line.ends_with(b"\r") {
        1
    } else {
        0
    }
}

/// Sofia accepts the torture-message form in which a header name and its
/// colon are separated by a line fold. `sofia-msg` deliberately implements
/// modern, stricter unfolding, so normalize only that historical corner here
/// before framing. Continuations whose first non-LWS byte is not a colon are
/// left untouched.
fn has_delayed_header_colon(input: &[u8]) -> bool {
    let mut lines = input.split_inclusive(|byte| *byte == b'\n');
    if lines.next().is_none() {
        return false;
    }

    let mut awaiting_colon = false;
    for line in lines {
        let ending_len = line_ending_len(line);
        let content = &line[..line.len() - ending_len];
        if content.is_empty() {
            return false;
        }

        let continuation = matches!(content.first(), Some(b' ' | b'\t'));
        if continuation && awaiting_colon {
            let whitespace = content
                .iter()
                .take_while(|byte| matches!(byte, b' ' | b'\t'))
                .count();
            if content.get(whitespace) == Some(&b':') {
                return true;
            }
        }

        if !continuation {
            awaiting_colon = !content.contains(&b':');
        }
    }

    false
}

fn normalize_delayed_header_colons_owned(input: &[u8]) -> Vec<u8> {
    let lines = input
        .split_inclusive(|byte| *byte == b'\n')
        .collect::<Vec<_>>();
    let mut out = Vec::with_capacity(input.len());
    let Some(start_line) = lines.first().copied() else {
        return Vec::new();
    };
    out.extend_from_slice(start_line);
    let mut previous_ending_len = line_ending_len(start_line);
    let mut awaiting_colon = false;

    for (line_index, line) in lines.iter().enumerate().skip(1) {
        let ending_len = line_ending_len(line);
        let content = &line[..line.len() - ending_len];
        if content.is_empty() {
            out.extend_from_slice(line);
            for rest in &lines[line_index + 1..] {
                out.extend_from_slice(rest);
            }
            return out;
        }

        let continuation = matches!(content.first(), Some(b' ' | b'\t'));
        if continuation && awaiting_colon {
            let whitespace = content
                .iter()
                .take_while(|byte| matches!(byte, b' ' | b'\t'))
                .count();
            if content.get(whitespace) == Some(&b':') {
                out.truncate(out.len() - previous_ending_len);
                out.push(b':');
                out.extend_from_slice(&content[whitespace + 1..]);
                out.extend_from_slice(&line[line.len() - ending_len..]);
                previous_ending_len = ending_len;
                awaiting_colon = false;
                continue;
            }
        }

        if !continuation {
            awaiting_colon = !content.contains(&b':');
        }
        out.extend_from_slice(line);
        previous_ending_len = ending_len;
    }

    out
}

fn normalize_delayed_header_colons(input: &[u8]) -> Cow<'_, [u8]> {
    if has_delayed_header_colon(input) {
        Cow::Owned(normalize_delayed_header_colons_owned(input))
    } else {
        Cow::Borrowed(input)
    }
}

fn mask_request_method_for_raw_parse<'a>(input: &'a [u8]) -> (Cow<'a, [u8]>, Option<Vec<u8>>) {
    let mut start = 0usize;
    while start < input.len() && sofia_bnf::is_lws(input[start]) {
        start += 1;
    }
    let line_end = input[start..]
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n'))
        .map_or(input.len(), |offset| start + offset);
    let line = &input[start..line_end];
    let first_end = line
        .iter()
        .position(|byte| matches!(byte, b' ' | b'\t'))
        .unwrap_or(line.len());
    let first = &line[..first_end];

    if first.is_empty()
        || first.contains(&b'/')
        || !first.iter().copied().all(sofia_bnf::is_token)
        || first.iter().copied().all(sofia_bnf::is_unreserved)
    {
        return (Cow::Borrowed(input), None);
    }

    // `sofia-msg` validates request methods with the URL unreserved class,
    // which omits token bytes such as `+` and backtick. It cannot be changed
    // from this crate, so give the raw framer an equally long alphanumeric
    // placeholder and restore the original method immediately after framing.
    let mut masked = input.to_vec();
    for byte in &mut masked[start..start + first_end] {
        *byte = b'A';
    }
    (Cow::Owned(masked), Some(first.to_vec()))
}

fn restore_masked_method(mut raw: RawMessage, method: Option<Vec<u8>>) -> RawMessage {
    if let Some(method) = method {
        if let StartLine::Request {
            method: raw_method, ..
        } = &mut raw.start_line
        {
            *raw_method = method;
        }
    }
    raw
}

fn parse_raw_maybe_masked(
    input: &[u8],
    method: &Option<Vec<u8>>,
) -> std::result::Result<RawMessage, sofia_msg::MsgError> {
    RawMessage::parse_sip(input).map(|raw| restore_masked_method(raw, method.clone()))
}

fn parse_raw_with_sofia_tolerances(
    input: &[u8],
) -> std::result::Result<RawMessage, sofia_msg::MsgError> {
    let normalized = normalize_delayed_header_colons(input);
    let (masked, method) = mask_request_method_for_raw_parse(normalized.as_ref());
    match parse_raw_maybe_masked(masked.as_ref(), &method) {
        Err(sofia_msg::MsgError::IncompleteMessage) => {
            // Upstream's stream parser accepts EOF as the end of the header
            // section. Preserve that tolerance for the upstream fixture
            // corpus while keeping normal framing strict when a separator is
            // present but the declared body is truncated.
            let mut terminated = masked.into_owned();
            if terminated.ends_with(b"\r") || terminated.ends_with(b"\n") {
                // The final header line is already terminated; add only the
                // empty line that ends the header section. Adding two line
                // breaks here would leave the second one in close-delimited
                // framing and invent a two-byte body.
                terminated.extend_from_slice(b"\r\n");
            } else {
                terminated.extend_from_slice(b"\r\n\r\n");
            }
            parse_raw_maybe_masked(&terminated, &method)
        }
        result => result,
    }
}

fn is_singleton_header(name: &str) -> bool {
    matches!(
        name,
        "Max-Forwards"
            | "From"
            | "To"
            | "Call-ID"
            | "CSeq"
            | "RSeq"
            | "RAck"
            | "Expires"
            | "Date"
            | "Retry-After"
            | "Timestamp"
            | "Min-Expires"
            | "Subject"
            | "Priority"
            | "Organization"
            | "Server"
            | "User-Agent"
            | "Event"
            | "Subscription-State"
            | "Reply-To"
            | "Refer-To"
            | "Referred-By"
            | "Replaces"
            | "Refer-Sub"
            | "Session-Expires"
            | "Min-SE"
            | "Privacy"
            | "SIP-ETag"
            | "SIP-If-Match"
            | "Content-Type"
            | "Content-Disposition"
            | "Content-Length"
            | "Content-Location"
            | "Content-Base"
            | "Content-ID"
            | "Content-MD5"
            | "Content-Transfer-Encoding"
            | "MIME-Version"
    )
}

impl SipMessage {
    /// Creates a SIP/2.0 request message with no headers or body.
    #[must_use]
    pub fn request(method: SipMethod, uri: Url) -> Self {
        Self {
            start_line: SipStartLine::Request(Box::new(RequestLine::new(method, uri))),
            headers: Vec::new(),
            body: Bytes::new(),
            errors: Vec::new(),
        }
    }

    /// Creates a SIP/2.0 request from a string URI.
    pub fn request_str(method: SipMethod, uri: &str) -> Result<Self> {
        Ok(Self::request(method, Url::parse(uri)?))
    }

    /// Creates a SIP/2.0 response. When `reason` is `None`, the canonical
    /// phrase from [`crate::status::sip_status_phrase`] is used if known.
    #[must_use]
    pub fn response(status: u16, reason: Option<&str>) -> Self {
        Self {
            start_line: SipStartLine::Status(StatusLine::new(status, reason)),
            headers: Vec::new(),
            body: Bytes::new(),
            errors: Vec::new(),
        }
    }

    /// Parses a complete SIP datagram or stream message using Sofia wire
    /// framing, compact-header expansion, and header unfolding.
    pub fn parse(input: impl AsRef<[u8]>) -> Result<Self> {
        let raw = parse_raw_with_sofia_tolerances(input.as_ref())?;
        Self::from_raw(raw)
    }

    /// Parses a complete message and returns an error if any known header
    /// failed typed parsing.
    pub fn parse_strict(input: impl AsRef<[u8]>) -> Result<Self> {
        let message = Self::parse(input)?;
        if let Some(error) = message.errors.first() {
            return Err(SipError::InvalidHeader {
                name: error.name.clone(),
            });
        }
        Ok(message)
    }

    /// Converts an already framed/unfolded [`sofia_msg::RawMessage`] into a
    /// typed SIP message.
    pub fn from_raw(raw: RawMessage) -> Result<Self> {
        let start_line = match raw.start_line {
            StartLine::Request {
                method,
                target,
                version,
            } => {
                let method_text =
                    std::str::from_utf8(&method).map_err(|_| SipError::InvalidUtf8 {
                        context: "request method",
                    })?;
                let target_text =
                    std::str::from_utf8(&target).map_err(|_| SipError::InvalidUtf8 {
                        context: "request URI",
                    })?;
                SipStartLine::Request(Box::new(RequestLine {
                    method: SipMethod::from_token(method_text),
                    uri: Url::parse(target_text)?,
                    version: SipVersion::parse(&version)?,
                }))
            }
            StartLine::Status {
                version,
                status,
                reason,
            } => {
                let status = u16::try_from(status).map_err(|_| SipError::InvalidNumber)?;
                SipStartLine::Status(StatusLine {
                    version: SipVersion::parse(&version)?,
                    status,
                    reason,
                })
            }
        };

        let mut headers = Vec::new();
        let mut errors = Vec::new();
        for raw_header in raw.headers {
            match SipHeader::parse(&raw_header.name, &raw_header.value) {
                Ok(header) => headers.push(header),
                Err(error) => {
                    let canonical = canonical_header_name(&raw_header.name)
                        .map(str::to_owned)
                        .unwrap_or_else(|| {
                            String::from_utf8_lossy(&raw_header.wire_name).into_owned()
                        });
                    errors.push(HeaderParseError {
                        name: canonical.clone(),
                        value: raw_header.value.clone(),
                        error,
                    });
                    headers.push(SipHeader::new(
                        canonical,
                        SipHeaderValue::Unknown(raw_header.value),
                    ));
                }
            }
        }

        let mut seen_singletons = Vec::<&str>::new();
        for header in &headers {
            // A malformed singleton is already on the error list in upstream
            // and does not occupy the singleton slot; only a successfully
            // parsed singleton makes a later one a duplicate. Known headers
            // have already been canonicalized, so a tiny linear scan avoids
            // allocating lowercase keys and hashing them for every message.
            if !is_singleton_header(&header.name) || header.value.is_unknown() {
                continue;
            }
            if seen_singletons.contains(&header.name.as_str()) {
                errors.push(HeaderParseError {
                    name: header.name.clone(),
                    value: header.value.encode(),
                    error: SipError::DuplicateHeader {
                        name: header.name.clone(),
                    },
                });
            } else {
                seen_singletons.push(header.name.as_str());
            }
        }

        Ok(Self {
            start_line,
            headers,
            body: raw.body,
            errors,
        })
    }

    /// Returns true for a request message.
    #[must_use]
    pub fn is_request(&self) -> bool {
        matches!(self.start_line, SipStartLine::Request(_))
    }

    /// Returns true for a response message.
    #[must_use]
    pub fn is_response(&self) -> bool {
        matches!(self.start_line, SipStartLine::Status(_))
    }

    /// Returns the request line, if this is a request.
    #[must_use]
    pub fn request_line(&self) -> Option<&RequestLine> {
        self.start_line.as_request()
    }

    /// Returns the status line, if this is a response.
    #[must_use]
    pub fn status_line(&self) -> Option<&StatusLine> {
        self.start_line.as_status()
    }

    /// Returns the request method, if this is a request.
    #[must_use]
    pub fn method(&self) -> Option<&SipMethod> {
        self.request_line().map(|line| &line.method)
    }

    /// Serializes the message as currently represented. This method does not
    /// recalculate `Content-Length`; use [`SipMessage::encode_prepared`] when
    /// the body or length may have been mutated.
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        self.encode_with_compact(false)
    }

    /// Serializes using compact header names where Sofia defines them.
    #[must_use]
    pub fn encode_compact(&self) -> BytesMut {
        self.encode_with_compact(true)
    }

    fn encode_with_compact(&self, compact: bool) -> BytesMut {
        let estimated_headers = self.headers.iter().fold(0usize, |total, header| {
            total.saturating_add(header.name.len()).saturating_add(32)
        });
        let estimated_capacity = self
            .body
            .len()
            .saturating_add(estimated_headers)
            .saturating_add(64);
        let mut out = BytesMut::with_capacity(estimated_capacity);
        out.extend_from_slice(&self.start_line.encode());
        out.extend_from_slice(b"\r\n");
        let mut index = 0usize;
        while index < self.headers.len() {
            let header = &self.headers[index];
            if compact {
                // Upstream represents repeated fields as a header chain and
                // prints the chain as one comma-separated compact field.
                // RFC 3261 forbids comma-combining the four authentication
                // header fields because their values already contain commas.
                // Other repeated fields may be combined when adjacent, as
                // upstream's chained list representation does.
                let combine_repeated = ![
                    "Authorization",
                    "Proxy-Authorization",
                    "WWW-Authenticate",
                    "Proxy-Authenticate",
                ]
                .iter()
                .any(|name| header.name.eq_ignore_ascii_case(name));
                let mut end = index + 1;
                while combine_repeated
                    && end < self.headers.len()
                    && self.headers[end].name.eq_ignore_ascii_case(&header.name)
                {
                    end += 1;
                }
                if end == index + 1 {
                    header.encode_with_compact_into(true, &mut out);
                } else {
                    if crate::headers::compact_header_name(&header.name).is_some() {
                        out.extend_from_slice(&[
                            crate::headers::compact_header_name(&header.name).expect("checked")
                        ]);
                    } else {
                        out.extend_from_slice(header.name.as_bytes());
                    }
                    out.extend_from_slice(b":");
                    for (offset, item) in self.headers[index..end].iter().enumerate() {
                        if offset > 0 {
                            out.extend_from_slice(b",");
                        }
                        out.extend_from_slice(&item.value.encode_compact());
                    }
                }
                index = end;
            } else {
                header.encode_with_compact_into(false, &mut out);
                index += 1;
            }
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }

    /// Serializes as UTF-8 text. SIP bodies can be binary; this method fails
    /// if the resulting complete wire representation is not valid UTF-8.
    pub fn encode_string(&self) -> Result<String> {
        String::from_utf8(self.encode().to_vec()).map_err(|_| SipError::InvalidUtf8 {
            context: "encoded SIP message",
        })
    }

    /// Updates `Content-Length` to match the current body. The first existing
    /// Content-Length field is updated in place and duplicates are removed;
    /// otherwise a new field is appended.
    pub fn prepare(&mut self) {
        let content_length = u32::try_from(self.body.len()).unwrap_or(u32::MAX);
        let mut first = None;
        let mut indexes = Vec::new();
        for (index, header) in self.headers.iter().enumerate() {
            if matches!(header.value, SipHeaderValue::ContentLength(_)) {
                if first.is_none() {
                    first = Some(index);
                } else {
                    indexes.push(index);
                }
            }
        }
        for index in indexes.into_iter().rev() {
            self.headers.remove(index);
        }
        if let Some(index) = first {
            self.headers[index].value =
                SipHeaderValue::ContentLength(ContentLength(content_length));
        } else {
            self.add_header(SipHeader::new(
                "Content-Length",
                SipHeaderValue::ContentLength(ContentLength(content_length)),
            ));
        }
    }

    /// Returns a serialized message after updating Content-Length.
    #[must_use]
    pub fn encode_prepared(&self) -> BytesMut {
        let mut message = self.clone();
        message.prepare();
        message.encode()
    }

    /// Appends a header field.
    pub fn add_header(&mut self, header: SipHeader) {
        self.headers.push(header);
    }

    /// Removes all fields with the same canonical header name and appends the
    /// replacement field.
    pub fn set_header(&mut self, header: SipHeader) {
        self.remove_headers(&header.name);
        self.add_header(header);
    }

    /// Returns all fields whose canonical names match `name` case-insensitively.
    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a SipHeader> + 'a {
        self.headers
            .iter()
            .filter(move |header| header.name.eq_ignore_ascii_case(name))
    }

    /// Returns the first field with a matching canonical header name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&SipHeader> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
    }

    /// Mutable access to the first field with a matching canonical name.
    pub fn header_mut(&mut self, name: &str) -> Option<&mut SipHeader> {
        self.headers
            .iter_mut()
            .find(|header| header.name.eq_ignore_ascii_case(name))
    }

    /// Removes all fields with a matching name and returns how many were removed.
    pub fn remove_headers(&mut self, name: &str) -> usize {
        let before = self.headers.len();
        self.headers
            .retain(|header| !header.name.eq_ignore_ascii_case(name));
        before - self.headers.len()
    }

    fn first_value<'a, T>(
        &'a self,
        name: &'a str,
        extract: impl Fn(&'a SipHeaderValue) -> Option<&'a T>,
    ) -> Option<&'a T> {
        self.headers_named(name)
            .find_map(|header| extract(&header.value))
    }

    /// First `From` address.
    #[must_use]
    pub fn from(&self) -> Option<&crate::addr::Addr> {
        self.first_value("From", |value| match value {
            SipHeaderValue::From(value) => Some(value),
            _ => None,
        })
    }

    /// First `To` address.
    #[must_use]
    pub fn to(&self) -> Option<&crate::addr::Addr> {
        self.first_value("To", |value| match value {
            SipHeaderValue::To(value) => Some(value),
            _ => None,
        })
    }

    /// First `Call-ID`.
    #[must_use]
    pub fn call_id(&self) -> Option<&CallId> {
        self.first_value("Call-ID", |value| match value {
            SipHeaderValue::CallId(value) => Some(value),
            _ => None,
        })
    }

    /// First `CSeq`.
    #[must_use]
    pub fn cseq(&self) -> Option<&CSeq> {
        self.first_value("CSeq", |value| match value {
            SipHeaderValue::CSeq(value) => Some(value),
            _ => None,
        })
    }

    /// First `Max-Forwards`.
    #[must_use]
    pub fn max_forwards(&self) -> Option<&MaxForwards> {
        self.first_value("Max-Forwards", |value| match value {
            SipHeaderValue::MaxForwards(value) => Some(value),
            _ => None,
        })
    }

    /// First `Date`.
    #[must_use]
    pub fn date(&self) -> Option<&Date> {
        self.first_value("Date", |value| match value {
            SipHeaderValue::Date(value) => Some(value),
            _ => None,
        })
    }

    /// First `Expires`.
    #[must_use]
    pub fn expires(&self) -> Option<&Expires> {
        self.first_value("Expires", |value| match value {
            SipHeaderValue::Expires(value) => Some(value),
            _ => None,
        })
    }

    /// First `Event`.
    #[must_use]
    pub fn event(&self) -> Option<&Event> {
        self.first_value("Event", |value| match value {
            SipHeaderValue::Event(value) => Some(value),
            _ => None,
        })
    }

    /// All Via entries across all Via fields in wire order.
    #[must_use]
    pub fn vias(&self) -> Vec<&Via> {
        self.headers_named("Via")
            .flat_map(|header| match &header.value {
                SipHeaderValue::Via(values) => values.iter().collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect()
    }

    /// All Contact entries across all Contact fields in wire order.
    #[must_use]
    pub fn contacts(&self) -> Vec<&Contact> {
        self.headers_named("Contact")
            .flat_map(|header| match &header.value {
                SipHeaderValue::Contact(values) => values.iter().collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect()
    }

    fn route_values<'a>(&'a self, name: &'a str) -> Vec<&'a RouteEntry> {
        self.headers_named(name)
            .flat_map(|header| match &header.value {
                SipHeaderValue::Route(values)
                | SipHeaderValue::RecordRoute(values)
                | SipHeaderValue::Path(values)
                | SipHeaderValue::ServiceRoute(values) => values.iter().collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect()
    }

    /// All Route entries in wire order.
    #[must_use]
    pub fn routes(&self) -> Vec<&RouteEntry> {
        self.route_values("Route")
    }

    /// All Record-Route entries in wire order.
    #[must_use]
    pub fn record_routes(&self) -> Vec<&RouteEntry> {
        self.route_values("Record-Route")
    }

    /// All Path entries in wire order.
    #[must_use]
    pub fn paths(&self) -> Vec<&RouteEntry> {
        self.route_values("Path")
    }

    /// All Service-Route entries in wire order.
    #[must_use]
    pub fn service_routes(&self) -> Vec<&RouteEntry> {
        self.route_values("Service-Route")
    }

    /// Merged `Allow` tokens across all Allow fields, in wire order.
    #[must_use]
    pub fn allow_items(&self) -> Vec<&[u8]> {
        self.headers_named("Allow")
            .flat_map(|header| match &header.value {
                SipHeaderValue::Allow(value) => {
                    value.items.iter().map(Vec::as_slice).collect::<Vec<_>>()
                }
                _ => Vec::new(),
            })
            .collect()
    }

    /// First Content-Length value.
    #[must_use]
    pub fn content_length(&self) -> Option<ContentLength> {
        self.headers_named("Content-Length")
            .find_map(|header| match &header.value {
                SipHeaderValue::ContentLength(value) => Some(*value),
                _ => None,
            })
    }

    /// Replaces the message body without updating Content-Length. Call
    /// [`SipMessage::prepare`] or use [`SipMessage::encode_prepared`] before
    /// serializing for transmission.
    pub fn set_body(&mut self, body: impl Into<Bytes>) {
        self.body = body.into();
    }

    /// Adds or replaces a singleton typed header by canonical name.
    pub fn set_typed_header(&mut self, name: &str, value: SipHeaderValue) {
        self.set_header(SipHeader::new(name, value));
    }

    /// Adds a token-list header value such as `Allow`, preserving the
    /// correct typed variant for other token-list headers.
    pub fn add_token_list_header(&mut self, name: &str, items: Vec<Vec<u8>>) {
        let list = TokenList { items };
        let canonical = canonical_header_name(name.as_bytes()).unwrap_or(name);
        let value = match canonical {
            "Allow" => SipHeaderValue::Allow(list),
            "Require" => SipHeaderValue::Require(list),
            "Proxy-Require" => SipHeaderValue::ProxyRequire(list),
            "Supported" => SipHeaderValue::Supported(list),
            "Unsupported" => SipHeaderValue::Unsupported(list),
            "Allow-Events" => SipHeaderValue::AllowEvents(list),
            "In-Reply-To" => SipHeaderValue::InReplyTo(list),
            "Request-Disposition" => SipHeaderValue::RequestDisposition(list),
            _ => SipHeaderValue::Unknown(
                list.items
                    .iter()
                    .map(Vec::as_slice)
                    .collect::<Vec<_>>()
                    .join(b", ".as_slice()),
            ),
        };
        self.add_header(SipHeader::new(canonical, value));
    }
}
