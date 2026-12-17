//! Typed SIP header representation, lookup, parsing, and serialization.

use std::borrow::Cow;

use bytes::BufMut;
use sofia_msg::{
    Accept, AcceptCharset, AcceptEncoding, AcceptLanguage, ContentBase, ContentDisposition,
    ContentEncoding, ContentId, ContentLanguage, ContentLength, ContentLocation, ContentMd5,
    ContentTransferEncoding, ContentType, MimeVersion, MsgAuth, Warning,
};

use crate::addr::{
    encode_route_entries, parse_route_entries, Addr, Contact, NameAddr, ReplyTo, RouteEntry, Via,
};
use crate::core::{
    Allow, AllowEvents, AuthInfo, CSeq, CallId, Date, Expires, InReplyTo, InfoUri, MaxForwards,
    MinExpires, Priority, RequestDisposition, RetryAfter, TextValue, Timestamp, TokenList,
};
use crate::error::{Result, SipError};
use crate::ext::{
    encode_pidentity, parse_pidentity, CallerPrefsValue, EntityTag, Event, Identity, MinSE,
    Privacy, RAck, RSeq, ReasonValue, ReferSub, ReferTo, ReferredBy, RemotePartyIdValue, Replaces,
    SecurityMechanism, SessionExpires, SubscriptionState,
};
use crate::syntax::{
    encode_token_list_into, parse_comma_list, parse_word_at_word_prefix, put_u64_ascii, trim_lws,
};

/// Canonical SIP header name for a long or compact header spelling.
///
/// Compact forms follow Sofia-SIP's table, including upstream's `b` for
/// `Referred-By` in addition to all RFC forms listed in the porting contract.
#[must_use]
pub fn canonical_header_name(name: &[u8]) -> Option<&'static str> {
    // The canonical capitalized spellings dominate real SIP traffic. Resolve
    // them with a byte-slice match before the exhaustive case-insensitive
    // compatibility chain below.
    match name {
        b"Via" => return Some("Via"),
        b"Max-Forwards" => return Some("Max-Forwards"),
        b"From" => return Some("From"),
        b"To" => return Some("To"),
        b"Call-ID" => return Some("Call-ID"),
        b"CSeq" => return Some("CSeq"),
        b"Contact" => return Some("Contact"),
        b"Supported" => return Some("Supported"),
        b"Allow" => return Some("Allow"),
        b"Accept" => return Some("Accept"),
        b"User-Agent" => return Some("User-Agent"),
        b"Session-Expires" => return Some("Session-Expires"),
        b"Content-Type" => return Some("Content-Type"),
        b"Content-Length" => return Some("Content-Length"),
        b"Route" => return Some("Route"),
        b"Record-Route" => return Some("Record-Route"),
        b"Expires" => return Some("Expires"),
        b"Authorization" => return Some("Authorization"),
        b"WWW-Authenticate" => return Some("WWW-Authenticate"),
        b"Proxy-Authenticate" => return Some("Proxy-Authenticate"),
        b"Proxy-Authorization" => return Some("Proxy-Authorization"),
        _ => {}
    }
    let compact_expansion: &[u8] = if name.len() == 1 {
        match name[0].to_ascii_lowercase() {
            b'a' => b"Accept-Contact",
            b'b' => b"Referred-By",
            b'c' => b"Content-Type",
            b'd' => b"Request-Disposition",
            b'e' => b"Content-Encoding",
            b'f' => b"From",
            b'i' => b"Call-ID",
            b'j' => b"Reject-Contact",
            b'k' => b"Supported",
            b'l' => b"Content-Length",
            b'm' => b"Contact",
            b'o' => b"Event",
            b'r' => b"Refer-To",
            b's' => b"Subject",
            b't' => b"To",
            b'u' => b"Allow-Events",
            b'v' => b"Via",
            b'x' => b"Session-Expires",
            _ => name,
        }
    } else {
        name
    };
    let expanded: &[u8] = compact_expansion;

    macro_rules! names {
        ($($wire:literal => $canonical:literal),+ $(,)?) => {
            $(
                if expanded.eq_ignore_ascii_case($wire.as_bytes()) {
                    return Some($canonical);
                }
            )+
        };
    }

    names! {
        "Via" => "Via",
        "Route" => "Route",
        "Record-Route" => "Record-Route",
        "Path" => "Path",
        "Service-Route" => "Service-Route",
        "Max-Forwards" => "Max-Forwards",
        "From" => "From",
        "To" => "To",
        "Call-ID" => "Call-ID",
        "CSeq" => "CSeq",
        "Contact" => "Contact",
        "RSeq" => "RSeq",
        "RAck" => "RAck",
        "Request-Disposition" => "Request-Disposition",
        "Accept-Contact" => "Accept-Contact",
        "Reject-Contact" => "Reject-Contact",
        "Expires" => "Expires",
        "Date" => "Date",
        "Retry-After" => "Retry-After",
        "Timestamp" => "Timestamp",
        "Min-Expires" => "Min-Expires",
        "Subject" => "Subject",
        "Priority" => "Priority",
        "Call-Info" => "Call-Info",
        "Organization" => "Organization",
        "Server" => "Server",
        "User-Agent" => "User-Agent",
        "In-Reply-To" => "In-Reply-To",
        "Accept" => "Accept",
        "Accept-Encoding" => "Accept-Encoding",
        "Accept-Language" => "Accept-Language",
        "Accept-Charset" => "Accept-Charset",
        "Allow" => "Allow",
        "Require" => "Require",
        "Proxy-Require" => "Proxy-Require",
        "Supported" => "Supported",
        "Unsupported" => "Unsupported",
        "Event" => "Event",
        "Allow-Events" => "Allow-Events",
        "Subscription-State" => "Subscription-State",
        "Proxy-Authenticate" => "Proxy-Authenticate",
        "Proxy-Authorization" => "Proxy-Authorization",
        "Authorization" => "Authorization",
        "WWW-Authenticate" => "WWW-Authenticate",
        "Authentication-Info" => "Authentication-Info",
        "Proxy-Authentication-Info" => "Proxy-Authentication-Info",
        "Error-Info" => "Error-Info",
        "Alert-Info" => "Alert-Info",
        "Reply-To" => "Reply-To",
        "Warning" => "Warning",
        "Refer-To" => "Refer-To",
        "Referred-By" => "Referred-By",
        "Replaces" => "Replaces",
        "Refer-Sub" => "Refer-Sub",
        "Session-Expires" => "Session-Expires",
        "Min-SE" => "Min-SE",
        "Reason" => "Reason",
        "Security-Client" => "Security-Client",
        "Security-Server" => "Security-Server",
        "Security-Verify" => "Security-Verify",
        "Privacy" => "Privacy",
        "P-Asserted-Identity" => "P-Asserted-Identity",
        "P-Preferred-Identity" => "P-Preferred-Identity",
        "Remote-Party-ID" => "Remote-Party-ID",
        "Identity" => "Identity",
        "SIP-ETag" => "SIP-ETag",
        "SIP-If-Match" => "SIP-If-Match",
        "Content-Type" => "Content-Type",
        "Content-Encoding" => "Content-Encoding",
        "Content-Language" => "Content-Language",
        "Content-Disposition" => "Content-Disposition",
        "Content-Length" => "Content-Length",
        "Content-Location" => "Content-Location",
        "Content-Base" => "Content-Base",
        "Content-ID" => "Content-ID",
        "Content-MD5" => "Content-MD5",
        "Content-Transfer-Encoding" => "Content-Transfer-Encoding",
        "MIME-Version" => "MIME-Version",
    }
    None
}

/// Compact spelling for a canonical SIP header name, when one exists.
#[must_use]
pub fn compact_header_name(name: &str) -> Option<u8> {
    let compact = match name {
        "Accept-Contact" => b'a',
        "Referred-By" => b'b',
        "Content-Type" => b'c',
        "Request-Disposition" => b'd',
        "Content-Encoding" => b'e',
        "From" => b'f',
        "Call-ID" => b'i',
        "Reject-Contact" => b'j',
        "Supported" => b'k',
        "Content-Length" => b'l',
        "Contact" => b'm',
        "Event" => b'o',
        "Refer-To" => b'r',
        "Subject" => b's',
        "To" => b't',
        "Allow-Events" => b'u',
        "Via" => b'v',
        "Session-Expires" => b'x',
        _ => return None,
    };
    Some(compact)
}

/// Typed value of one SIP header field.
///
/// Comma-list headers retain the entries belonging to this header field. If a
/// message repeats such a header, each repetition remains a separate
/// [`SipHeader`] so field order and wire shape can be preserved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SipHeaderValue {
    /// `Via` entries.
    Via(Vec<Via>),
    /// `Route` entries.
    Route(Vec<RouteEntry>),
    /// `Record-Route` entries.
    RecordRoute(Vec<RouteEntry>),
    /// `Path` entries.
    Path(Vec<RouteEntry>),
    /// `Service-Route` entries.
    ServiceRoute(Vec<RouteEntry>),
    /// `Max-Forwards`.
    MaxForwards(MaxForwards),
    /// `From`.
    From(Box<Addr>),
    /// `To`.
    To(Box<Addr>),
    /// `Call-ID`.
    CallId(CallId),
    /// `CSeq`.
    CSeq(CSeq),
    /// `Contact` entries.
    Contact(Vec<Contact>),
    /// `RSeq`.
    RSeq(RSeq),
    /// `RAck`.
    RAck(RAck),
    /// `Request-Disposition`.
    RequestDisposition(RequestDisposition),
    /// `Accept-Contact` entries.
    AcceptContact(Vec<CallerPrefsValue>),
    /// `Reject-Contact` entries.
    RejectContact(Vec<CallerPrefsValue>),
    /// `Expires`.
    Expires(Expires),
    /// `Date`.
    Date(Date),
    /// `Retry-After`.
    RetryAfter(Box<RetryAfter>),
    /// `Timestamp`.
    Timestamp(Timestamp),
    /// `Min-Expires`.
    MinExpires(MinExpires),
    /// `Subject`.
    Subject(TextValue),
    /// `Priority`.
    Priority(Priority),
    /// `Call-Info` entries.
    CallInfo(Vec<InfoUri>),
    /// `Organization`.
    Organization(TextValue),
    /// `Server`.
    Server(TextValue),
    /// `User-Agent`.
    UserAgent(TextValue),
    /// `In-Reply-To`.
    InReplyTo(InReplyTo),
    /// `Accept`.
    Accept(Accept),
    /// `Accept-Encoding`.
    AcceptEncoding(AcceptEncoding),
    /// `Accept-Language`.
    AcceptLanguage(AcceptLanguage),
    /// `Accept-Charset`.
    AcceptCharset(AcceptCharset),
    /// `Allow`.
    Allow(Allow),
    /// `Require`.
    Require(TokenList),
    /// `Proxy-Require`.
    ProxyRequire(TokenList),
    /// `Supported`.
    Supported(TokenList),
    /// `Unsupported`.
    Unsupported(TokenList),
    /// `Event`.
    Event(Box<Event>),
    /// `Allow-Events`.
    AllowEvents(AllowEvents),
    /// `Subscription-State`.
    SubscriptionState(Box<SubscriptionState>),
    /// `Proxy-Authenticate`.
    ProxyAuthenticate(MsgAuth),
    /// `Proxy-Authorization`.
    ProxyAuthorization(MsgAuth),
    /// `Authorization`.
    Authorization(MsgAuth),
    /// `WWW-Authenticate`.
    WwwAuthenticate(MsgAuth),
    /// `Authentication-Info`.
    AuthenticationInfo(AuthInfo),
    /// `Proxy-Authentication-Info`.
    ProxyAuthenticationInfo(AuthInfo),
    /// `Error-Info` entries.
    ErrorInfo(Vec<InfoUri>),
    /// `Alert-Info` entries.
    AlertInfo(Vec<InfoUri>),
    /// `Reply-To`.
    ReplyTo(Box<ReplyTo>),
    /// `Warning`.
    Warning(Warning),
    /// `Refer-To`.
    ReferTo(Box<ReferTo>),
    /// `Referred-By`.
    ReferredBy(Box<ReferredBy>),
    /// `Replaces`.
    Replaces(Box<Replaces>),
    /// `Refer-Sub`.
    ReferSub(ReferSub),
    /// `Session-Expires`.
    SessionExpires(SessionExpires),
    /// `Min-SE`.
    MinSE(MinSE),
    /// `Reason` entries.
    Reason(Vec<ReasonValue>),
    /// `Security-Client` entries.
    SecurityClient(Vec<SecurityMechanism>),
    /// `Security-Server` entries.
    SecurityServer(Vec<SecurityMechanism>),
    /// `Security-Verify` entries.
    SecurityVerify(Vec<SecurityMechanism>),
    /// `Privacy`.
    Privacy(Privacy),
    /// `P-Asserted-Identity` entries.
    PAssertedIdentity(Vec<crate::addr::NameAddr>),
    /// `P-Preferred-Identity` entries.
    PPreferredIdentity(Vec<crate::addr::NameAddr>),
    /// `Remote-Party-ID` entries.
    RemotePartyId(Vec<RemotePartyIdValue>),
    /// `Identity`.
    Identity(Box<Identity>),
    /// `SIP-ETag`.
    SipETag(EntityTag),
    /// `SIP-If-Match`.
    SipIfMatch(EntityTag),
    /// `Content-Type`.
    ContentType(Box<ContentType>),
    /// `Content-Encoding`.
    ContentEncoding(ContentEncoding),
    /// `Content-Language`.
    ContentLanguage(ContentLanguage),
    /// `Content-Disposition`.
    ContentDisposition(Box<ContentDisposition>),
    /// `Content-Length`.
    ContentLength(ContentLength),
    /// `Content-Location`.
    ContentLocation(ContentLocation),
    /// `Content-Base`.
    ContentBase(ContentBase),
    /// `Content-ID`.
    ContentId(ContentId),
    /// `Content-MD5`.
    ContentMd5(ContentMd5),
    /// `Content-Transfer-Encoding`.
    ContentTransferEncoding(ContentTransferEncoding),
    /// `MIME-Version`.
    MimeVersion(MimeVersion),
    /// Unknown or extension header retained as raw unfolded bytes.
    Unknown(Vec<u8>),
}

fn map_msg<T>(result: std::result::Result<T, sofia_msg::MsgError>) -> Result<T> {
    result.map_err(SipError::Message)
}

fn comma_only(input: &[u8]) -> bool {
    input
        .iter()
        .all(|byte| matches!(byte, b',' | b' ' | b'\t' | b'\r' | b'\n'))
}

impl SipHeaderValue {
    pub(crate) fn singleton_bit(&self) -> Option<u64> {
        Some(match self {
            Self::MaxForwards(_) => 1 << 0,
            Self::From(_) => 1 << 1,
            Self::To(_) => 1 << 2,
            Self::CallId(_) => 1 << 3,
            Self::CSeq(_) => 1 << 4,
            Self::RSeq(_) => 1 << 5,
            Self::RAck(_) => 1 << 6,
            Self::Expires(_) => 1 << 7,
            Self::Date(_) => 1 << 8,
            Self::RetryAfter(_) => 1 << 9,
            Self::Timestamp(_) => 1 << 10,
            Self::MinExpires(_) => 1 << 11,
            Self::Subject(_) => 1 << 12,
            Self::Priority(_) => 1 << 13,
            Self::Organization(_) => 1 << 14,
            Self::Server(_) => 1 << 15,
            Self::UserAgent(_) => 1 << 16,
            Self::Event(_) => 1 << 17,
            Self::SubscriptionState(_) => 1 << 18,
            Self::ReplyTo(_) => 1 << 19,
            Self::ReferTo(_) => 1 << 20,
            Self::ReferredBy(_) => 1 << 21,
            Self::Replaces(_) => 1 << 22,
            Self::ReferSub(_) => 1 << 23,
            Self::SessionExpires(_) => 1 << 24,
            Self::MinSE(_) => 1 << 25,
            Self::Privacy(_) => 1 << 26,
            Self::SipETag(_) => 1 << 27,
            Self::SipIfMatch(_) => 1 << 28,
            Self::ContentType(_) => 1 << 29,
            Self::ContentDisposition(_) => 1 << 30,
            Self::ContentLength(_) => 1 << 31,
            Self::ContentLocation(_) => 1 << 32,
            Self::ContentBase(_) => 1 << 33,
            Self::ContentId(_) => 1 << 34,
            Self::ContentMd5(_) => 1 << 35,
            Self::ContentTransferEncoding(_) => 1 << 36,
            Self::MimeVersion(_) => 1 << 37,
            _ => return None,
        })
    }

    /// Parses a header value after long/compact name canonicalization.
    pub fn parse(canonical_name: &str, input: &[u8]) -> Result<Self> {
        Self::parse_trimmed(canonical_name, trim_lws(input))
    }

    /// Parses a value whose surrounding linear whitespace is already trimmed.
    pub(crate) fn parse_trimmed(canonical_name: &str, input: &[u8]) -> Result<Self> {
        match canonical_name {
            "Via" => Ok(Self::Via(Via::parse_list(input)?)),
            "Route" => Ok(Self::Route(parse_route_entries(input)?)),
            "Record-Route" => Ok(Self::RecordRoute(parse_route_entries(input)?)),
            "Path" => Ok(Self::Path(parse_route_entries(input)?)),
            "Service-Route" => Ok(Self::ServiceRoute(parse_route_entries(input)?)),
            "Max-Forwards" => Ok(Self::MaxForwards(MaxForwards::parse(input)?)),
            "From" => Ok(Self::From(Box::new(Addr::parse(input)?))),
            "To" => Ok(Self::To(Box::new(Addr::parse(input)?))),
            "Call-ID" => Ok(Self::CallId(CallId::parse(input)?)),
            "CSeq" => Ok(Self::CSeq(CSeq::parse(input)?)),
            "Contact" => Ok(Self::Contact(Contact::parse_list(input)?)),
            "RSeq" => Ok(Self::RSeq(RSeq::parse(input)?)),
            "RAck" => Ok(Self::RAck(RAck::parse(input)?)),
            "Request-Disposition" => Ok(Self::RequestDisposition(TokenList::parse(input)?)),
            "Accept-Contact" => Ok(Self::AcceptContact(CallerPrefsValue::parse_list(input)?)),
            "Reject-Contact" => Ok(Self::RejectContact(CallerPrefsValue::parse_list(input)?)),
            "Expires" => Ok(Self::Expires(Expires::parse(input)?)),
            "Date" => Ok(Self::Date(Date::parse(input)?)),
            "Retry-After" => Ok(Self::RetryAfter(Box::new(RetryAfter::parse(input)?))),
            "Timestamp" => Ok(Self::Timestamp(Timestamp::parse(input)?)),
            "Min-Expires" => Ok(Self::MinExpires(MinExpires::parse(input)?)),
            "Subject" => Ok(Self::Subject(TextValue::parse(input)?)),
            "Priority" => Ok(Self::Priority(Priority::parse(input)?)),
            "Call-Info" => Ok(Self::CallInfo(InfoUri::parse_list(input)?)),
            "Organization" => Ok(Self::Organization(TextValue::parse(input)?)),
            "Server" => Ok(Self::Server(TextValue::parse(input)?)),
            "User-Agent" => Ok(Self::UserAgent(TextValue::parse(input)?)),
            "In-Reply-To" => Ok(Self::InReplyTo(TokenList {
                items: parse_comma_list(input, parse_word_at_word_prefix)?
                    .iter()
                    .map(|item| crate::core::Token::from_slice(item))
                    .collect(),
            })),
            "Accept" => Ok(Self::Accept(if comma_only(input) {
                Accept::default()
            } else {
                map_msg(Accept::parse(input))?
            })),
            "Accept-Encoding" => Ok(Self::AcceptEncoding(if comma_only(input) {
                AcceptEncoding::default()
            } else {
                map_msg(AcceptEncoding::parse(input))?
            })),
            "Accept-Language" => Ok(Self::AcceptLanguage(if comma_only(input) {
                AcceptLanguage::default()
            } else {
                map_msg(AcceptLanguage::parse(input))?
            })),
            "Accept-Charset" => Ok(Self::AcceptCharset(if comma_only(input) {
                AcceptCharset::default()
            } else {
                map_msg(AcceptCharset::parse(input))?
            })),
            "Allow" => Ok(Self::Allow(TokenList::parse(input)?)),
            "Require" => Ok(Self::Require(TokenList::parse(input)?)),
            "Proxy-Require" => Ok(Self::ProxyRequire(TokenList::parse(input)?)),
            "Supported" => Ok(Self::Supported(TokenList::parse(input)?)),
            "Unsupported" => Ok(Self::Unsupported(TokenList::parse(input)?)),
            "Event" => Ok(Self::Event(Box::new(Event::parse(input)?))),
            "Allow-Events" => Ok(Self::AllowEvents(TokenList::parse(input)?)),
            "Subscription-State" => Ok(Self::SubscriptionState(Box::new(
                SubscriptionState::parse(input)?,
            ))),
            "Proxy-Authenticate" => Ok(Self::ProxyAuthenticate(map_msg(MsgAuth::parse(input))?)),
            "Proxy-Authorization" => Ok(Self::ProxyAuthorization(map_msg(MsgAuth::parse(input))?)),
            "Authorization" => Ok(Self::Authorization(map_msg(MsgAuth::parse(input))?)),
            "WWW-Authenticate" => Ok(Self::WwwAuthenticate(map_msg(MsgAuth::parse(input))?)),
            "Authentication-Info" => Ok(Self::AuthenticationInfo(AuthInfo::parse(input)?)),
            "Proxy-Authentication-Info" => {
                Ok(Self::ProxyAuthenticationInfo(AuthInfo::parse(input)?))
            }
            "Error-Info" => Ok(Self::ErrorInfo(InfoUri::parse_list(input)?)),
            "Alert-Info" => Ok(Self::AlertInfo(InfoUri::parse_list(input)?)),
            "Reply-To" => Ok(Self::ReplyTo(Box::new(Addr::parse(input)?))),
            "Warning" => Ok(Self::Warning(map_msg(Warning::parse(input))?)),
            "Refer-To" => Ok(Self::ReferTo(Box::new(ReferTo::parse(input)?))),
            "Referred-By" => Ok(Self::ReferredBy(Box::new(ReferredBy::parse(input)?))),
            "Replaces" => Ok(Self::Replaces(Box::new(Replaces::parse(input)?))),
            "Refer-Sub" => Ok(Self::ReferSub(ReferSub::parse(input)?)),
            "Session-Expires" => Ok(Self::SessionExpires(SessionExpires::parse(input)?)),
            "Min-SE" => Ok(Self::MinSE(MinSE::parse(input)?)),
            "Reason" => Ok(Self::Reason(ReasonValue::parse_list(input)?)),
            "Security-Client" => Ok(Self::SecurityClient(SecurityMechanism::parse_list(input)?)),
            "Security-Server" => Ok(Self::SecurityServer(SecurityMechanism::parse_list(input)?)),
            "Security-Verify" => Ok(Self::SecurityVerify(SecurityMechanism::parse_list(input)?)),
            "Privacy" => Ok(Self::Privacy(Privacy::parse(input)?)),
            "P-Asserted-Identity" => Ok(Self::PAssertedIdentity(parse_pidentity(input)?)),
            "P-Preferred-Identity" => Ok(Self::PPreferredIdentity(parse_pidentity(input)?)),
            "Remote-Party-ID" => Ok(Self::RemotePartyId(RemotePartyIdValue::parse_list(input)?)),
            "Identity" => Ok(Self::Identity(Box::new(Identity::parse(input)?))),
            "SIP-ETag" => Ok(Self::SipETag(EntityTag::parse(input)?)),
            "SIP-If-Match" => Ok(Self::SipIfMatch(EntityTag::parse(input)?)),
            "Content-Type" => Ok(Self::ContentType(Box::new(map_msg(ContentType::parse(
                input,
            ))?))),
            "Content-Encoding" => Ok(Self::ContentEncoding(map_msg(ContentEncoding::parse(
                input,
            ))?)),
            "Content-Language" => Ok(Self::ContentLanguage(map_msg(ContentLanguage::parse(
                input,
            ))?)),
            "Content-Disposition" => Ok(Self::ContentDisposition(Box::new(map_msg(
                ContentDisposition::parse(input),
            )?))),
            "Content-Length" => Ok(Self::ContentLength(map_msg(ContentLength::parse(input))?)),
            "Content-Location" => Ok(Self::ContentLocation(map_msg(ContentLocation::parse(
                input,
            ))?)),
            "Content-Base" => Ok(Self::ContentBase(map_msg(ContentBase::parse(input))?)),
            "Content-ID" => Ok(Self::ContentId(map_msg(ContentId::parse(input))?)),
            "Content-MD5" => Ok(Self::ContentMd5(map_msg(ContentMd5::parse(input))?)),
            "Content-Transfer-Encoding" => Ok(Self::ContentTransferEncoding(map_msg(
                ContentTransferEncoding::parse(input),
            )?)),
            "MIME-Version" => Ok(Self::MimeVersion(map_msg(MimeVersion::parse(input))?)),
            _ => Ok(Self::Unknown(input.to_vec())),
        }
    }

    /// Encodes only the header value (without name, colon, or CRLF).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Via(values) => Via::encode_list(values),
            Self::Route(values)
            | Self::RecordRoute(values)
            | Self::Path(values)
            | Self::ServiceRoute(values) => encode_route_entries(values),
            Self::MaxForwards(value) => value.encode(),
            Self::From(value) | Self::To(value) | Self::ReplyTo(value) => value.encode(),
            Self::CallId(value) => value.encode(),
            Self::CSeq(value) => value.encode(),
            Self::Contact(values) => Contact::encode_list(values),
            Self::RSeq(value) => value.encode(),
            Self::RAck(value) => value.encode(),
            Self::RequestDisposition(value)
            | Self::InReplyTo(value)
            | Self::Allow(value)
            | Self::Require(value)
            | Self::ProxyRequire(value)
            | Self::Supported(value)
            | Self::Unsupported(value)
            | Self::AllowEvents(value) => value.encode(),
            Self::AcceptContact(values) | Self::RejectContact(values) => {
                CallerPrefsValue::encode_list(values)
            }
            Self::Expires(value) => value.encode(),
            Self::Date(value) => value.encode(),
            Self::RetryAfter(value) => value.encode(),
            Self::Timestamp(value) => value.encode(),
            Self::MinExpires(value) => value.encode(),
            Self::Subject(value)
            | Self::Organization(value)
            | Self::Server(value)
            | Self::UserAgent(value) => value.encode(),
            Self::Priority(value) => value.encode(),
            Self::CallInfo(values) | Self::ErrorInfo(values) | Self::AlertInfo(values) => {
                InfoUri::encode_list(values)
            }
            Self::Accept(value) => value.encode(),
            Self::AcceptEncoding(value) => value.encode(),
            Self::AcceptLanguage(value) => value.encode(),
            Self::AcceptCharset(value) => value.encode(),
            Self::Event(value) => value.encode(),
            Self::SubscriptionState(value) => value.encode(),
            Self::ProxyAuthenticate(value)
            | Self::ProxyAuthorization(value)
            | Self::Authorization(value)
            | Self::WwwAuthenticate(value) => value.encode(),
            Self::AuthenticationInfo(value) | Self::ProxyAuthenticationInfo(value) => {
                value.encode()
            }
            Self::Warning(value) => value.encode(),
            Self::ReferTo(value) => value.encode(),
            Self::ReferredBy(value) => value.encode(),
            Self::Replaces(value) => value.encode(),
            Self::ReferSub(value) => value.encode(),
            Self::SessionExpires(value) => value.encode(),
            Self::MinSE(value) => value.encode(),
            Self::Reason(values) => ReasonValue::encode_list(values),
            Self::SecurityClient(values)
            | Self::SecurityServer(values)
            | Self::SecurityVerify(values) => SecurityMechanism::encode_list(values),
            Self::Privacy(value) => value.encode(),
            Self::PAssertedIdentity(values) | Self::PPreferredIdentity(values) => {
                encode_pidentity(values)
            }
            Self::RemotePartyId(values) => RemotePartyIdValue::encode_list(values),
            Self::Identity(value) => value.encode(),
            Self::SipETag(value) | Self::SipIfMatch(value) => value.encode(),
            Self::ContentType(value) => value.encode(),
            Self::ContentEncoding(value) => value.encode(),
            Self::ContentLanguage(value) => value.encode(),
            Self::ContentDisposition(value) => value.encode(),
            Self::ContentLength(value) => value.encode(),
            Self::ContentLocation(value) => value.encode(),
            Self::ContentBase(value) => value.encode(),
            Self::ContentId(value) => value.encode(),
            Self::ContentMd5(value) => value.encode(),
            Self::ContentTransferEncoding(value) => value.encode(),
            Self::MimeVersion(value) => value.encode(),
            Self::Unknown(value) => value.clone(),
        }
    }

    pub(crate) fn encode_with_compact_into(&self, compact: bool, out: &mut impl BufMut) {
        match self {
            Self::Via(items) => Via::encode_list_into(items, compact, out),
            Self::Contact(items) => Contact::encode_list_into(items, compact, out),
            Self::From(value) | Self::To(value) | Self::ReplyTo(value) => {
                value.encode_with_compact_into(compact, out);
            }
            Self::RequestDisposition(value)
            | Self::InReplyTo(value)
            | Self::Allow(value)
            | Self::Require(value)
            | Self::ProxyRequire(value)
            | Self::Supported(value)
            | Self::Unsupported(value)
            | Self::AllowEvents(value) => {
                encode_token_list_into(&value.items, compact, out);
            }
            Self::CallId(value) => out.put_slice(&value.id),
            Self::CSeq(value) => {
                put_u64_ascii(u64::from(value.sequence), out);
                out.put_u8(b' ');
                out.put_slice(value.method.as_str().as_bytes());
            }
            Self::MaxForwards(value) => put_u64_ascii(u64::from(value.0), out),
            Self::Subject(value)
            | Self::Organization(value)
            | Self::Server(value)
            | Self::UserAgent(value) => out.put_slice(&value.0),
            _ => {
                let encoded = if compact {
                    self.encode_compact()
                } else {
                    self.encode()
                };
                out.put_slice(&encoded);
            }
        }
    }

    /// Returns true when this is an unknown or extension header.
    #[must_use]
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown(_))
    }
}

/// One SIP header field in message order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipHeader {
    /// Canonical long header name for known headers; original spelling for
    /// unknown extension headers.
    pub name: Cow<'static, str>,
    /// Typed or raw value.
    pub value: SipHeaderValue,
}

fn join_compact<T: AsRef<[u8]>>(items: impl IntoIterator<Item = T>) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, item) in items.into_iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(item.as_ref());
    }
    out
}

fn encode_accept_entries_compact(accept: &Accept) -> Vec<u8> {
    join_compact(accept.entries.iter().map(|entry| {
        let mut item = entry.media_type.clone();
        item.extend_from_slice(&sofia_msg::msg_params_e(&entry.params));
        item
    }))
}

fn encode_accept_any_compact(entries: &[sofia_msg::AcceptAnyEntry]) -> Vec<u8> {
    join_compact(entries.iter().map(|entry| {
        let mut item = entry.token.clone();
        item.extend_from_slice(&sofia_msg::msg_params_e(&entry.params));
        item
    }))
}

fn encode_warning_compact(warning: &Warning) -> Vec<u8> {
    join_compact(warning.entries.iter().map(|entry| {
        let mut item = format!("{:03} ", entry.code).into_bytes();
        item.extend_from_slice(&entry.host);
        if let Some(port) = &entry.port {
            item.push(b':');
            item.extend_from_slice(port);
        }
        item.push(b' ');
        item.extend_from_slice(&sofia_msg::msg_quote(&entry.text));
        item
    }))
}

fn token_items_compact<T: AsRef<[u8]> + Clone>(items: &[T]) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(item.as_ref());
    }
    out
}

impl SipHeaderValue {
    /// Encodes using compact list separators, as upstream does when the
    /// message compact flag is set.
    #[must_use]
    pub fn encode_compact(&self) -> Vec<u8> {
        match self {
            Self::Via(items) => join_compact(items.iter().map(Via::encode)),
            Self::Route(items)
            | Self::RecordRoute(items)
            | Self::Path(items)
            | Self::ServiceRoute(items) => crate::addr::encode_route_entries_compact(items),
            Self::Contact(items) => join_compact(items.iter().map(Contact::encode_compact)),
            Self::From(value) | Self::To(value) | Self::ReplyTo(value) => value.encode_compact(),
            Self::RequestDisposition(value)
            | Self::Allow(value)
            | Self::Require(value)
            | Self::ProxyRequire(value)
            | Self::Supported(value)
            | Self::Unsupported(value)
            | Self::AllowEvents(value)
            | Self::InReplyTo(value) => token_items_compact(&value.items),
            Self::CallInfo(items) | Self::ErrorInfo(items) | Self::AlertInfo(items) => {
                join_compact(items.iter().map(InfoUri::encode))
            }
            Self::Accept(value) => encode_accept_entries_compact(value),
            Self::AcceptEncoding(value) => encode_accept_any_compact(&value.entries),
            Self::AcceptLanguage(value) => encode_accept_any_compact(&value.entries),
            Self::AcceptCharset(value) => encode_accept_any_compact(&value.entries),
            Self::AcceptContact(items) | Self::RejectContact(items) => {
                join_compact(items.iter().map(CallerPrefsValue::encode))
            }
            Self::ReferTo(value) => value.encode_compact(),
            Self::ReferredBy(value) => value.encode_compact(),
            Self::Reason(items) => join_compact(items.iter().map(ReasonValue::encode)),
            Self::SecurityClient(items)
            | Self::SecurityServer(items)
            | Self::SecurityVerify(items) => {
                join_compact(items.iter().map(SecurityMechanism::encode))
            }
            Self::PAssertedIdentity(items) | Self::PPreferredIdentity(items) => {
                join_compact(items.iter().map(NameAddr::encode_compact))
            }
            Self::RemotePartyId(items) => {
                join_compact(items.iter().map(RemotePartyIdValue::encode_compact))
            }
            Self::AuthenticationInfo(value) | Self::ProxyAuthenticationInfo(value) => {
                token_items_compact(&value.items)
            }
            Self::Warning(value) => encode_warning_compact(value),
            Self::RetryAfter(value) => value.encode_compact(),
            Self::ContentEncoding(value) => token_items_compact(&value.items),
            Self::ContentLanguage(value) => token_items_compact(&value.items),
            Self::ProxyAuthenticate(value)
            | Self::ProxyAuthorization(value)
            | Self::Authorization(value)
            | Self::WwwAuthenticate(value) => value.encode_compact(),
            _ => self.encode(),
        }
    }
}

impl SipHeader {
    /// Creates a header from a canonical name and typed value.
    #[must_use]
    pub fn new(name: impl Into<Cow<'static, str>>, value: SipHeaderValue) -> Self {
        Self {
            name: name.into(),
            value,
        }
    }

    /// Parses one header using a long or compact header name.
    pub fn parse(name: &[u8], input: &[u8]) -> Result<Self> {
        let Some(canonical) = canonical_header_name(name) else {
            let name = Cow::Owned(String::from_utf8_lossy(trim_lws(name)).into_owned());
            return Ok(Self::new(
                name,
                SipHeaderValue::Unknown(trim_lws(input).to_vec()),
            ));
        };
        Ok(Self::new(
            canonical,
            SipHeaderValue::parse(canonical, input)?,
        ))
    }

    /// Encodes `Name: value` without CRLF.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with_compact(false)
    }

    /// Encodes `Name: value` without CRLF, optionally using compact names.
    #[must_use]
    pub fn encode_with_compact(&self, compact: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.name.len() + 64);
        self.encode_with_compact_into(compact, &mut out);
        out
    }

    pub(crate) fn encode_with_compact_into(&self, compact: bool, out: &mut impl BufMut) {
        if compact {
            if let Some(short) = compact_header_name(&self.name) {
                out.put_u8(short);
            } else {
                out.put_slice(self.name.as_bytes());
            }
            out.put_u8(b':');
        } else {
            out.put_slice(self.name.as_bytes());
            out.put_slice(b": ");
        }
        self.value.encode_with_compact_into(compact, out);
    }
}

/// Encodes a typed header value as a standalone string, the safe Rust
/// equivalent of upstream `sip_header_as_string()` for one value.
#[must_use]
pub fn sip_header_as_string(header: &SipHeader) -> String {
    String::from_utf8_lossy(&header.value.encode()).into_owned()
}
