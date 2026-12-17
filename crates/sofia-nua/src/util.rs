//! Message construction helpers shared by the user-agent modules.

use bytes::Bytes;
use sofia_msg::{ContentLength, ContentType, MsgParam};
use sofia_nta::IncomingHandle;
use sofia_sip::{
    canonical_header_name, Addr, CSeq, Contact, Event, Expires, MinSE, SessionExpires, SipHeader,
    SipHeaderValue, SipMessage, SipMethod, TokenList,
};
use sofia_url::Url;

use crate::config::NuaConfig;
use crate::error::{NuaError, Result};

/// Parses an address-of-record or display address.
pub(crate) fn parse_addr(text: &str) -> Result<Addr> {
    let addr = Addr::parse(text.as_bytes())?;
    // Sofia accepts the bare addr-spec form everywhere. Keep it as-is; NTA
    // adds a From tag when one is needed.
    if addr.url.scheme == sofia_url::UrlScheme::Any {
        return Err(NuaError::InvalidConfiguration(
            "wildcard address cannot identify a user agent".to_owned(),
        ));
    }
    Ok(addr)
}

/// Builds the single Contact value advertised by this user agent.
pub(crate) fn contact_from_uri(uri: &str) -> Result<Contact> {
    let url = Url::parse(uri)?;
    Ok(Contact {
        display: None,
        url: Box::new(url),
        params: Vec::new(),
        comment: None,
        q: None,
        expires: None,
    })
}

/// Converts owned strings to a SIP token-list value.
pub(crate) fn token_list(items: &[String]) -> TokenList {
    TokenList {
        items: items
            .iter()
            .map(|item| sofia_sip::Token::from_slice(item.as_bytes()))
            .collect(),
    }
}

/// Adds the user agent's normal Contact, Allow, and Supported headers.
pub(crate) fn apply_common_headers(
    message: &mut SipMessage,
    config: &NuaConfig,
    contact_uri: &str,
    include_contact: bool,
) -> Result<()> {
    if include_contact {
        message.set_typed_header(
            "Contact",
            SipHeaderValue::Contact(vec![contact_from_uri(contact_uri)?]),
        );
    }
    if !config.allow.is_empty() {
        message.set_typed_header("Allow", SipHeaderValue::Allow(token_list(&config.allow)));
    }
    if !config.supported.is_empty() {
        message.set_typed_header(
            "Supported",
            SipHeaderValue::Supported(token_list(&config.supported)),
        );
    }
    Ok(())
}

/// Adds RFC 4028 session-timer proposal headers to an INVITE or UPDATE.
pub(crate) fn apply_session_timer_headers(
    message: &mut SipMessage,
    config: &NuaConfig,
    renegotiation: Option<(crate::session::SessionTimerState, bool)>,
) {
    if config.session_timer_secs == 0 {
        return;
    }
    // On the initial INVITE the endpoint offers to be the refresher. On a
    // re-INVITE or UPDATE the current roles and interval are carried over,
    // both because omitting Session-Expires would cancel the timer and
    // because RFC 4028 Section 7.4 asks endpoints not to flip roles in
    // every refresh.
    let (delta, token) = match renegotiation {
        Some((timer, call_uas)) => (timer.interval, timer.refresher.wire_token(call_uas)),
        None => (config.session_timer_secs, "uac"),
    };
    message.set_typed_header(
        "Session-Expires",
        SipHeaderValue::SessionExpires(SessionExpires {
            delta,
            params: vec![MsgParam::from_slice(
                format!("refresher={token}").as_bytes(),
            )],
            refresher: Some(token.as_bytes().into()),
        }),
    );
    message.set_typed_header(
        "Min-SE",
        SipHeaderValue::MinSE(MinSE {
            delta: config.min_se,
            params: Vec::new(),
        }),
    );
}

/// Negotiates and applies RFC 4028 timer headers to a successful session
/// response. Returns the accepted interval and refresher role.
pub(crate) fn apply_session_timer_response(
    response: &mut SipMessage,
    request: &SipMessage,
    config: &NuaConfig,
    call_uas: bool,
) -> Option<(u64, crate::session::SessionRefresher)> {
    let (requested, refresher) = session_expires(request)?;
    let interval = requested.max(config.min_se).max(1);
    // RFC 4028 Table 2: the response echoes a `uac` request unchanged and
    // cannot override it. Absent a preference this implementation chooses
    // to perform refreshes itself. The echoed token is wire-oriented; the
    // value returned for storage is converted because the peer may be the
    // transaction UAC even when it was the callee of the initial INVITE.
    let wire_uac = refresher
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case("uac"));
    let token: &[u8] = if wire_uac { b"uac" } else { b"uas" };
    response.set_typed_header(
        "Session-Expires",
        SipHeaderValue::SessionExpires(SessionExpires {
            delta: interval,
            params: vec![MsgParam::from_slice(
                format!("refresher={}", String::from_utf8_lossy(token)).as_bytes(),
            )],
            refresher: Some(token.into()),
        }),
    );
    let stored = crate::session::SessionRefresher::from_wire(wire_uac, false, call_uas);
    Some((interval, stored))
}

/// Whether a message advertises UPDATE support in its Allow header.
pub(crate) fn allows_update(message: &SipMessage) -> bool {
    message.headers_named("Allow").any(|header| {
        if let SipHeaderValue::Allow(tokens) = &header.value {
            tokens
                .items
                .iter()
                .any(|item| item.eq_ignore_ascii_case(b"update"))
        } else {
            false
        }
    })
}

/// Sets Content-Type and a body. Content-Length is normalized by the
/// transaction/transport layer when the message is prepared for transmission.
pub(crate) fn set_payload(
    message: &mut SipMessage,
    content_type: &str,
    body: impl Into<Bytes>,
) -> Result<()> {
    let parsed = ContentType::parse(content_type.as_bytes()).map_err(|error| {
        NuaError::InvalidOperation(format!("invalid content type {content_type:?}: {error}"))
    })?;
    message.set_typed_header(
        "Content-Type",
        SipHeaderValue::ContentType(Box::new(parsed)),
    );
    let body = body.into();
    message.set_typed_header(
        "Content-Length",
        SipHeaderValue::ContentLength(ContentLength(u32::try_from(body.len()).unwrap_or(u32::MAX))),
    );
    message.set_body(body);
    Ok(())
}

/// Validates an RFC 3261 token used for method features and event packages.
pub(crate) fn validate_token(value: &str, description: &str) -> Result<()> {
    if value.is_empty() || sofia_bnf::span_rfc3261_token(value) != value.len() {
        return Err(NuaError::InvalidOperation(format!(
            "{description} {value:?} is not a valid SIP token"
        )));
    }
    Ok(())
}

/// Generates a unique token suitable for Call-IDs and SIP entity tags using
/// the same GUID facility as the rest of the Sofia runtime.
pub(crate) fn unique_token() -> String {
    sofia_su::SuGuid::generate().to_string()
}

/// Applies application extension headers. Headers central to dialog or
/// transaction correctness are deliberately ignored when they conflict with
/// stack-generated values.
pub(crate) fn apply_extra_headers(message: &mut SipMessage, headers: &[String]) {
    const PROTECTED: &[&str] = &[
        "Via",
        "From",
        "To",
        "Call-ID",
        "CSeq",
        "Max-Forwards",
        "Contact",
        "Route",
        "Record-Route",
        "Content-Length",
    ];
    for raw in headers {
        let Some((name, value)) = raw.split_once(':') else {
            continue;
        };
        let canonical = canonical_header_name(name.trim().as_bytes())
            .unwrap_or(name.trim())
            .to_owned();
        if PROTECTED.iter().any(|protected| protected == &canonical) {
            continue;
        }
        let parsed = SipHeaderValue::parse(&canonical, value.trim().as_bytes())
            .unwrap_or_else(|_| SipHeaderValue::Unknown(value.trim().as_bytes().to_vec()));
        message.set_header(SipHeader::new(canonical, parsed));
    }
}

/// Builds a complete response to an incoming transaction using the stable
/// transaction To tag.
pub(crate) fn build_response(
    transaction: &IncomingHandle,
    status: u16,
    reason: Option<&str>,
    user_agent: Option<&str>,
) -> Result<SipMessage> {
    let tag = transaction.to_tag();
    Ok(sofia_nta::stateless::build_response(
        &transaction.request(),
        status,
        reason,
        user_agent,
        Some(&tag),
    )?)
}

/// Extracts response status, using zero when the message is not a response.
pub(crate) fn response_status(message: &SipMessage) -> u16 {
    message.status_line().map_or(0, |line| line.status)
}

/// Extracts a textual Event package token.
pub(crate) fn event_package(message: &SipMessage) -> Option<String> {
    message.event().and_then(|event| {
        std::str::from_utf8(&event.event_type)
            .ok()
            .map(str::to_owned)
    })
}

/// Returns whether the message contains a token in Supported or Require.
pub(crate) fn has_feature_token(message: &SipMessage, header: &str, token: &str) -> bool {
    message.headers_named(header).any(|field| {
        let items = match &field.value {
            SipHeaderValue::Supported(list) | SipHeaderValue::Require(list) => &list.items,
            _ => return false,
        };
        items
            .iter()
            .any(|item| item.eq_ignore_ascii_case(token.as_bytes()))
    })
}

/// Parses the first Min-SE header value.
pub(crate) fn min_se_value(message: &SipMessage) -> Option<u64> {
    message
        .headers_named("Min-SE")
        .find_map(|header| match &header.value {
            SipHeaderValue::MinSE(value) => Some(value.delta),
            _ => None,
        })
}

/// Parses a Session-Expires header, returning interval and refresher role.
pub(crate) fn session_expires(message: &SipMessage) -> Option<(u64, Option<String>)> {
    message
        .headers_named("Session-Expires")
        .find_map(|header| match &header.value {
            SipHeaderValue::SessionExpires(value) => {
                let refresher = value
                    .refresher
                    .as_deref()
                    .and_then(|raw| std::str::from_utf8(raw).ok())
                    .map(str::to_owned);
                Some((value.delta, refresher))
            }
            _ => None,
        })
}

/// Creates an Event header value with no parameters.
pub(crate) fn event_header(event: &str) -> Event {
    Event {
        event_type: event.as_bytes().to_vec(),
        params: Vec::new(),
        id: None,
    }
}

/// Creates an Expires header in delta-seconds form.
pub(crate) fn expires_header(expires: u32) -> Expires {
    Expires {
        date: 0,
        delta: u64::from(expires),
    }
}

/// Creates a CSeq header.
pub(crate) fn cseq_header(sequence: u32, method: SipMethod) -> CSeq {
    CSeq { sequence, method }
}

/// Converts a URI string to a To/name-addr value without a tag.
pub(crate) fn to_addr(uri: &str) -> Result<Addr> {
    let url = Url::parse(uri)?;
    Ok(Addr {
        display: None,
        url: Box::new(url),
        params: Vec::new(),
        tag: None,
    })
}

/// Tests whether the body is nonempty SDP.
pub(crate) fn body_as_sdp(message: &SipMessage) -> Option<String> {
    if message.body.is_empty() {
        return None;
    }
    let is_sdp = message
        .header("Content-Type")
        .and_then(|header| match &header.value {
            SipHeaderValue::ContentType(value) => {
                Some(value.media_type.eq_ignore_ascii_case(b"application/sdp"))
            }
            _ => None,
        })
        .unwrap_or(true);
    if !is_sdp {
        return None;
    }
    std::str::from_utf8(&message.body).ok().map(str::to_owned)
}
