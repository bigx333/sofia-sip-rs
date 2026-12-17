//! Incoming request validation helpers ported from upstream `nta_check.c`.
//!
//! Each function inspects a request and either accepts it or returns a SIP
//! error response carrying the extension headers required by the relevant
//! RFC. The application remains responsible for actually sending the response
//! through its server-transaction handle.

use sofia_sip::{SipHeaderValue, SipMessage, SipMethod};

fn token_lists<'a>(message: &'a SipMessage, name: &'a str) -> Vec<&'a [u8]> {
    message
        .headers_named(name)
        .flat_map(|header| match &header.value {
            SipHeaderValue::Require(list)
            | SipHeaderValue::ProxyRequire(list)
            | SipHeaderValue::Supported(list)
            | SipHeaderValue::Unsupported(list)
            | SipHeaderValue::Allow(list)
            | SipHeaderValue::AllowEvents(list) => list
                .items
                .iter()
                .map(|item| item.as_slice())
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect()
}

fn token_matches(left: &[u8], right: &[u8]) -> bool {
    left.eq_ignore_ascii_case(right)
}

fn token_in_list(token: &[u8], supported: &[impl AsRef<[u8]>]) -> bool {
    supported
        .iter()
        .any(|candidate| token_matches(token, candidate.as_ref()))
}

fn first_header<'a, T>(
    message: &'a SipMessage,
    name: &'a str,
    extract: impl Fn(&'a SipHeaderValue) -> Option<T>,
) -> Option<T> {
    message
        .headers_named(name)
        .find_map(|header| extract(&header.value))
}

fn content_type(message: &SipMessage) -> Option<sofia_msg::ContentType> {
    first_header(message, "Content-Type", |value| match value {
        SipHeaderValue::ContentType(content_type) => Some((**content_type).clone()),
        _ => None,
    })
}

fn content_encoding(message: &SipMessage) -> Option<sofia_msg::ContentEncoding> {
    first_header(message, "Content-Encoding", |value| match value {
        SipHeaderValue::ContentEncoding(encoding) => Some(encoding.clone()),
        _ => None,
    })
}

fn content_disposition(message: &SipMessage) -> Option<sofia_msg::ContentDisposition> {
    first_header(message, "Content-Disposition", |value| match value {
        SipHeaderValue::ContentDisposition(disposition) => Some((**disposition).clone()),
        _ => None,
    })
}

fn accept(message: &SipMessage) -> Option<sofia_msg::Accept> {
    first_header(message, "Accept", |value| match value {
        SipHeaderValue::Accept(accept) => Some(accept.clone()),
        _ => None,
    })
}

fn session_expires(message: &SipMessage) -> Option<sofia_sip::SessionExpires> {
    first_header(message, "Session-Expires", |value| match value {
        SipHeaderValue::SessionExpires(session_expires) => Some((*session_expires).clone()),
        _ => None,
    })
}

fn min_se(message: &SipMessage) -> Option<sofia_sip::MinSE> {
    first_header(message, "Min-SE", |value| match value {
        SipHeaderValue::MinSE(min_se) => Some(min_se.clone()),
        _ => None,
    })
}

/// Validates `Require` option tags in an incoming request.
///
/// `supported_extensions` is the responder's extension list. If any required
/// token is absent from that list, a `420 Bad Extension` response is returned
/// with an `Unsupported` header enumerating the missing tokens. Matching is
/// ASCII case-insensitive and duplicate unsupported tokens are emitted once.
pub fn check_required<S: AsRef<[u8]>>(
    request: &SipMessage,
    supported_extensions: &[S],
) -> Option<SipMessage> {
    let mut unsupported = Vec::<Vec<u8>>::new();
    for token in token_lists(request, "Require") {
        if !token_in_list(token, supported_extensions)
            && !unsupported
                .iter()
                .any(|existing| token_matches(existing, token))
        {
            unsupported.push(token.to_vec());
        }
    }
    if unsupported.is_empty() {
        return None;
    }
    let mut response = crate::stateless::build_response(request, 420, None, None, None).ok()?;
    response.add_token_list_header("Unsupported", unsupported);
    response.set_typed_header(
        "Supported",
        SipHeaderValue::Supported(sofia_sip::TokenList {
            items: supported_extensions
                .iter()
                .map(|token| sofia_sip::Token::from_slice(token.as_ref()))
                .collect(),
        }),
    );
    Some(response)
}

/// Validates that the requester supports every extension required by the
/// responder, matching upstream `nta_check_supported()`.
///
/// `required_extensions` is the responder's requirement list. If any token is
/// absent from the request's `Supported` header, a `421 Extension Required`
/// response is returned with a `Require` header containing the complete local
/// requirement list.
pub fn check_supported<S: AsRef<[u8]>>(
    request: &SipMessage,
    required_extensions: &[S],
) -> Option<SipMessage> {
    let supported = token_lists(request, "Supported");
    let missing_required = required_extensions.iter().any(|required| {
        !supported
            .iter()
            .any(|token| token_matches(token, required.as_ref()))
    });
    if !missing_required {
        return None;
    }
    let mut response = crate::stateless::build_response(request, 421, None, None, None).ok()?;
    response.add_token_list_header(
        "Require",
        required_extensions
            .iter()
            .map(|token| token.as_ref().to_vec())
            .collect(),
    );
    Some(response)
}

/// Validates that the request method is in `allowed_methods`.
///
/// A disallowed method yields `405 Method Not Allowed` with an Allow header
/// containing the union of the supplied methods and methods already present
/// in the request's Allow header, matching upstream behavior.
pub fn check_method(request: &SipMessage, allowed_methods: &[SipMethod]) -> Option<SipMessage> {
    let Some(method) = request.request_line().map(|line| line.method.clone()) else {
        return crate::stateless::build_response(request, 400, None, None, None).ok();
    };
    if allowed_methods.contains(&method) {
        return None;
    }

    let mut allow = Vec::<Vec<u8>>::new();
    for method in allowed_methods {
        allow.push(method.as_str().as_bytes().to_vec());
    }
    for existing in request.allow_items() {
        if !allow.iter().any(|item| token_matches(item, existing)) {
            allow.push(existing.to_vec());
        }
    }

    let status = if matches!(method, SipMethod::Extension(_)) {
        501
    } else {
        405
    };
    let mut response = crate::stateless::build_response(request, status, None, None, None).ok()?;
    response.add_token_list_header("Allow", allow);
    Some(response)
}

fn accept_entries(acceptable_types: &[&str]) -> sofia_msg::Accept {
    let entries = acceptable_types
        .iter()
        .map(|media_type| {
            let mut parts = media_type.splitn(2, '/');
            let main_type = sofia_msg::parser_util::MsgParam::from_slice(
                parts.next().unwrap_or_default().as_bytes(),
            );
            let subtype = sofia_msg::parser_util::MsgParam::from_slice(
                parts.next().unwrap_or_default().as_bytes(),
            );
            let mut full = main_type.clone();
            full.push(b'/');
            full.extend_from_slice(&subtype);
            sofia_msg::AcceptEntry {
                media_type: full,
                main_type,
                subtype,
                params: Vec::new(),
                q: None,
            }
        })
        .collect();
    sofia_msg::Accept { entries }
}

/// Validates session content in a request, matching upstream
/// `nta_check_session_content()`.
///
/// `acceptable_types` is the list of media types acceptable for
/// `Content-Disposition: session` (typically `["application/sdp"]`). Missing
/// content is acceptable. Missing Content-Type is treated as SDP when the
/// payload starts with `v=0`. Non-session content is acceptable only when its
/// disposition explicitly contains `handling=optional`. Content-Encoding is
/// acceptable when absent/empty, `gzip`, or `deflate`. Rejection responses are
/// `415 Unsupported Media Type` and advertise the acceptable media types in
/// an Accept header.
pub fn check_session_content(
    request: &SipMessage,
    acceptable_types: &[&str],
) -> Option<SipMessage> {
    if request.body.is_empty() {
        return None;
    }

    let disposition = content_disposition(request);
    let acceptable_type = if disposition.as_ref().is_none_or(|disposition| {
        disposition
            .disposition_type
            .eq_ignore_ascii_case(b"session")
    }) {
        let content_type = content_type(request).map(|content_type| content_type.media_type);
        let content_type = content_type.or_else(|| {
            request
                .body
                .get(..3)
                .filter(|prefix| prefix.eq_ignore_ascii_case(b"v=0"))
                .map(|_| sofia_msg::parser_util::MsgParam::from_slice(b"application/sdp"))
        });
        content_type.is_some_and(|content_type| {
            acceptable_types
                .iter()
                .any(|acceptable| content_type.eq_ignore_ascii_case(acceptable.as_bytes()))
        })
    } else {
        disposition.is_some_and(|disposition| disposition.optional)
    };

    let acceptable_encoding = content_encoding(request).is_none_or(|encoding| {
        encoding.items.first().is_none_or(|first| {
            first.is_empty()
                || first.eq_ignore_ascii_case(b"gzip")
                || first.eq_ignore_ascii_case(b"deflate")
        })
    });

    if acceptable_type && acceptable_encoding {
        return None;
    }
    let mut response = crate::stateless::build_response(request, 415, None, None, None).ok()?;
    response.set_typed_header(
        "Accept",
        SipHeaderValue::Accept(accept_entries(acceptable_types)),
    );
    Some(response)
}

fn q_value_is_nonzero(q: Option<&[u8]>) -> bool {
    let Some(q) = q else {
        return true;
    };
    let Ok(text) = std::str::from_utf8(q) else {
        return true;
    };
    text.parse::<f64>() != Ok(0.0)
}

/// Validates the request Accept header against response media types the
/// application can produce.
///
/// Wildcards and parameters are ignored after media-range matching in the
/// same way as upstream's compact helper. Entries with `q=0` do not accept a
/// type. On failure a `406 Not Acceptable` response is returned with an
/// Accept header containing `acceptable_types`.
pub fn check_accept(request: &SipMessage, acceptable_types: &[&str]) -> Option<SipMessage> {
    let method = request.cseq().map(|cseq| cseq.method.clone());
    let accept_header = accept(request);
    if accept_header.is_none()
        && matches!(
            method,
            Some(SipMethod::Invite)
                | Some(SipMethod::Options)
                | Some(SipMethod::Prack)
                | Some(SipMethod::Update)
        )
        && acceptable_types
            .iter()
            .any(|acceptable| acceptable.eq_ignore_ascii_case("application/sdp"))
    {
        return None;
    }
    let Some(accept_header) = accept_header else {
        let mut response = crate::stateless::build_response(request, 406, None, None, None).ok()?;
        response.set_typed_header(
            "Accept",
            SipHeaderValue::Accept(accept_entries(acceptable_types)),
        );
        return Some(response);
    };

    for accepted in acceptable_types {
        let mut parts = accepted.splitn(2, '/');
        let accepted_main = parts.next().unwrap_or_default();
        let accepted_subtype = parts.next().unwrap_or_default();
        for entry in &accept_header.entries {
            let entry_main = String::from_utf8_lossy(&entry.main_type);
            let entry_subtype = String::from_utf8_lossy(&entry.subtype);
            let main_matches = entry_main == "*" || entry_main.eq_ignore_ascii_case(accepted_main);
            let subtype_matches =
                entry_subtype == "*" || entry_subtype.eq_ignore_ascii_case(accepted_subtype);
            if main_matches && subtype_matches && q_value_is_nonzero(entry.q.as_deref()) {
                return None;
            }
        }
    }

    let mut response = crate::stateless::build_response(request, 406, None, None, None).ok()?;
    response.set_typed_header(
        "Accept",
        SipHeaderValue::Accept(accept_entries(acceptable_types)),
    );
    Some(response)
}

/// Result of validating RFC 4028 session timer headers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionExpiresCheck {
    /// Effective minimum interval after considering the peer's Min-SE.
    pub effective_minimum: u64,
    /// A generated `422 Session Interval Too Small` response when validation
    /// failed.
    pub rejection: Option<SipMessage>,
}

/// Validates RFC 4028 Session-Expires / Min-SE for INVITE requests.
///
/// `minimum` is the responder's configured minimum. A peer-provided Min-SE
/// raises the effective minimum. If the offered Session-Expires delta is
/// smaller, the helper generates 422 carrying the effective minimum in
/// `Min-SE`, preserving upstream behavior.
pub fn check_session_expires(request: &SipMessage, minimum: u64) -> SessionExpiresCheck {
    if request.cseq().map(|cseq| &cseq.method) != Some(&SipMethod::Invite) {
        return SessionExpiresCheck {
            effective_minimum: minimum,
            rejection: None,
        };
    }

    let peer_min = min_se(request).map(|min_se| min_se.delta);
    let effective_minimum = peer_min.map_or(minimum, |peer| peer.max(minimum));
    let offered = session_expires(request).map(|session| session.delta);
    let rejection = if offered.is_some_and(|delta| delta < effective_minimum) {
        let mut response = crate::stateless::build_response(request, 422, None, None, None).ok();
        if let Some(response) = response.as_mut() {
            response.set_typed_header(
                "Min-SE",
                SipHeaderValue::MinSE(sofia_sip::MinSE {
                    delta: effective_minimum,
                    params: Vec::new(),
                }),
            );
        }
        response
    } else {
        None
    };

    SessionExpiresCheck {
        effective_minimum,
        rejection,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(extra_headers: &str, body: &str) -> SipMessage {
        let length = body.len();
        SipMessage::parse(format!(
            "INVITE sip:b@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP host.example;branch=z9hG4bKabc\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:a@example.com>;tag=f\r\n\
             To: <sip:b@example.com>\r\n\
             Call-ID: c\r\n\
             CSeq: 7 INVITE\r\n\
             {extra_headers}\
             Content-Length: {length}\r\n\r\n{body}"
        ))
        .unwrap()
    }

    #[test]
    fn required_extension_returns_420_and_unsupported() {
        let rejection =
            check_required(&request("Require: timer, unknown\r\n", ""), &[b"timer"]).unwrap();
        assert_eq!(rejection.status_line().unwrap().status, 420);
        let unsupported = token_lists(&rejection, "Unsupported");
        assert_eq!(unsupported, vec![b"unknown"]);
    }

    #[test]
    fn known_required_extension_is_accepted() {
        assert!(check_required(&request("Require: TIMER\r\n", ""), &[b"timer"]).is_none());
    }

    #[test]
    fn unsupported_required_extension_returns_421_and_require() {
        let rejection =
            check_supported(&request("Supported: outbound\r\n", ""), &[b"timer"]).unwrap();
        assert_eq!(rejection.status_line().unwrap().status, 421);
        assert_eq!(token_lists(&rejection, "Require"), vec![b"timer"]);
        assert!(check_supported(&request("Supported: timer\r\n", ""), &[b"timer"]).is_none());
    }

    #[test]
    fn disallowed_method_returns_405_and_allow() {
        let rejection = check_method(&request("", ""), &[SipMethod::Options]).unwrap();
        assert_eq!(rejection.status_line().unwrap().status, 405);
        assert_eq!(token_lists(&rejection, "Allow"), vec![b"OPTIONS"]);
    }

    #[test]
    fn unknown_method_returns_501() {
        let unknown = SipMessage::parse(
            "FOO sip:b@example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP host.example;branch=z9hG4bKabc\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:a@example.com>;tag=f\r\n\
             To: <sip:b@example.com>\r\n\
             Call-ID: c\r\n\
             CSeq: 7 FOO\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        let rejection = check_method(&unknown, &[SipMethod::Options]).unwrap();
        assert_eq!(rejection.status_line().unwrap().status, 501);
    }

    #[test]
    fn session_content_rejects_wrong_media_type() {
        let rejection = check_session_content(
            &request("Content-Type: text/plain\r\n", "hello"),
            &["application/sdp"],
        )
        .unwrap();
        assert_eq!(rejection.status_line().unwrap().status, 415);
        assert!(accept(&rejection).is_some());
    }

    #[test]
    fn session_content_accepts_sdp_gzip_and_missing_type_with_sdp_body() {
        assert!(check_session_content(
            &request(
                "Content-Type: application/sdp\r\nContent-Encoding: gzip\r\n",
                "v=0"
            ),
            &["application/sdp"],
        )
        .is_none());
        assert!(check_session_content(&request("", "v=0\r\n"), &["application/sdp"]).is_none());
        assert!(check_session_content(
            &request("Content-Type: text/plain\r\n", ""),
            &["application/sdp"],
        )
        .is_none());
    }

    #[test]
    fn accept_rejects_unacceptable_type() {
        let rejection =
            check_accept(&request("Accept: text/plain\r\n", ""), &["application/sdp"]).unwrap();
        assert_eq!(rejection.status_line().unwrap().status, 406);
    }

    #[test]
    fn accept_honors_wildcard_and_zero_q() {
        assert!(check_accept(
            &request("Accept: application/*\r\n", ""),
            &["application/sdp"]
        )
        .is_none());
        assert!(check_accept(
            &request("Accept: application/sdp;q=0\r\n", ""),
            &["application/sdp"]
        )
        .is_some());
    }

    #[test]
    fn missing_accept_implies_sdp_only_for_session_methods() {
        assert!(check_accept(&request("", ""), &["application/sdp"]).is_none());
        assert!(check_accept(&request("", ""), &["text/plain"]).is_some());
    }

    #[test]
    fn session_expires_returns_422_with_min_se() {
        let check = check_session_expires(&request("Session-Expires: 10\r\n", ""), 90);
        let rejection = check.rejection.unwrap();
        assert_eq!(rejection.status_line().unwrap().status, 422);
        assert!(min_se(&rejection).is_some());
    }

    #[test]
    fn session_expires_uses_peer_min_se() {
        let check =
            check_session_expires(&request("Session-Expires: 100\r\nMin-SE: 200\r\n", ""), 90);
        assert_eq!(check.effective_minimum, 200);
        assert!(check.rejection.is_some());
    }
}
