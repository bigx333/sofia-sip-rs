//! Utility functions ported from upstream `sip_util.c` and `sip_time.c`.

use sofia_url::{Url, UrlScheme};

use crate::addr::{Addr, Contact, RouteEntry, Via};
use crate::core::{Date, Expires};
use crate::ext::SecurityMechanism;
use crate::headers::SipHeader;
use crate::message::SipMessage;
use crate::method::SipMethod;

/// Sofia time: seconds since 1900-01-01 00:00:00 GMT.
pub type SipTime = u64;

/// Returns current time in Sofia/NTP epoch seconds.
#[must_use]
pub fn sip_now() -> SipTime {
    sofia_msg::msg_now()
}

/// Calculates a Contact expiration time in delta seconds.
///
/// This is a direct safe port of upstream `sip_contact_expires()`. A wildcard
/// contact expires immediately. A Contact `expires` parameter takes precedence
/// over the message-level `Expires` header. Absolute dates are interpreted
/// relative to `date` when present, or `now` (current time when zero).
#[must_use]
pub fn sip_contact_expires(
    contact: Option<&Contact>,
    expires: Option<&Expires>,
    date: Option<&Date>,
    default: SipTime,
    now: SipTime,
) -> SipTime {
    if contact.is_some_and(|contact| contact.is_wildcard()) {
        return 0;
    }

    let mut time = 0u64;
    let mut delta = default;

    if let Some(contact_expires) = contact.and_then(|contact| contact.expires.as_deref()) {
        // Upstream msg_date_delta_d() is cursor-oriented and sip_contact_expires()
        // does not require the contact parameter to end at the cursor.
        if contact_expires.first().is_some_and(u8::is_ascii_digit) {
            let Ok((parsed, _)) = sofia_msg::msg_delta_d(contact_expires) else {
                return default;
            };
            delta = parsed;
        } else {
            let Ok((parsed, _)) = sofia_msg::msg_date_d(contact_expires) else {
                return default;
            };
            time = parsed;
        }
    } else if let Some(expires) = expires {
        time = expires.date;
        delta = expires.delta;
    }

    if time != 0 {
        let now = if let Some(date) = date {
            date.time
        } else if now == 0 {
            sip_now()
        } else {
            now
        };
        delta = time.saturating_sub(now);
    }

    delta
}

fn optional_case_match(a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

fn optional_str_case_match(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

fn optional_str_exact_match(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Compares two SIP From/To-style addresses using upstream `sip_addr_match()`
/// semantics: tags and hosts compare ASCII-case-insensitively, users and URL
/// schemes compare exactly, and absent tags do not constrain the match.
#[must_use]
pub fn sip_addr_match(a: &Addr, b: &Addr) -> bool {
    (a.tag.is_none() || b.tag.is_none() || optional_case_match(a.tag.as_deref(), b.tag.as_deref()))
        && optional_str_case_match(a.url.host.as_deref(), b.url.host.as_deref())
        && optional_str_exact_match(a.url.user.as_deref(), b.url.user.as_deref())
        && a.url.scheme == b.url.scheme
}

/// Returns true when a Via branch parameter carries the RFC 3261 magic cookie.
#[must_use]
pub fn sip_branch_is_rfc3261(branch: impl AsRef<[u8]>) -> bool {
    branch.as_ref().starts_with(b"z9hG4bK")
}

/// Returns true when the transport name starts with `TLS` or `SIP/2.0/TLS`,
/// ASCII-case-insensitively. This intentionally covers composite upstream
/// transports such as `SIP/2.0/TLS-SCTP` and `TLS-UDP`.
#[must_use]
pub fn sip_transport_has_tls(transport_name: impl AsRef<[u8]>) -> bool {
    let transport = transport_name.as_ref();
    transport.len() >= 3 && transport[..3].eq_ignore_ascii_case(b"TLS")
        || transport.len() >= 11 && transport[..11].eq_ignore_ascii_case(b"SIP/2.0/TLS")
}

/// Performs upstream's minimum message sanity check.
///
/// The checks are: exactly one start-line kind, mandatory To/From/Call-ID/
/// CSeq/Via presence, a syntactically usable request target, and agreement
/// between request method and CSeq method (extension methods compare their
/// exact tokens).
#[must_use]
pub fn sip_sanity_check(message: &SipMessage) -> bool {
    let (Some(to), Some(from), Some(_call_id), Some(cseq)) = (
        message.to(),
        message.from(),
        message.call_id(),
        message.cseq(),
    ) else {
        return false;
    };
    let _ = (to, from);
    if message.vias().is_empty() {
        return false;
    }

    if let Some(request) = message.request_line() {
        if request.uri.scheme.is_upstream_invalid() {
            return false;
        }
        match request.uri.scheme {
            UrlScheme::Sip | UrlScheme::Sips | UrlScheme::Im | UrlScheme::Pres => {
                if request.uri.host.as_deref().is_none_or(str::is_empty) {
                    return false;
                }
            }
            UrlScheme::Tel if request.uri.user.as_deref().is_none_or(str::is_empty) => {
                return false;
            }
            _ => {}
        }
        request.method == cseq.method
    } else {
        message.is_response()
    }
}

/// Converts one typed header value to a wire string.
///
/// This is the Rust-safe analogue of upstream `sip_header_as_string()` when
/// passed a typed header object; it returns the header *value* without the
/// field name, colon, or CRLF.
#[must_use]
pub fn sip_header_as_string(header: &SipHeader) -> String {
    crate::headers::sip_header_as_string(header)
}

/// How a final response affects a dialog according to RFC 5057 logic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DialogTermination {
    /// Neither usage nor dialog is terminated.
    #[default]
    NoEffect,
    /// The dialog usage is terminated.
    TerminateUsage,
    /// The dialog and all usages sharing it are terminated.
    TerminateDialog,
}

/// Complete result of [`sip_response_terminates_dialog`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DialogTerminationEffect {
    /// Termination effect.
    pub termination: DialogTermination,
    /// `Some(true)` means the application should gracefully terminate usage,
    /// `Some(false)` means it should not, and `None` means application policy
    /// decides (upstream leaves its output parameter unmodified).
    pub graceful_terminate_usage: Option<bool>,
}

fn effect(
    termination: DialogTermination,
    graceful_terminate_usage: Option<bool>,
) -> DialogTerminationEffect {
    DialogTerminationEffect {
        termination,
        graceful_terminate_usage,
    }
}

/// Evaluates whether a response terminates a dialog or one dialog usage,
/// porting upstream `sip_response_terminates_dialog()` and RFC 5057.
#[must_use]
pub fn sip_response_terminates_dialog(
    response_code: u16,
    method: &SipMethod,
) -> DialogTerminationEffect {
    use DialogTermination::{NoEffect, TerminateDialog, TerminateUsage};

    if response_code < 400 {
        return effect(NoEffect, Some(false));
    }

    if response_code < 500 {
        return match response_code {
            404 | 410 | 416 => effect(TerminateDialog, None),
            405 => match method {
                SipMethod::Notify | SipMethod::Subscribe | SipMethod::Invite => {
                    effect(TerminateUsage, None)
                }
                _ => effect(NoEffect, Some(false)),
            },
            408 | 480 | 481 => effect(TerminateUsage, None),
            482 => effect(TerminateDialog, None),
            483 => effect(NoEffect, Some(true)),
            484 => {
                if matches!(method, SipMethod::Refer) {
                    effect(NoEffect, Some(false))
                } else {
                    effect(TerminateDialog, None)
                }
            }
            485 => effect(TerminateDialog, None),
            489 => {
                if matches!(method, SipMethod::Notify) {
                    effect(TerminateUsage, Some(false))
                } else {
                    effect(NoEffect, Some(false))
                }
            }
            _ => effect(NoEffect, Some(false)),
        };
    }

    if response_code < 600 {
        return match response_code {
            502 => effect(TerminateDialog, None),
            505 | 513 | 580 => effect(NoEffect, Some(false)),
            _ => effect(NoEffect, None),
        };
    }

    if response_code < 700 {
        return match response_code {
            604 => effect(TerminateDialog, None),
            603 | 606 | 607 => effect(NoEffect, Some(false)),
            _ => effect(NoEffect, None),
        };
    }

    effect(NoEffect, None)
}

/// Determines whether a parameter is an RFC 3840/3841 caller-preference
/// feature tag. `+extension` tags are feature tags except when the extension
/// name collides with a well-known base tag (for example `+audio`).
#[must_use]
pub fn sip_is_caller_preference(param: impl AsRef<[u8]>) -> bool {
    crate::prefs::sip_is_callerpref(param)
}

fn strip_url_transport_params(params: &str) -> String {
    params
        .split(';')
        .filter(|param| {
            let name = param.split_once('=').map_or(*param, |(name, _)| name);
            !(name.eq_ignore_ascii_case("transport")
                || name.eq_ignore_ascii_case("maddr")
                || name.eq_ignore_ascii_case("ttl")
                || name.eq_ignore_ascii_case("method"))
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn strip_url_param(params: &str, strip: &str) -> String {
    params
        .split(';')
        .filter(|param| {
            let name = param.split_once('=').map_or(*param, |(name, _)| name);
            !name.is_empty() && !name.eq_ignore_ascii_case(strip)
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// Removes RFC 3261 table-1 parameters that must not be part of an
/// address-of-record: port, headers, transport/maddr/ttl/method, and `lr`.
/// Returns whether the URL was modified.
pub fn sip_aor_strip(url: &mut Url) -> bool {
    let original = url.clone();
    url.port = None;
    url.headers = None;
    if let Some(params) = url.params.take() {
        let params = strip_url_transport_params(&params);
        let params = strip_url_param(&params, "lr");
        if !params.is_empty() {
            url.params = Some(params.into());
        }
    }
    *url != original
}

fn host_is_ip_address(host: &[u8]) -> bool {
    host.first() == Some(&b'[')
        || host
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'.' | b':'))
}

fn host_has_domain_invalid(host: &[u8]) -> bool {
    host.len() >= 8 && host[host.len() - 8..].eq_ignore_ascii_case(b".invalid")
}

fn decimal_port(bytes: Option<&[u8]>) -> Option<Vec<u8>> {
    bytes.filter(|port| !port.is_empty()).map(ToOwned::to_owned)
}

/// Effective Via port following upstream `sip_via_port()`, as bytes.
#[must_use]
pub fn sip_via_port(via: &Via) -> Vec<u8> {
    if via.maddr.is_none() {
        if let Some(rport) = decimal_port(via.rport.as_deref()) {
            return rport;
        }
    }
    if let Some(port) = decimal_port(via.port.as_deref()) {
        return port;
    }
    if sip_transport_has_tls(&via.protocol) {
        b"5061".to_vec()
    } else {
        b"5060".to_vec()
    }
}

/// Converts a Via entry to a bracketed Contact URI string using upstream
/// `sip_contact_string_from_via()` rules.
#[must_use]
pub fn sip_contact_string_from_via(
    via: &Via,
    user: Option<&str>,
    transport: Option<&str>,
) -> Option<String> {
    let mut host = via.host.clone();
    if let Some(received) = &via.received {
        if !received.is_empty() {
            host = received.clone();
        }
    }
    if host.is_empty() {
        return None;
    }
    if host.contains(&b':') && host.first() != Some(&b'[') {
        // `received` often stores the upstream wire form without brackets,
        // while a SIP URI host requires IPv6 literals to be bracketed.
        host.insert(0, b'[');
        host.push(b']');
    }

    let tls = sip_transport_has_tls(&via.protocol) || transport.is_some_and(sip_transport_has_tls);
    let scheme = if tls { "sips:" } else { "sip:" };
    let port_bytes = sip_via_port(via);
    let port_string = String::from_utf8_lossy(&port_bytes).into_owned();
    let mut include_port = Some(port_string.clone());
    let mut transport = transport.map(str::to_owned);

    if tls {
        if port_string == "5061" {
            include_port = None;
        }
        if include_port.is_some() || host_is_ip_address(&host) {
            transport = None;
        }
    } else if port_string == "5060" && (host_is_ip_address(&host) || host_has_domain_invalid(&host))
    {
        include_port = None;
    }

    if let Some(value) = transport.as_mut() {
        if value.len() >= 8 && value.as_bytes()[..8].eq_ignore_ascii_case(b"SIP/2.0/") {
            value.drain(..8);
        }
        let semicolon = value.find(';').unwrap_or(value.len());
        value[..semicolon].make_ascii_lowercase();
    }

    let mut out = String::from("<");
    out.push_str(scheme);
    if let Some(user) = user {
        out.push_str(user);
        out.push('@');
    }
    out.push_str(&String::from_utf8_lossy(&host));
    if let Some(port) = include_port {
        out.push(':');
        out.push_str(&port);
    }
    if let Some(transport) = transport {
        out.push_str(";transport=");
        out.push_str(&transport);
    }
    if let Some(maddr) = &via.maddr {
        out.push_str(";maddr=");
        out.push_str(&String::from_utf8_lossy(maddr));
    }
    if let Some(comp) = &via.comp {
        out.push_str(";comp=");
        out.push_str(&String::from_utf8_lossy(comp));
    }
    out.push('>');
    Some(out)
}

/// Creates a Contact value from a Via entry using upstream
/// `sip_contact_create_from_via()` transport selection: UDP is implicit and
/// other Via protocols become the Contact `transport` parameter.
#[must_use]
pub fn sip_contact_create_from_via(via: &Via, user: Option<&str>) -> Option<Contact> {
    let protocol = std::str::from_utf8(&via.protocol).ok();
    let transport = protocol.filter(|protocol| !protocol.eq_ignore_ascii_case("SIP/2.0/UDP"));
    sip_contact_create_from_via_with_transport(via, user, transport)
}

/// Creates a Contact value from a Via entry with the explicitly selected
/// transport parameter, matching upstream
/// `sip_contact_create_from_via_with_transport()`.
#[must_use]
pub fn sip_contact_create_from_via_with_transport(
    via: &Via,
    user: Option<&str>,
    transport: Option<&str>,
) -> Option<Contact> {
    let text = sip_contact_string_from_via(via, user, transport)?;
    Contact::parse_list(text.as_bytes())
        .ok()?
        .into_iter()
        .next()
}

fn url_param_present(params: &str, wanted: &str) -> bool {
    params.split(';').any(|param| {
        let name = param.split_once('=').map_or(param, |(name, _)| name);
        name.eq_ignore_ascii_case(wanted)
    })
}

fn create_route_entry(route_url: &Url, maddr: Option<&Url>) -> RouteEntry {
    let mut url = route_url.clone();
    if let Some(maddr) = maddr {
        url.port = maddr.port.clone();
        url.params = None;

        let mut params = maddr.params.clone().unwrap_or_default();
        let has_maddr = maddr
            .params
            .as_deref()
            .is_some_and(|params| url_param_present(params, "maddr"));
        if !has_maddr {
            if let Some(host) = &maddr.host {
                if !params.is_empty() {
                    params.push(';');
                }
                params.push_str("maddr=");
                params.push_str(host);
            }
        }
        if !params.is_empty() {
            url.params = Some(params);
        }
    }

    RouteEntry {
        display: None,
        url: Box::new(url),
        params: Vec::new(),
        comment: None,
    }
}

/// Creates a Route entry using upstream `sip_route_create()` composition:
/// the first URL supplies the route, while the optional second URL supplies
/// the effective port, URL parameters, and multicast address.
#[must_use]
pub fn sip_route_create(route_url: &Url, maddr: Option<&Url>) -> RouteEntry {
    create_route_entry(route_url, maddr)
}

/// Creates a Record-Route entry using upstream `sip_record_route_create()`
/// composition. Its value representation is identical to [`sip_route_create`].
#[must_use]
pub fn sip_record_route_create(route_url: &Url, maddr: Option<&Url>) -> RouteEntry {
    create_route_entry(route_url, maddr)
}

/// Compares Security-Server and Security-Verify mechanism lists.
///
/// Returns `(matches, d_ver)`. The digest `d-ver` parameter in Security-Verify
/// is skipped for comparison and returned separately, matching upstream.
#[must_use]
pub fn sip_security_verify_compare(
    server: &[SecurityMechanism],
    verify: &[SecurityMechanism],
) -> (bool, Option<Vec<u8>>) {
    if server.len() != verify.len() {
        return (false, None);
    }
    let mut d_ver = None;
    for (server, verify) in server.iter().zip(verify) {
        if server.mechanism != verify.mechanism {
            return (false, None);
        }
        let digest = server.mechanism.eq_ignore_ascii_case(b"Digest");
        let mut server_params = server.params.iter();
        let mut verify_params = verify.params.iter();
        loop {
            let mut v = verify_params.next();
            if digest {
                if let Some(param) = v {
                    if param.len() >= 6 && param[..6].eq_ignore_ascii_case(b"d-ver=") {
                        d_ver = Some(param[6..].to_vec());
                        v = verify_params.next();
                    }
                }
            }
            match (server_params.next(), v) {
                (None, None) => break,
                (Some(a), Some(b)) if a == b => continue,
                _ => return (false, None),
            }
        }
    }
    (true, d_ver)
}

/// Selects the first client mechanism also offered by the preference-ordered
/// server list.
#[must_use]
pub fn sip_security_client_select<'a>(
    client: &'a [SecurityMechanism],
    server: &[SecurityMechanism],
) -> Option<&'a SecurityMechanism> {
    for server_entry in server {
        if let Some(client_entry) = client
            .iter()
            .find(|client_entry| client_entry.mechanism == server_entry.mechanism)
        {
            return Some(client_entry);
        }
    }
    None
}
