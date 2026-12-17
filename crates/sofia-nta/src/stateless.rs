//! Stateless forwarding and RFC 3581 Via handling helpers.

use std::net::{IpAddr, SocketAddr};

use sofia_msg::{msg_params_find, ContentLength, MsgParam};
use sofia_sip::{SipHeader, SipHeaderValue, SipMessage, Via};
use sofia_sresolv::SresSipResolver;
use sofia_tport::TransportProtocol;

use crate::error::{NtaError, Result};
use crate::types::MessageTransport;

fn param_name_matches(param: &[u8], name: &[u8]) -> bool {
    let name_len = param
        .iter()
        .position(|byte| *byte == b'=')
        .unwrap_or(param.len());
    param[..name_len].eq_ignore_ascii_case(name)
}

fn remove_param(params: &mut Vec<MsgParam>, name: &[u8]) {
    params.retain(|param| !param_name_matches(param, name));
}

fn set_param(params: &mut Vec<MsgParam>, name: &[u8], value: Option<&[u8]>) {
    remove_param(params, name);
    let mut param = MsgParam::from_slice(name);
    if let Some(value) = value {
        param.push(b'=');
        param.extend_from_slice(value);
    }
    params.push(param);
}

fn sync_via_shortcuts(via: &mut Via) {
    via.ttl = msg_params_find(&via.params, b"ttl").map(MsgParam::from_slice);
    via.maddr = msg_params_find(&via.params, b"maddr").map(MsgParam::from_slice);
    via.received = msg_params_find(&via.params, b"received").map(MsgParam::from_slice);
    via.branch = msg_params_find(&via.params, b"branch").map(MsgParam::from_slice);
    via.rport = msg_params_find(&via.params, b"rport").map(MsgParam::from_slice);
    via.comp = msg_params_find(&via.params, b"comp").map(MsgParam::from_slice);
    via.sigcomp_id = msg_params_find(&via.params, b"sigcomp-id").map(MsgParam::from_slice);
}

fn first_via_mut(message: &mut SipMessage) -> Option<&mut Via> {
    for header in &mut message.headers {
        if let SipHeaderValue::Via(vias) = &mut header.value {
            if let Some(via) = vias.first_mut() {
                return Some(via);
            }
        }
    }
    None
}

/// Returns the host text used in a Via sent-by field, adding IPv6 brackets
/// when required.
#[must_use]
pub fn sent_by_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Builds a topmost Via header value for a locally sent request.
#[must_use]
pub fn make_via(
    protocol: TransportProtocol,
    host: &str,
    port: u16,
    branch: &str,
    request_rport: bool,
) -> Via {
    let transport = match protocol {
        TransportProtocol::Udp => MsgParam::from_slice(b"SIP/2.0/UDP"),
        TransportProtocol::Tcp => MsgParam::from_slice(b"SIP/2.0/TCP"),
        TransportProtocol::Tls => MsgParam::from_slice(b"SIP/2.0/TLS"),
        TransportProtocol::Ws => MsgParam::from_slice(b"SIP/2.0/WS"),
        TransportProtocol::Wss => MsgParam::from_slice(b"SIP/2.0/WSS"),
    };
    let mut params = vec![MsgParam::from_slice(format!("branch={branch}").as_bytes())];
    if request_rport {
        params.push(MsgParam::from_slice(b"rport"));
    }
    let mut via = Via {
        protocol: transport,
        host: MsgParam::from_slice(sent_by_host(host).as_bytes()),
        port: Some(MsgParam::from_slice(port.to_string().as_bytes())),
        params,
        comment: None,
        ttl: None,
        maddr: None,
        received: None,
        branch: None,
        rport: None,
        comp: None,
        sigcomp_id: None,
    };
    sync_via_shortcuts(&mut via);
    via
}

/// Replaces the branch parameter in one Via value while preserving all
/// other parameters and sent-by fields.
pub fn set_via_branch(via: &mut Via, branch: &str) {
    set_param(&mut via.params, b"branch", Some(branch.as_bytes()));
    sync_via_shortcuts(via);
}

/// Applies RFC 3581 `received` and `rport` processing to the top Via of a
/// received request. Returns true when the message was changed.
///
/// `received` is inserted when the packet source IP differs from the sent-by
/// host. A valueless `rport` is filled with the packet source port when
/// `honor_rport` is true. The mutated copy is what must be echoed in responses.
pub fn annotate_top_via(
    message: &mut SipMessage,
    remote_addr: SocketAddr,
    honor_rport: bool,
) -> bool {
    let Some(via) = first_via_mut(message) else {
        return false;
    };
    sync_via_shortcuts(via);
    let mut changed = false;

    // `received` is meaningful only when added by the first receiving
    // element. Discard a value supplied by the sender before applying RFC
    // 3581, matching upstream's anti-spoofing behavior.
    if via.received.is_some() {
        remove_param(&mut via.params, b"received");
        sync_via_shortcuts(via);
        changed = true;
    }

    let remote_ip = remote_addr.ip().to_string();
    let host_text = String::from_utf8_lossy(&via.host);
    let host_ip_text = host_text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(&host_text);
    let same_ip = host_ip_text
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip == remote_addr.ip());
    if !same_ip && via.received.as_deref() != Some(remote_ip.as_bytes()) {
        set_param(&mut via.params, b"received", Some(remote_ip.as_bytes()));
        changed = true;
    }

    let rport_requested = msg_params_find(&via.params, b"rport").is_some();
    if honor_rport && rport_requested {
        let port = remote_addr.port().to_string();
        if via.rport.as_deref() != Some(port.as_bytes()) {
            set_param(&mut via.params, b"rport", Some(port.as_bytes()));
            changed = true;
        }
    }

    if changed {
        sync_via_shortcuts(via);
    }
    changed
}

fn canonical_host_text(host_bytes: &[u8]) -> String {
    let host_text = String::from_utf8_lossy(host_bytes);
    host_text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(&host_text)
        .to_owned()
}

fn is_multicast_host(host_bytes: &[u8]) -> bool {
    canonical_host_text(host_bytes)
        .parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_multicast())
}

fn trusted_maddr(via: &sofia_sip::Via) -> Option<&[u8]> {
    via.maddr
        .as_deref()
        .filter(|maddr| is_multicast_host(maddr))
}

fn via_port(via: &Via, protocol: TransportProtocol) -> u16 {
    via.port
        .as_deref()
        .and_then(|port| std::str::from_utf8(port).ok())
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or_else(|| protocol.default_port())
}

async fn resolve_trusted_maddr(
    resolver: &SresSipResolver,
    via: &Via,
    protocol: TransportProtocol,
) -> Option<String> {
    let host = canonical_host_text(via.maddr.as_deref()?);
    if let Ok(address) = host.parse::<IpAddr>() {
        return address.is_multicast().then(|| address.to_string());
    }
    if protocol != TransportProtocol::Udp {
        // Multicast response routing is only meaningful for datagrams.
        return None;
    }

    // A DNS name is trusted only after resolving it to a concrete multicast
    // address. That preserves valid named multicast groups without allowing a
    // name that resolves to unicast space to redirect the response toward a
    // third party.
    resolver
        .resolver()
        .lookup_host(&host)
        .await
        .ok()?
        .into_iter()
        .find(IpAddr::is_multicast)
        .map(|address| address.to_string())
}

/// Resolves where a response to `request` must be sent. Unlike the synchronous
/// public helper, this agent-internal variant also resolves DNS names in
/// `maddr` and uses them only when a concrete multicast address results.
pub(crate) async fn resolve_response_destination(
    resolver: &SresSipResolver,
    request: &SipMessage,
    transport: &MessageTransport,
    honor_rport: bool,
) -> Option<(String, u16)> {
    if transport.protocol.is_reliable() {
        return Some((
            transport.remote_addr.ip().to_string(),
            transport.remote_addr.port(),
        ));
    }

    let via = request.vias().first().copied()?;
    let port = via_port(via, transport.protocol);
    if let Some(maddr) = resolve_trusted_maddr(resolver, via, transport.protocol).await {
        // RFC 3581 applies rport only when there is no maddr. Multicast
        // responses use the Via port (or the transport default), not the
        // unicast source port that rport describes.
        return Some((maddr, port));
    }
    if honor_rport && via.rport.is_some() {
        return Some((
            transport.remote_addr.ip().to_string(),
            transport.remote_addr.port(),
        ));
    }

    let host = canonical_host_text(via.received.as_deref().unwrap_or(&via.host));
    Some((host, port))
}

/// Determines where a response to `request` must be sent.
///
/// Reliable transports always use the connection peer address. UDP follows
/// RFC 3581: an honored `rport` selects the packet source address; otherwise
/// a multicast `maddr`, then `received`, then sent-by is used, with the Via
/// port or the transport default. Non-multicast `maddr` values are ignored:
/// they are not valid multicast indications and must not redirect responses
/// to an attacker-chosen unicast address.
#[must_use]
pub fn response_destination(
    request: &SipMessage,
    transport: &MessageTransport,
    honor_rport: bool,
) -> Option<(String, u16)> {
    if transport.protocol.is_reliable() {
        return Some((
            transport.remote_addr.ip().to_string(),
            transport.remote_addr.port(),
        ));
    }

    let via = request.vias().first().copied()?;
    let port = via_port(via, transport.protocol);
    if let Some(maddr) = trusted_maddr(via) {
        return Some((canonical_host_text(maddr), port));
    }
    if honor_rport && via.rport.is_some() {
        return Some((
            transport.remote_addr.ip().to_string(),
            transport.remote_addr.port(),
        ));
    }

    let host = canonical_host_text(via.received.as_deref().unwrap_or(&via.host));
    Some((host, port))
}

fn clone_first_typed_header(
    request: &SipMessage,
    response: &mut SipMessage,
    name: &str,
) -> Result<()> {
    let Some(header) = request.header(name) else {
        return Err(NtaError::MissingHeader(match name {
            "Via" => "Via",
            "From" => "From",
            "To" => "To",
            "Call-ID" => "Call-ID",
            "CSeq" => "CSeq",
            _ => "header",
        }));
    };
    response.add_header(header.clone());
    Ok(())
}

fn set_addr_tag(addr: &mut sofia_sip::Addr, tag: &str) {
    remove_param(&mut addr.params, b"tag");
    addr.params
        .push(MsgParam::from_slice(format!("tag={tag}").as_bytes()));
    addr.tag = Some(MsgParam::from_slice(tag.as_bytes()));
}

/// Builds a response containing the mandatory headers copied from a request.
///
/// Via, From, To, Call-ID, CSeq, and Record-Route are copied in the same way
/// as upstream `complete_response()`. A To tag is generated for final and
/// non-100 provisional responses unless one is already present or supplied.
pub fn build_response(
    request: &SipMessage,
    status: u16,
    reason: Option<&str>,
    user_agent: Option<&str>,
    to_tag: Option<&str>,
) -> Result<SipMessage> {
    if !request.is_request() {
        return Err(NtaError::InvalidMessage(
            "cannot build a response to a response".to_owned(),
        ));
    }
    if !(100..=699).contains(&status) {
        return Err(NtaError::InvalidMessage(format!(
            "invalid SIP status {status}"
        )));
    }

    let mut response = SipMessage::response(status, reason);

    // Copy every Via field in request order. The topmost Via remains first.
    let mut copied_via = false;
    for header in request.headers_named("Via") {
        response.add_header(header.clone());
        copied_via = true;
    }
    if !copied_via {
        return Err(NtaError::MissingHeader("Via"));
    }

    clone_first_typed_header(request, &mut response, "From")?;
    clone_first_typed_header(request, &mut response, "To")?;
    clone_first_typed_header(request, &mut response, "Call-ID")?;
    clone_first_typed_header(request, &mut response, "CSeq")?;

    for header in request.headers_named("Record-Route") {
        response.add_header(header.clone());
    }

    if status > 100 {
        if let Some(SipHeader {
            value: SipHeaderValue::To(to),
            ..
        }) = response.header_mut("To")
        {
            if to.tag.is_none() {
                let tag = to_tag
                    .map(str::to_owned)
                    .unwrap_or_else(crate::branch::generate_tag);
                set_addr_tag(to, &tag);
            }
        }
    }

    if let Some(user_agent) = user_agent {
        response.set_typed_header(
            "Server",
            SipHeaderValue::Server(sofia_sip::TextValue(user_agent.as_bytes().into())),
        );
    }
    response.set_typed_header(
        "Content-Length",
        SipHeaderValue::ContentLength(ContentLength(0)),
    );
    Ok(response)
}

/// Inserts a topmost Via into a statelessly forwarded request and decrements
/// Max-Forwards. The caller supplies a fully formed local Via value.
pub fn prepare_forwarded_request(message: &SipMessage, local_via: Via) -> Result<SipMessage> {
    if !message.is_request() {
        return Err(NtaError::InvalidMessage(
            "only requests can be statelessly forwarded with a new Via".to_owned(),
        ));
    }
    let mut forwarded = message.clone();
    let max_forwards = forwarded
        .max_forwards()
        .copied()
        .ok_or(NtaError::MissingHeader("Max-Forwards"))?;
    if max_forwards.0 == 0 {
        return Err(NtaError::InvalidMessage(
            "Max-Forwards is already zero".to_owned(),
        ));
    }
    forwarded.set_typed_header(
        "Max-Forwards",
        SipHeaderValue::MaxForwards(sofia_sip::MaxForwards(max_forwards.0 - 1)),
    );

    let via_header = SipHeader::new("Via", SipHeaderValue::Via(vec![local_via]));
    let index = forwarded
        .headers
        .iter()
        .position(|header| header.name.eq_ignore_ascii_case("Via"))
        .unwrap_or(0);
    forwarded.headers.insert(index, via_header);
    Ok(forwarded)
}

/// Removes and returns the topmost Via entry from a response or request.
///
/// If the containing header field becomes empty it is removed as well. This
/// is the Via top-stripping operation used when statelessly forwarding a
/// response back toward the originator.
pub fn strip_top_via(message: &mut SipMessage) -> Option<Via> {
    let mut empty_header_index = None;
    let mut stripped = None;
    for (header_index, header) in message.headers.iter_mut().enumerate() {
        if let SipHeaderValue::Via(vias) = &mut header.value {
            if !vias.is_empty() {
                stripped = Some(vias.remove(0));
                if vias.is_empty() {
                    empty_header_index = Some(header_index);
                }
                break;
            }
        }
    }
    if let Some(index) = empty_header_index {
        message.headers.remove(index);
    }
    stripped
}

/// Computes the destination described by the new topmost Via after response
/// top-stripping. This helper is primarily useful to tests and proxy-like
/// callers that forward without using [`crate::NtaAgent`]'s convenience API.
#[must_use]
pub fn stripped_response_destination(
    response: &SipMessage,
    protocol: TransportProtocol,
) -> Option<(String, u16)> {
    stripped_response_destination_with_rport(response, protocol, true)
}

pub(crate) async fn resolve_stripped_response_destination(
    resolver: &SresSipResolver,
    response: &SipMessage,
    protocol: TransportProtocol,
    honor_rport: bool,
) -> Option<(String, u16)> {
    let via = response.vias().first().copied()?;
    let via_port = via_port(via, protocol);
    if let Some(maddr) = resolve_trusted_maddr(resolver, via, protocol).await {
        return Some((maddr, via_port));
    }
    let rport = honor_rport.then(|| {
        via.rport
            .as_deref()
            .and_then(|port| std::str::from_utf8(port).ok())
            .and_then(|port| port.parse::<u16>().ok())
    });
    let port = rport.flatten().unwrap_or(via_port);
    let host = canonical_host_text(via.received.as_deref().unwrap_or(&via.host));
    Some((host, port))
}

pub(crate) fn stripped_response_destination_with_rport(
    response: &SipMessage,
    protocol: TransportProtocol,
    honor_rport: bool,
) -> Option<(String, u16)> {
    let via = response.vias().first().copied()?;
    let via_port = via_port(via, protocol);
    if let Some(maddr) = trusted_maddr(via) {
        return Some((canonical_host_text(maddr), via_port));
    }
    let host = canonical_host_text(via.received.as_deref().unwrap_or(&via.host));
    let rport = honor_rport.then(|| {
        via.rport
            .as_deref()
            .and_then(|port| std::str::from_utf8(port).ok())
            .and_then(|port| port.parse::<u16>().ok())
    });
    let port = rport.flatten().unwrap_or(via_port);
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn request() -> SipMessage {
        SipMessage::parse(
            "OPTIONS sip:example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKabc;rport\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:a@example.com>;tag=1\r\n\
             To: <sip:b@example.com>\r\n\
             Call-ID: c\r\n\
             CSeq: 9 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap()
    }

    #[test]
    fn annotate_fills_received_and_rport() {
        let mut message = request();
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)), 4444);
        assert!(annotate_top_via(&mut message, remote, true));
        let via = message.vias()[0];
        assert_eq!(via.received.as_deref(), Some(&b"198.51.100.4"[..]));
        assert_eq!(via.rport.as_deref(), Some(&b"4444"[..]));
    }

    #[test]
    fn response_destination_prefers_rport_source() {
        let mut message = request();
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)), 4444);
        annotate_top_via(&mut message, remote, true);
        let transport = MessageTransport {
            transport_id: 1,
            protocol: TransportProtocol::Udp,
            local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5060),
            remote_addr: remote,
        };
        assert_eq!(
            response_destination(&message, &transport, true),
            Some(("198.51.100.4".to_owned(), 4444))
        );
    }

    fn request_without_rport(maddr: &str) -> SipMessage {
        SipMessage::parse(format!(
            "OPTIONS sip:example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKabc;maddr={maddr}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:a@example.com>;tag=1\r\n\
             To: <sip:b@example.com>\r\n\
             Call-ID: c\r\n\
             CSeq: 9 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n"
        ))
        .unwrap()
    }

    #[test]
    fn response_destination_ignores_non_multicast_maddr() {
        let message = request_without_rport("198.51.100.99");
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)), 4444);
        let transport = MessageTransport {
            transport_id: 1,
            protocol: TransportProtocol::Udp,
            local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5060),
            remote_addr: remote,
        };
        assert_eq!(
            response_destination(&message, &transport, false),
            Some(("192.0.2.1".to_owned(), 5060))
        );
    }

    #[test]
    fn response_destination_accepts_multicast_maddr() {
        let message = request_without_rport("224.0.1.75");
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)), 4444);
        let transport = MessageTransport {
            transport_id: 1,
            protocol: TransportProtocol::Udp,
            local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5060),
            remote_addr: remote,
        };
        assert_eq!(
            response_destination(&message, &transport, false),
            Some(("224.0.1.75".to_owned(), 5060))
        );
    }

    fn resolver_with_host(address: IpAddr, name: &str) -> SresSipResolver {
        let config = sofia_sresolv::SresConfig::builder()
            .hosts_entry(address, name)
            .inet6(false)
            .timeout(std::time::Duration::from_millis(10))
            .attempts(1)
            .build();
        SresSipResolver::new(sofia_sresolv::SresResolver::new(config).unwrap())
    }

    fn udp_transport() -> MessageTransport {
        MessageTransport {
            transport_id: 1,
            protocol: TransportProtocol::Udp,
            local_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5060),
            remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)), 4444),
        }
    }

    #[tokio::test]
    async fn resolved_response_destination_accepts_named_multicast_maddr() {
        let message = request_without_rport("mcast.example.test");
        let resolver = resolver_with_host(
            IpAddr::V4(Ipv4Addr::new(224, 0, 1, 75)),
            "mcast.example.test",
        );
        assert_eq!(
            resolve_response_destination(&resolver, &message, &udp_transport(), false).await,
            Some(("224.0.1.75".to_owned(), 5060))
        );
    }

    #[tokio::test]
    async fn resolved_response_destination_ignores_named_unicast_maddr() {
        let message = request_without_rport("unicast.example.test");
        let resolver = resolver_with_host(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            "unicast.example.test",
        );
        assert_eq!(
            resolve_response_destination(&resolver, &message, &udp_transport(), false).await,
            Some(("192.0.2.1".to_owned(), 5060))
        );
    }

    #[test]
    fn multicast_maddr_takes_precedence_over_rport() {
        let message = SipMessage::parse(
            "OPTIONS sip:example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKabc;maddr=224.0.1.75;rport=4444\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:a@example.com>;tag=1\r\n\
             To: <sip:b@example.com>\r\n\
             Call-ID: c\r\n\
             CSeq: 9 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            response_destination(&message, &udp_transport(), true),
            Some(("224.0.1.75".to_owned(), 5060))
        );
    }

    #[tokio::test]
    async fn stripped_named_multicast_uses_via_port_not_rport() {
        let response = SipMessage::parse(
            "SIP/2.0 200 OK\r\n\
             Via: SIP/2.0/UDP proxy.example:5070;branch=z9hG4bKproxy;maddr=mcast.example.test;rport=4444\r\n\
             From: <sip:a@example.com>;tag=1\r\n\
             To: <sip:b@example.com>;tag=2\r\n\
             Call-ID: c\r\n\
             CSeq: 9 OPTIONS\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        let resolver = resolver_with_host(
            IpAddr::V4(Ipv4Addr::new(224, 0, 1, 75)),
            "mcast.example.test",
        );
        assert_eq!(
            resolve_stripped_response_destination(
                &resolver,
                &response,
                TransportProtocol::Udp,
                true,
            )
            .await,
            Some(("224.0.1.75".to_owned(), 5070))
        );
    }

    #[test]
    fn response_copy_contains_mandatory_headers_and_to_tag() {
        let response = build_response(&request(), 486, None, Some("test-agent"), None).unwrap();
        assert_eq!(response.status_line().unwrap().status, 486);
        assert!(!response.vias().is_empty());
        assert!(response.to().unwrap().tag.is_some());
        assert_eq!(response.cseq().unwrap().method, SipMethod::Options);
    }

    use sofia_sip::SipMethod;

    #[test]
    fn forwarding_inserts_via_and_decrements_max_forwards() {
        let via = make_via(
            TransportProtocol::Udp,
            "127.0.0.1",
            5060,
            "z9hG4bKlocal",
            true,
        );
        let forwarded = prepare_forwarded_request(&request(), via).unwrap();
        assert_eq!(forwarded.max_forwards().unwrap().0, 69);
        assert_eq!(forwarded.vias().len(), 2);
        assert_eq!(
            forwarded.vias()[0].branch.as_deref(),
            Some(&b"z9hG4bKlocal"[..])
        );
    }

    #[test]
    fn strip_top_via_removes_empty_header() {
        let mut response = build_response(&request(), 200, None, None, None).unwrap();
        let stripped = strip_top_via(&mut response).unwrap();
        assert_eq!(stripped.branch.as_deref(), Some(&b"z9hG4bKabc"[..]));
        assert!(response.vias().is_empty());
    }
}
