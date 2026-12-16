//! Core logic for the `sip-options` command.

use std::time::Duration;

use bytes::Bytes;
use clap::Parser;
use sofia_sip_ua::nta::{NtaAgent, NtaConfig, NtaError, OutgoingEvent};
use sofia_sip_ua::sip::{
    Addr, MaxForwards, SipHeader, SipHeaderValue, SipMessage, SipMethod,
};
use sofia_sip_ua::sresolv::{SipResolutionOptions, SipTransport, SresResolver, SresSipResolver};
use sofia_sip_ua::tport::{
    webpki_client_config, SelfSignedTlsIdentity, TpName, TportError, TransportProtocol,
};
use sofia_sip_ua::url::{url_param, Url, UrlScheme};
use thiserror::Error;

use crate::cli_common::parse_duration;

const DEFAULT_BIND: &str = "sip:*:*";
const DEFAULT_FROM: &str = "sip:agent@127.0.0.1";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Command-line arguments accepted by `sip-options`.
#[derive(Clone, Debug, Parser)]
#[command(
    name = "sip-options",
    about = "Send a SIP OPTIONS request and print the response"
)]
pub struct SipOptionsArgs {
    /// Local address/contact URL. Upstream treats this as an alias for --bind.
    #[arg(short = 'm', long, value_name = "url")]
    pub contact: Option<String>,

    /// Bind local transport to a SIP URL. Upstream treats this as an alias for --contact.
    #[arg(long, value_name = "url")]
    pub bind: Option<String>,

    /// From header address. Defaults to the SIPADDRESS environment variable or sip:agent@127.0.0.1.
    #[arg(long, value_name = "address")]
    pub from: Option<String>,

    /// Send the request through this outbound proxy URI.
    #[arg(long, value_name = "uri")]
    pub proxy: Option<String>,

    /// Maximum time to wait for a final response. Bare values are seconds; ms is also accepted.
    #[arg(long, value_name = "seconds", value_parser = parse_duration)]
    pub timeout: Option<Duration>,

    /// Print all response headers instead of filtering transaction headers.
    #[arg(short = 'a', long)]
    pub all: bool,

    /// Print provisional 1xx responses as they arrive.
    #[arg(short = '1', long = "1XX", alias = "preliminary")]
    pub preliminary: bool,

    /// Method to send. Defaults to OPTIONS.
    #[arg(long, value_name = "method", default_value = "OPTIONS")]
    pub method: String,

    /// Max-Forwards value.
    #[arg(long, visible_alias = "mf", value_name = "count")]
    pub max_forwards: Option<u32>,

    /// User-Agent value.
    #[arg(long = "ua", value_name = "user-agent")]
    pub user_agent: Option<String>,

    /// Read extra SIP headers (and optionally a body) from stdin.
    #[arg(short = 'x', long)]
    pub extra: bool,

    /// Target SIP or SIPS URI.
    #[arg(value_name = "target-uri")]
    pub target: String,

    /// Optional file containing extra SIP headers and optionally a body.
    #[arg(value_name = "extra-file")]
    pub extra_file: Option<String>,
}

/// Normalized, testable request configuration.
#[derive(Clone, Debug)]
pub struct OptionsRequest {
    /// Target SIP or SIPS URI text.
    pub target: String,
    /// From header text.
    pub from: String,
    /// Bind/contact URI text. Upstream uses one value for both purposes.
    pub bind: String,
    /// Optional outbound proxy URI.
    pub proxy: Option<String>,
    /// Maximum wait for a final response.
    pub timeout: Duration,
    /// Whether to print all headers.
    pub all: bool,
    /// Whether to print provisional responses.
    pub preliminary: bool,
    /// Method to send, normally OPTIONS.
    pub method: SipMethod,
    /// Optional Max-Forwards override.
    pub max_forwards: Option<u32>,
    /// Optional User-Agent override.
    pub user_agent: Option<String>,
    /// Optional extra SIP header fragment, optionally followed by a blank
    /// line and message body. This corresponds to upstream `--extra` and the
    /// optional extra file.
    pub extra: Option<Bytes>,
}

impl OptionsRequest {
    /// Builds a normalized request using upstream environment fallbacks.
    pub fn from_args(args: &SipOptionsArgs, extra: Option<Bytes>) -> Result<Self, SipOptionsError> {
        let from = args
            .from
            .clone()
            .or_else(|| std::env::var("SIPADDRESS").ok())
            .unwrap_or_else(|| DEFAULT_FROM.to_owned());
        let bind = args
            .bind
            .clone()
            .or_else(|| args.contact.clone())
            .unwrap_or_else(|| DEFAULT_BIND.to_owned());
        let proxy = args
            .proxy
            .clone()
            .or_else(|| std::env::var("sip_proxy").ok());
        let method_token = args.method.trim();
        if method_token.is_empty()
            || !method_token.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'-' | b'_' | b'.' | b'!' | b'%' | b'*' | b'+' | b'`' | b'\'' | b'~'
                    )
            })
        {
            return Err(SipOptionsError::InvalidInput(format!(
                "invalid method `{method_token}`"
            )));
        }

        Ok(Self {
            target: args.target.clone(),
            from,
            bind,
            proxy,
            timeout: args.timeout.unwrap_or(DEFAULT_TIMEOUT),
            all: args.all,
            preliminary: args.preliminary,
            method: SipMethod::from_token(method_token),
            max_forwards: args.max_forwards,
            user_agent: args.user_agent.clone(),
            extra,
        })
    }
}

/// Complete output from the testable command implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipOptionsOutput {
    /// Bytes written to standard output. SIP bodies can be binary, so this is
    /// not loss-converted to text.
    pub stdout: Vec<u8>,
    /// Final SIP status code.
    pub status: u16,
    /// Process exit status used by the binary wrapper.
    pub exit_code: i32,
}

/// Errors produced by `sip-options`.
#[derive(Debug, Error)]
pub enum SipOptionsError {
    /// Invalid CLI or URI input.
    #[error("{0}")]
    InvalidInput(String),
    /// SIP message construction failed.
    #[error(transparent)]
    Sip(#[from] sofia_sip_ua::sip::SipError),
    /// Transport configuration or binding failed.
    #[error(transparent)]
    Transport(#[from] TportError),
    /// Transaction agent operation failed.
    #[error(transparent)]
    Nta(#[from] NtaError),
    /// No final response arrived before the command timeout.
    #[error("timeout waiting for final response")]
    Timeout,
    /// The transaction terminated without exposing a final response.
    #[error("transaction terminated without a final response")]
    NoResponse,
    /// Body input could not be read.
    #[error("failed to read {context}: {source}")]
    Io {
        /// Input description.
        context: &'static str,
        /// I/O error.
        #[source]
        source: std::io::Error,
    },
}

fn ensure_sip_url(url: &Url, description: &str) -> Result<(), SipOptionsError> {
    if matches!(url.scheme, UrlScheme::Sip | UrlScheme::Sips) {
        Ok(())
    } else {
        Err(SipOptionsError::InvalidInput(format!(
            "{description} `{url}` is not a SIP or SIPS URI"
        )))
    }
}

/// Parses the bind/contact URL and derives the transport listeners to bind.
///
/// With an ordinary SIP URL and no explicit transport, UDP and TCP are bound;
/// the wildcard `sip:*:*` default also binds TLS on its own ephemeral port.
/// Concrete-port binds avoid a TCP/TLS port conflict.
pub fn bind_transport_names(bind: &str) -> Result<Vec<TpName>, SipOptionsError> {
    let url = Url::parse(bind).map_err(|error| {
        SipOptionsError::InvalidInput(format!("invalid bind/contact URL `{bind}`: {error}"))
    })?;
    ensure_sip_url(&url, "bind/contact URL")?;
    let base = TpName::from_url(&url)?;
    let explicit_transport = url_param(url.params.as_deref(), "transport").is_some();

    if explicit_transport || url.scheme == UrlScheme::Sips {
        return Ok(vec![base]);
    }

    let mut names = Vec::new();
    // A wildcard port lets UDP, TCP, and TLS each allocate an independent
    // ephemeral listener. With a concrete port, binding both stream protocols
    // would make TCP and TLS conflict, so retain the ordinary SIP pair there.
    let protocols = if base.port.is_none() || base.port == Some(0) {
        vec![
            TransportProtocol::Udp,
            TransportProtocol::Tcp,
            TransportProtocol::Tls,
        ]
    } else {
        vec![TransportProtocol::Udp, TransportProtocol::Tcp]
    };
    for protocol in protocols {
        let mut name = base.clone();
        name.protocol = protocol;
        if protocol == TransportProtocol::Udp && name.host == "*" {
            names.push(name.clone());
            // `sip:*:*` must be able to reach both address families. The
            // transport layer's `*` wildcard is IPv4-only, so add an IPv6
            // wildcard datagram listener alongside it.
            name.host = "::".to_owned();
        }
        names.push(name);
    }
    Ok(names)
}

async fn first_udp_target_is_ipv4(resolver: &SresResolver, url: &Url) -> Option<bool> {
    let target = crate::sip_dig::target_from_url(url).ok()?;
    let resolver = SresSipResolver::new(resolver.clone());
    let resolved = resolver
        .resolve_target_with_options(&target, &SipResolutionOptions::default())
        .await
        .ok()?;
    resolved
        .iter()
        .find(|target| target.transport == SipTransport::Udp)
        .map(|target| target.address.is_ipv4())
}

fn routing_url_for_request(target: &Url, proxy: Option<&Url>, message: &SipMessage) -> Url {
    proxy
        .cloned()
        .or_else(|| message.routes().first().map(|route| route.url.clone()))
        .unwrap_or_else(|| target.clone())
}

fn routing_uses_naptr(url: &Url) -> bool {
    crate::sip_dig::target_from_url(url)
        .ok()
        .map_or(true, |target| target.transport.is_none())
}

async fn narrow_generated_udp_wildcards(
    names: &mut Vec<TpName>,
    resolver: &SresResolver,
    routing_url: &Url,
) {
    let has_ipv4_udp = names
        .iter()
        .any(|name| name.protocol == TransportProtocol::Udp && name.host == "*");
    let has_ipv6_udp = names
        .iter()
        .any(|name| name.protocol == TransportProtocol::Udp && name.host == "::");
    if !has_ipv4_udp || !has_ipv6_udp {
        return;
    }

    // The transport manager selects a UDP socket only by protocol, so having
    // both wildcard families bound makes each send a coin toss. Resolve the
    // routing URI once up front and keep the wildcard family of the first UDP
    // target. Stream listeners do not need this treatment: their outbound
    // connection is not constrained by the listener's address family.
    let Some(prefer_ipv4) = first_udp_target_is_ipv4(resolver, routing_url).await
    else {
        return;
    };
    names.retain(|name| {
        if name.protocol != TransportProtocol::Udp {
            return true;
        }
        match name.host.as_str() {
            "*" => prefer_ipv4,
            "::" => !prefer_ipv4,
            _ => true,
        }
    });
}

fn contains_header_body_separator(extra: &[u8]) -> bool {
    // The synthetic request line already ends in CRLF, so a fragment that
    // starts with a line ending is a zero-header blank line across that
    // boundary as well as a blank line contained wholly inside the fragment.
    extra.starts_with(b"\r\n")
        || extra.starts_with(b"\n")
        || extra.windows(4).any(|window| window == b"\r\n\r\n")
        || extra.windows(2).any(|window| window == b"\n\n")
}

/// Parses the upstream extra-header fragment. A blank line inside the
/// fragment separates additional headers from an optional message body.
fn parse_extra_fragment(extra: &Bytes) -> Result<(Vec<SipHeader>, Bytes), SipOptionsError> {
    let mut framed = b"OPTIONS sip:invalid SIP/2.0\r\n".to_vec();
    framed.extend_from_slice(extra);
    if !contains_header_body_separator(extra) {
        if !extra.ends_with(b"\n") {
            framed.extend_from_slice(b"\r\n");
        }
        framed.extend_from_slice(b"\r\n");
    }
    let parsed = SipMessage::parse_strict(framed)?;
    Ok((parsed.headers, parsed.body))
}

/// Builds the SIP request message before the transaction agent adds its own
/// transaction headers such as Via and a From tag.
pub fn build_request(request: &OptionsRequest) -> Result<SipMessage, SipOptionsError> {
    let target_url = Url::parse(&request.target).map_err(|error| {
        SipOptionsError::InvalidInput(format!("invalid target URI `{}`: {error}", request.target))
    })?;
    ensure_sip_url(&target_url, "target URI")?;

    let mut message = SipMessage::request_str(request.method.clone(), &request.target)?;
    let mut from = Addr::parse(request.from.as_bytes()).map_err(|error| {
        SipOptionsError::InvalidInput(format!("invalid From address `{}`: {error}", request.from))
    })?;
    // As in upstream, a password in SIPADDRESS/--from is credential input,
    // not material to expose on the wire in the From header.
    from.url.password = None;
    message.set_typed_header("From", SipHeaderValue::From(from));

    message.add_header(SipHeader::new(
        "Accept",
        SipHeaderValue::Unknown(b"application/sdp".to_vec()),
    ));

    if let Some(max_forwards) = request.max_forwards {
        message.set_typed_header(
            "Max-Forwards",
            SipHeaderValue::MaxForwards(MaxForwards(max_forwards)),
        );
    }
    if let Some(extra) = &request.extra {
        let (headers, body) = parse_extra_fragment(extra)?;
        for header in headers {
            message.add_header(header);
        }
        if !body.is_empty() {
            message.set_body(body);
        }
    }
    Ok(message)
}

fn filtered_header(name: &str) -> bool {
    ["From", "Via", "Call-ID", "CSeq", "Content-Length"]
        .iter()
        .any(|filtered| name.eq_ignore_ascii_case(filtered))
}

/// Formats a response the way upstream `sip-options` prints it: the status
/// line followed by headers, with transaction headers omitted unless `--all`
/// was requested. The CRLF wire layout and body bytes are preserved.
#[must_use]
pub fn format_response(response: &SipMessage, all: bool) -> Vec<u8> {
    let mut output = Vec::new();
    if let Some(status_line) = response.status_line() {
        output.extend_from_slice(status_line.to_string().as_bytes());
        output.extend_from_slice(b"\r\n");
    }
    for header in &response.headers {
        if !all && filtered_header(&header.name) {
            continue;
        }
        output.extend_from_slice(&header.encode());
    }
    output.extend_from_slice(b"\r\n");
    output.extend_from_slice(&response.body);
    output
}

fn proxy_uses_secure_transport(proxy: &Url) -> bool {
    proxy.scheme == UrlScheme::Sips
        || url_param(proxy.params.as_deref(), "transport")
            .flatten()
            .is_some_and(|transport| {
                transport.eq_ignore_ascii_case("tls") || transport.eq_ignore_ascii_case("wss")
            })
}

fn validate_proxy_for_target(target: &Url, proxy: &Url) -> Result<(), SipOptionsError> {
    if target.scheme == UrlScheme::Sips && !proxy_uses_secure_transport(proxy) {
        return Err(SipOptionsError::InvalidInput(format!(
            "plaintext proxy URI `{proxy}` cannot be used for a SIPS target"
        )));
    }
    Ok(())
}

fn url_requires_tls(url: &Url) -> bool {
    url.scheme == UrlScheme::Sips
        || url_param(url.params.as_deref(), "transport")
            .flatten()
            .is_some_and(|transport| {
                transport.eq_ignore_ascii_case("tls") || transport.eq_ignore_ascii_case("wss")
            })
}

fn tls_needed(target: &Url, proxy: Option<&Url>, bind_names: &[TpName]) -> bool {
    url_requires_tls(target)
        || proxy.is_some_and(url_requires_tls)
        || bind_names
            .iter()
            .any(|name| name.protocol.is_secure())
}

async fn wait_for_final_response(
    outgoing: &sofia_sip_ua::nta::OutgoingHandle,
    request: &OptionsRequest,
) -> Result<SipOptionsOutput, SipOptionsError> {
    let mut stdout = Vec::new();
    let deadline = tokio::time::Instant::now().checked_add(request.timeout);
    loop {
        let event = if let Some(deadline) = deadline {
            match tokio::time::timeout_at(deadline, outgoing.next_event()).await {
                Ok(event) => event,
                // Upstream prints provisional responses as they arrive and
                // exits 2 when no final response ever completes the exchange.
                // Keep the already collected provisional output instead of
                // discarding it with a transport-level error.
                Err(_) => {
                    return Ok(SipOptionsOutput {
                        stdout,
                        status: 0,
                        exit_code: 2,
                    })
                }
            }
        } else {
            outgoing.next_event().await
        };
        match event {
            Some(OutgoingEvent::Response { response, .. }) => {
                let Some(status_line) = response.status_line() else {
                    continue;
                };
                let status = status_line.status;
                if status >= 200 || request.preliminary {
                    stdout.extend_from_slice(&format_response(&response, request.all));
                }
                if status >= 200 {
                    return Ok(SipOptionsOutput {
                        stdout,
                        status,
                        exit_code: i32::from(status >= 300),
                    });
                }
            }
            Some(OutgoingEvent::TransportError { error, .. }) => {
                tracing::debug!(%error, "sip-options transport error before failover");
            }
            Some(OutgoingEvent::Failover { .. }) => {}
            Some(OutgoingEvent::Terminated { .. }) | None => {
                return Err(SipOptionsError::NoResponse)
            }
        }
    }
}

/// Executes an OPTIONS transaction on an existing agent. The caller remains
/// responsible for binding transports and shutting the agent down.
async fn send_built_request(
    agent: &NtaAgent,
    message: SipMessage,
    request: &OptionsRequest,
) -> Result<SipOptionsOutput, SipOptionsError> {
    let outgoing = agent.send_request(message).await?;
    wait_for_final_response(&outgoing, request).await
}

pub async fn execute_with_agent(
    agent: &NtaAgent,
    request: &OptionsRequest,
) -> Result<SipOptionsOutput, SipOptionsError> {
    let message = build_request(request)?;
    send_built_request(agent, message, request).await
}

/// Executes `sip-options` end to end, including agent construction, transport
/// binding, the transaction, and agent shutdown.
pub async fn execute(request: &OptionsRequest) -> Result<SipOptionsOutput, SipOptionsError> {
    let target_url = Url::parse(&request.target).map_err(|error| {
        SipOptionsError::InvalidInput(format!("invalid target URI `{}`: {error}", request.target))
    })?;
    ensure_sip_url(&target_url, "target URI")?;

    let proxy = request
        .proxy
        .as_deref()
        .map(|proxy| {
            Url::parse(proxy).map_err(|error| {
                SipOptionsError::InvalidInput(format!("invalid proxy URI `{proxy}`: {error}"))
            })
        })
        .transpose()?;
    if let Some(proxy_url) = &proxy {
        ensure_sip_url(proxy_url, "proxy URI")?;
        validate_proxy_for_target(&target_url, proxy_url)?;
    }

    let message = build_request(request)?;
    let routing_url = routing_url_for_request(&target_url, proxy.as_ref(), &message);
    let resolver = SresResolver::system().map_err(NtaError::from)?;
    let mut bind_names = bind_transport_names(&request.bind)?;
    narrow_generated_udp_wildcards(&mut bind_names, &resolver, &routing_url).await;
    let tls_required = tls_needed(&target_url, proxy.as_ref(), &bind_names);
    let mut config = NtaConfig {
        default_proxy: proxy,
        ..NtaConfig::default()
    };
    if let Some(max_forwards) = request.max_forwards {
        config.max_forwards = max_forwards;
    }
    // RFC 3263 starts directly at the transport-specific SRV lookup when the
    // routed URI explicitly selects a transport.
    config.use_naptr = routing_uses_naptr(&routing_url);
    config.pass_100 = request.preliminary;
    config.user_agent =
        Some(request.user_agent.clone().unwrap_or_else(|| {
            format!("sip-options (sofia-sip-rs {})", env!("CARGO_PKG_VERSION"))
        }));

    if tls_required {
        let identity = SelfSignedTlsIdentity::loopback()?;
        config.transport = config
            .transport
            .with_tls_server_config(identity.server_config(Vec::new())?)
            .with_tls_client_config(webpki_client_config(Vec::new()));
    }

    let agent = NtaAgent::with_resolver(config, resolver);
    let execution = async {
        for name in &bind_names {
            match agent.bind_tport(name).await {
                Ok(_) => {}
                Err(error) if name.protocol == TransportProtocol::Udp && name.host == "::" => {
                    tracing::debug!(%error, "IPv6 wildcard UDP bind is unavailable");
                }
                Err(error) => return Err(error.into()),
            }
        }
        send_built_request(&agent, message, request).await
    }
    .await;
    agent.shutdown().await;
    execution
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_request() -> OptionsRequest {
        OptionsRequest {
            target: "sip:127.0.0.1:5060;transport=udp".to_owned(),
            from: DEFAULT_FROM.to_owned(),
            bind: DEFAULT_BIND.to_owned(),
            proxy: None,
            timeout: Duration::from_secs(1),
            all: false,
            preliminary: false,
            method: SipMethod::Options,
            max_forwards: None,
            user_agent: None,
            extra: None,
        }
    }

    #[test]
    fn default_bind_expands_to_udp_tcp_and_tls() {
        let names = bind_transport_names(DEFAULT_BIND).unwrap();
        assert_eq!(
            names.iter().map(|name| name.protocol).collect::<Vec<_>>(),
            vec![
                TransportProtocol::Udp,
                TransportProtocol::Udp,
                TransportProtocol::Tcp,
                TransportProtocol::Tls
            ]
        );
        assert_eq!(names[0].host, "*");
        assert_eq!(names[1].host, "::");
    }

    #[tokio::test]
    async fn generated_udp_wildcards_follow_numeric_target_family() {
        let resolver = SresResolver::system().unwrap();
        for (target, expected_host, unexpected_host) in [
            ("sip:service@127.0.0.1;transport=udp", "*", "::"),
            ("sip:service@[::1];transport=udp", "::", "*"),
        ] {
            let mut names = bind_transport_names(DEFAULT_BIND).unwrap();
            let target = Url::parse(target).unwrap();
            narrow_generated_udp_wildcards(&mut names, &resolver, &target).await;
            let udp_hosts = names
                .iter()
                .filter(|name| name.protocol == TransportProtocol::Udp)
                .map(|name| name.host.as_str())
                .collect::<Vec<_>>();
            assert_eq!(udp_hosts, vec![expected_host]);
            assert!(!udp_hosts.contains(&unexpected_host));
        }
    }

    #[test]
    fn routing_url_prefers_proxy_then_route_then_target() {
        let target = Url::parse("sip:target.example.com").unwrap();
        let proxy = Url::parse("sip:proxy.example.com").unwrap();
        let mut message = SipMessage::request_str(SipMethod::Options, &target.to_string()).unwrap();
        assert_eq!(routing_url_for_request(&target, None, &message), target);
        assert_eq!(
            routing_url_for_request(&target, Some(&proxy), &message),
            proxy
        );

        let route_message = SipMessage::parse_strict(
            b"OPTIONS sip:target.example.com SIP/2.0\r\nRoute: <sip:route.example.com;lr>\r\n\r\n"
                .to_vec(),
        )
        .unwrap();
        assert_eq!(
            routing_url_for_request(&target, None, &route_message)
                .host
                .as_deref(),
            Some("route.example.com")
        );
        message = route_message;
        assert_eq!(
            routing_url_for_request(&target, Some(&proxy), &message),
            proxy
        );
    }

    #[test]
    fn explicit_routed_transport_disables_naptr() {
        assert!(!routing_uses_naptr(
            &Url::parse("sip:service@example.com;transport=udp").unwrap()
        ));
        assert!(routing_uses_naptr(
            &Url::parse("sip:service@example.com").unwrap()
        ));
    }

    #[test]
    fn explicit_transport_produces_one_bind_name() {
        let names = bind_transport_names("sip:127.0.0.1:0;transport=udp").unwrap();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].protocol, TransportProtocol::Udp);
        assert_eq!(names[0].port, Some(0));
    }

    #[test]
    fn explicit_zero_port_is_ephemeral_and_includes_tls() {
        let names = bind_transport_names("sip:127.0.0.1:0").unwrap();
        assert!(names
            .iter()
            .any(|name| name.protocol == TransportProtocol::Tls));
    }

    #[test]
    fn request_contains_from_accept_extra_headers_and_body() {
        let mut request = test_request();
        request.extra = Some(Bytes::from_static(
            b"X-Probe: yes\r\nContent-Type: text/plain\r\n\r\nprobe",
        ));
        let message = build_request(&request).unwrap();
        assert!(message.header("From").is_some());
        assert!(message.header("Contact").is_none());
        assert!(message.header("Accept").is_some());
        assert!(message.header("X-Probe").is_some());
        assert_eq!(message.body.as_ref(), b"probe");
    }

    #[test]
    fn body_only_extra_does_not_gain_trailing_line_endings() {
        let mut request = test_request();
        request.extra = Some(Bytes::from_static(b"\r\nprobe"));
        let message = build_request(&request).unwrap();
        assert_eq!(message.body.as_ref(), b"probe");
    }

    #[test]
    fn from_password_is_not_emitted_on_the_wire() {
        let mut request = test_request();
        request.from = "sip:alice:secret@example.com".to_owned();
        let message = build_request(&request).unwrap();
        let encoded = String::from_utf8(message.header("From").unwrap().encode()).unwrap();
        assert!(!encoded.contains("secret"), "{encoded}");
        assert!(encoded.contains("sip:alice@example.com"), "{encoded}");
    }

    #[test]
    fn sips_target_rejects_plaintext_proxy() {
        let target = Url::parse("sips:service@example.com").unwrap();
        let plaintext = Url::parse("sip:proxy.example.com").unwrap();
        assert!(validate_proxy_for_target(&target, &plaintext).is_err());
        let tls = Url::parse("sip:proxy.example.com;transport=tls").unwrap();
        assert!(validate_proxy_for_target(&target, &tls).is_ok());
        let wss = Url::parse("sip:proxy.example.com;transport=wss").unwrap();
        assert!(validate_proxy_for_target(&target, &wss).is_ok());
        let ws = Url::parse("sip:proxy.example.com;transport=ws").unwrap();
        assert!(validate_proxy_for_target(&target, &ws).is_err());
        let sips = Url::parse("sips:proxy.example.com").unwrap();
        assert!(validate_proxy_for_target(&target, &sips).is_ok());
    }

    #[test]
    fn secure_websocket_endpoints_require_tls_configuration() {
        let target = Url::parse("sip:service@example.com").unwrap();
        let wss_target = Url::parse("sip:service@example.com;transport=wss").unwrap();
        let ws_proxy = Url::parse("sip:proxy.example.com;transport=ws").unwrap();
        let wss_proxy = Url::parse("sip:proxy.example.com;transport=wss").unwrap();
        let ws_bind = vec![TpName::from_url_str("sip:*;transport=ws").unwrap()];
        let wss_bind = vec![TpName::from_url_str("sip:*;transport=wss").unwrap()];

        assert!(!tls_needed(&target, Some(&ws_proxy), &ws_bind));
        assert!(tls_needed(&wss_target, None, &ws_bind));
        assert!(tls_needed(&target, Some(&wss_proxy), &ws_bind));
        assert!(tls_needed(&target, None, &wss_bind));
    }

    #[test]
    fn response_filtering_keeps_status_and_removes_transaction_headers() {
        let mut response = SipMessage::response(200, Some("OK"));
        response.add_header(SipHeader::new(
            "Via",
            SipHeaderValue::Unknown(b"SIP/2.0/UDP example".to_vec()),
        ));
        response.add_header(SipHeader::new(
            "Server",
            SipHeaderValue::Unknown(b"loopback".to_vec()),
        ));
        let filtered = String::from_utf8(format_response(&response, false)).unwrap();
        assert!(filtered.starts_with("SIP/2.0 200 OK"));
        assert!(!filtered.contains("Via:"));
        assert!(filtered.contains("Server: loopback"));
        let full = String::from_utf8(format_response(&response, true)).unwrap();
        assert!(full.contains("Via: SIP/2.0/UDP example"));
    }
}
