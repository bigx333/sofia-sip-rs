//! Core logic for the `stunc` STUN client command.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use clap::Parser;
use sofia_sip_ua::stun::{
    LifetimeOptions, RetransmissionConfig, StunClient, StunClientConfig, StunDiscovery, StunError,
    StunMiniServer, StunMiniServerConfig, STUN_DEFAULT_PORT,
};
use thiserror::Error;

use crate::cli_common::{parse_duration, parse_host_port};

/// Command-line arguments accepted by `stunc`.
#[derive(Clone, Debug, Parser)]
#[command(name = "stunc", about = "STUN binding, NAT-type, and lifetime client")]
pub struct StuncArgs {
    /// Perform a binding request. Optionally supply a local bind endpoint as --bind=addr[:port].
    #[arg(
        short = 'b',
        long,
        value_name = "addr[:port]",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = ""
    )]
    pub bind: Option<Option<String>>,

    /// Local address used by the STUN client socket.
    #[arg(long, value_name = "addr")]
    pub bind_address: Option<String>,

    /// Local UDP port used by the STUN client socket.
    #[arg(long, value_name = "port")]
    pub local_port: Option<u16>,

    /// Randomize the local UDP port (equivalent to local port 0).
    #[arg(short = 'r', long)]
    pub randomize_port: bool,

    /// Default STUN server port when the server endpoint omits one.
    #[arg(long, value_name = "port", default_value_t = STUN_DEFAULT_PORT)]
    pub port: u16,

    /// UDP response timeout per attempt. Bare values are seconds; ms is also accepted.
    #[arg(long, value_name = "seconds", value_parser = parse_duration)]
    pub timeout: Option<Duration>,

    /// Perform RFC 3489 NAT-type discovery.
    #[arg(short = 'n', long)]
    pub nat: bool,

    /// Perform NAT binding-lifetime discovery.
    #[arg(short = 'l', long)]
    pub lifetime: bool,

    /// Initial lifetime estimate. Bare values are seconds; ms is also accepted.
    #[arg(long, value_name = "seconds", value_parser = parse_duration)]
    pub lifetime_initial: Option<Duration>,

    /// Maximum lifetime to probe. Bare values are seconds; ms is also accepted.
    #[arg(long, value_name = "seconds", value_parser = parse_duration)]
    pub lifetime_maximum: Option<Duration>,

    /// Lifetime measurement confidence interval. Bare values are seconds; ms is also accepted.
    #[arg(long, value_name = "seconds", value_parser = parse_duration)]
    pub lifetime_confidence: Option<Duration>,

    /// STUN server host or host:port. A positional server endpoint is also accepted.
    #[arg(long, value_name = "host[:port]")]
    pub server: Option<String>,

    /// Run an embedded STUN mini-server. Optionally use --local-server=addr[:port].
    ///
    /// Alone, this starts a server until interrupted. Combined with --bind,
    /// --nat, or --lifetime, the client tests against that embedded server and exits.
    #[arg(
        long,
        value_name = "addr[:port]",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "127.0.0.1:0"
    )]
    pub local_server: Option<Option<String>>,

    /// Positional STUN server endpoint.
    #[arg(value_name = "server")]
    pub target: Option<String>,
}

impl StuncArgs {
    /// Returns true when binding output was explicitly requested.
    #[must_use]
    pub fn binding_requested(&self) -> bool {
        self.bind.is_some()
    }

    /// Returns true when no client operation was explicitly selected.
    #[must_use]
    pub fn no_operation_selected(&self) -> bool {
        !self.binding_requested() && !self.nat && !self.lifetime
    }

    /// Returns true when `--local-server` should run as a foreground server
    /// rather than as an embedded loopback test server.
    #[must_use]
    pub fn server_only_mode(&self) -> bool {
        self.local_server.is_some()
            && self.no_operation_selected()
            && self.server.is_none()
            && self.target.is_none()
    }
}

/// Complete output from a client run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StuncOutput {
    /// Text written to standard output.
    pub stdout: String,
}

/// Errors produced by `stunc`.
#[derive(Debug, Error)]
pub enum StuncError {
    /// Invalid command-line input.
    #[error("{0}")]
    InvalidInput(String),
    /// STUN client or mini-server operation failed.
    #[error(transparent)]
    Stun(#[from] StunError),
    /// Hostname resolution failed.
    #[error("failed to resolve {host}: {source}")]
    Resolve {
        /// Host input.
        host: String,
        /// I/O resolution error.
        #[source]
        source: std::io::Error,
    },
}

fn server_argument(args: &StuncArgs) -> Result<&str, StuncError> {
    match (&args.server, &args.target) {
        (Some(server), None) => Ok(server),
        (None, Some(target)) => Ok(target),
        (None, None) => Err(StuncError::InvalidInput(
            "missing STUN server endpoint".to_owned(),
        )),
        (Some(_), Some(_)) => Err(StuncError::InvalidInput(
            "server endpoint supplied both positionally and with --server".to_owned(),
        )),
    }
}

/// Splits a server endpoint without performing DNS resolution.
pub fn parse_server_endpoint(input: &str, default_port: u16) -> Result<(String, u16), StuncError> {
    parse_host_port(input, default_port).map_err(StuncError::InvalidInput)
}

/// Resolves a server endpoint to a socket address. Numeric IP endpoints do
/// not perform external DNS traffic; hostname endpoints use the operating
/// system's resolver.
pub async fn resolve_server_endpoint(
    input: &str,
    default_port: u16,
) -> Result<SocketAddr, StuncError> {
    let (host, port) = parse_server_endpoint(input, default_port)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let display_host = host.clone();
    let mut addresses = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|source| StuncError::Resolve {
            host: display_host,
            source,
        })?;
    addresses.next().ok_or_else(|| {
        StuncError::InvalidInput(format!("server host `{host}` resolved to no addresses"))
    })
}

fn parse_local_ip(host: &str) -> Result<IpAddr, StuncError> {
    if host == "*" {
        return Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    host.parse::<IpAddr>().map_err(|_| {
        StuncError::InvalidInput(format!("local bind address `{host}` must be an IP address"))
    })
}

/// Computes the client socket bind endpoint from normalized arguments.
pub fn local_bind_endpoint(args: &StuncArgs) -> Result<SocketAddr, StuncError> {
    let mut host = None::<String>;
    let mut port = args.local_port.unwrap_or(0);

    if let Some(bind_value) = args.bind.as_ref().and_then(|value| value.as_deref()) {
        if !bind_value.is_empty() {
            let (bind_host, bind_port) =
                parse_host_port(bind_value, port).map_err(StuncError::InvalidInput)?;
            host = Some(bind_host);
            port = bind_port;
        }
    }
    if let Some(bind_host) = &args.bind_address {
        if host.is_some() {
            return Err(StuncError::InvalidInput(
                "local bind address supplied in both --bind and --bind-address".to_owned(),
            ));
        }
        host = Some(bind_host.clone());
    }
    if args.randomize_port {
        port = 0;
    }

    let host = host.unwrap_or_else(|| Ipv4Addr::UNSPECIFIED.to_string());
    Ok(SocketAddr::new(parse_local_ip(&host)?, port))
}

fn client_config(args: &StuncArgs) -> StunClientConfig {
    let mut config = StunClientConfig::default();
    if let Some(timeout) = args.timeout {
        config.retransmission = RetransmissionConfig {
            initial_timeout: timeout,
            max_timeout: timeout,
            max_retries: 1,
        };
    }
    config
}

fn lifetime_options(args: &StuncArgs) -> LifetimeOptions {
    let defaults = LifetimeOptions::default();
    LifetimeOptions {
        initial_estimate: args.lifetime_initial.unwrap_or(defaults.initial_estimate),
        maximum: args.lifetime_maximum.unwrap_or(defaults.maximum),
        confidence: args.lifetime_confidence.unwrap_or(defaults.confidence),
        response_timeout: args.timeout.unwrap_or(defaults.response_timeout),
    }
}

/// Formats the mapped address learned by a binding or discovery operation.
#[must_use]
pub fn format_mapped_address(discovery: &StunDiscovery) -> String {
    match discovery.mapped_address {
        Some(address) => format!("Mapped address: {address}\n"),
        None => "Mapped address: unavailable\n".to_owned(),
    }
}

/// Formats a NAT-type discovery result.
#[must_use]
pub fn format_nat_type(discovery: &StunDiscovery) -> String {
    format!("NAT type: {}\n", discovery.nat_type.description())
}

/// Formats a lifetime discovery result.
#[must_use]
pub fn format_lifetime(discovery: &StunDiscovery) -> String {
    match discovery.lifetime {
        Some(lifetime) => format!(
            "NAT binding lifetime: {:.3} seconds\n",
            lifetime.as_secs_f64()
        ),
        None => "NAT binding lifetime: unavailable\n".to_owned(),
    }
}

fn has_explicit_local_address(args: &StuncArgs) -> bool {
    args.bind_address.is_some()
        || args
            .bind
            .as_ref()
            .and_then(|value| value.as_deref())
            .is_some_and(|value| !value.is_empty())
}

fn local_bind_endpoint_for_server(
    args: &StuncArgs,
    server: SocketAddr,
) -> Result<SocketAddr, StuncError> {
    let mut endpoint = local_bind_endpoint(args)?;
    if !has_explicit_local_address(args) && endpoint.ip().is_unspecified() {
        match server.ip() {
            IpAddr::V4(_) => {}
            IpAddr::V6(_) => endpoint.set_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        }
    }
    Ok(endpoint)
}

async fn create_client(args: &StuncArgs, server: SocketAddr) -> Result<StunClient, StuncError> {
    Ok(
        StunClient::bind_with_config(local_bind_endpoint_for_server(args, server)?, client_config(args))
            .await?,
    )
}

async fn execute_against_server(
    args: &StuncArgs,
    server: SocketAddr,
) -> Result<StuncOutput, StuncError> {
    let client = create_client(args, server).await?;
    let mut stdout = String::new();
    let explicit_binding = args.binding_requested();
    let binding = explicit_binding || args.no_operation_selected();

    if binding {
        let discovery = client.binding_request(server).await?;
        stdout.push_str(&format_mapped_address(&discovery));
    }

    if args.nat {
        let discovery = client.binding_request(server).await?;
        let alternate = discovery.changed_address;
        let discovery = client.discover_nat_type(server, alternate).await?;
        if !binding {
            stdout.push_str(&format_mapped_address(&discovery));
        }
        stdout.push_str(&format_nat_type(&discovery));
    }

    if args.lifetime {
        let discovery = client
            .discover_lifetime_with_options(server, lifetime_options(args))
            .await?;
        if !binding && !args.nat {
            stdout.push_str(&format_mapped_address(&discovery));
        }
        stdout.push_str(&format_lifetime(&discovery));
    }

    Ok(StuncOutput { stdout })
}

/// Starts the embedded mini-server configured by `--local-server`.
///
/// A second ephemeral socket is added when possible so CHANGE-REQUEST based
/// NAT discovery can observe an alternate source port during loopback tests.
pub async fn start_local_server(
    args: &StuncArgs,
) -> Result<(StunMiniServer, SocketAddr), StuncError> {
    let Some(local_value) = &args.local_server else {
        return Err(StuncError::InvalidInput(
            "--local-server was not supplied".to_owned(),
        ));
    };
    let endpoint = local_value.as_deref().unwrap_or("127.0.0.1:0");
    let endpoint = if endpoint.is_empty() {
        "127.0.0.1:0"
    } else {
        endpoint
    };
    let (host, port) = parse_host_port(endpoint, args.port).map_err(StuncError::InvalidInput)?;
    let ip = parse_local_ip(&host)?;
    let bind_address = SocketAddr::new(ip, port);
    let config = StunMiniServerConfig::default()
        .software(format!(
            "stunc (sofia-sip-rs {})",
            env!("CARGO_PKG_VERSION")
        ))
        .honor_response_address(ip.is_loopback());
    let server = StunMiniServer::bind_with_config(bind_address, config).await?;
    let local_address = server.local_addr()?;

    if let Ok(socket) = tokio::net::UdpSocket::bind(SocketAddr::new(ip, 0)).await {
        if let Err(error) = server.add_socket(socket) {
            tracing::debug!(%error, "could not add alternate loopback STUN socket");
        }
    }

    Ok((server, local_address))
}

/// Executes the client operation against either a configured server or the
/// embedded `--local-server` mini-server.
pub async fn execute(args: &StuncArgs) -> Result<StuncOutput, StuncError> {
    if args.server_only_mode() {
        return Err(StuncError::InvalidInput(
            "server-only --local-server mode is handled by the binary wrapper".to_owned(),
        ));
    }

    if args.local_server.is_some() {
        let (server, local_address) = start_local_server(args).await?;
        let result = execute_against_server(args, local_address).await;
        drop(server);
        return result;
    }

    let server_input = server_argument(args)?;
    let server = resolve_server_endpoint(server_input, args.port).await?;
    execute_against_server(args, server).await
}

/// Runs a foreground local mini-server until the Tokio task is cancelled or
/// Ctrl+C is received. Returns the bound address in the startup line.
pub async fn serve_forever(args: &StuncArgs) -> Result<SocketAddr, StuncError> {
    let (server, local_address) = start_local_server(args).await?;
    println!("STUN mini-server listening on {local_address}");
    {
        use std::io::Write as IoWrite;
        let _ = std::io::stdout().flush();
    }
    tokio::signal::ctrl_c().await.map_err(|error| {
        StuncError::InvalidInput(format!("failed to listen for Ctrl+C: {error}"))
    })?;
    drop(server);
    Ok(local_address)
}

/// Formats output for a run and appends a trailing newline only when output
/// is otherwise empty. Kept small and public so the binary and tests share
/// exactly the same text path.
#[must_use]
pub fn finish_output(output: StuncOutput) -> String {
    let mut text = output.stdout;
    if text.is_empty() {
        let _ = writeln!(text);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(input: &[&str]) -> StuncArgs {
        StuncArgs::try_parse_from(input).unwrap()
    }

    #[test]
    fn bare_bind_selects_binding_without_a_local_endpoint() {
        let parsed = args(&["stunc", "--bind", "127.0.0.1"]);
        assert!(parsed.binding_requested());
        assert_eq!(
            local_bind_endpoint(&parsed).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        );
    }

    #[test]
    fn bind_can_carry_a_local_endpoint() {
        let parsed = args(&["stunc", "--bind=127.0.0.1:4567", "127.0.0.1"]);
        assert_eq!(
            local_bind_endpoint(&parsed).unwrap(),
            "127.0.0.1:4567".parse().unwrap()
        );
    }

    #[test]
    fn default_local_bind_follows_server_address_family() {
        let parsed = args(&["stunc", "--bind", "[::1]"]);
        let server = "[::1]:3478".parse().unwrap();
        assert_eq!(
            local_bind_endpoint_for_server(&parsed, server).unwrap(),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        );

        let explicit = args(&["stunc", "--bind=127.0.0.1:4567", "[::1]"]);
        assert_eq!(
            local_bind_endpoint_for_server(&explicit, server).unwrap(),
            "127.0.0.1:4567".parse().unwrap()
        );
    }

    #[test]
    fn server_endpoint_accepts_bare_host_and_explicit_port() {
        assert_eq!(
            parse_server_endpoint("example.com", 3478).unwrap(),
            ("example.com".to_owned(), 3478)
        );
        assert_eq!(
            parse_server_endpoint("example.com:5349", 3478).unwrap(),
            ("example.com".to_owned(), 5349)
        );
    }

    #[test]
    fn server_only_mode_detected() {
        assert!(args(&["stunc", "--local-server"]).server_only_mode());
        assert!(!args(&["stunc", "--local-server", "--bind"]).server_only_mode());
    }

    #[test]
    fn formats_discovery_output() {
        let discovery = StunDiscovery {
            mapped_address: Some("127.0.0.1:4000".parse().unwrap()),
            ..StunDiscovery::default()
        };
        assert_eq!(
            format_mapped_address(&discovery),
            "Mapped address: 127.0.0.1:4000\n"
        );
    }
}
