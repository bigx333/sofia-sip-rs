//! Lightweight asynchronous STUN responder modeled on upstream `stun_mini.c`.
//!
//! The server answers Binding Requests with MAPPED-ADDRESS and, for RFC 5389
//! requests, XOR-MAPPED-ADDRESS. It can use multiple bound sockets to satisfy
//! CHANGE-REQUEST source-port/source-IP variations, while remaining small and
//! deterministic enough for loopback integration tests.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};

use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use sofia_su::net::canonicalize_sockaddr;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::error::{Result, StunError};
use crate::integrity::verify_fingerprint;
use crate::message::{
    is_stun_message, ChangeRequest, StunAttribute, StunErrorCode, StunMessage, StunMessageType,
    ATTR_CHANGED_ADDRESS, ATTR_CHANGE_REQUEST, ATTR_ERROR_CODE, ATTR_FINGERPRINT,
    ATTR_FINGERPRINT_DRAFT, ATTR_MAPPED_ADDRESS, ATTR_MESSAGE_INTEGRITY, ATTR_NONCE, ATTR_PASSWORD,
    ATTR_REALM, ATTR_REFLECTED_FROM, ATTR_RESPONSE_ADDRESS, ATTR_SOFTWARE, ATTR_SOURCE_ADDRESS,
    ATTR_UNKNOWN_ATTRIBUTES, ATTR_USERNAME, ATTR_XOR_MAPPED_ADDRESS,
};
use crate::net::destination_for_socket;

/// Configuration for [`StunMiniServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunMiniServerConfig {
    /// Optional SOFTWARE value included in responses.
    pub software: Option<String>,
    /// Whether RFC 5389 responses include a computed FINGERPRINT.
    ///
    /// The default implementation enables this in [`Default`] through
    /// [`StunMiniServerConfig::default`]; construct the struct explicitly when
    /// a different value is desired.
    pub fingerprint: bool,
    /// Whether RESPONSE-ADDRESS is honored. Upstream `stun_mini.c` rejects
    /// such requests with 600 Global Failure, so the default is false. The
    /// option is useful when testing lifetime discovery on loopback.
    pub honor_response_address: bool,
    /// Number of initial valid Binding Requests to drop silently. This is a
    /// deterministic fault-injection knob for retransmission tests.
    pub initial_dropped_requests: usize,
}

impl Default for StunMiniServerConfig {
    fn default() -> Self {
        Self {
            software: None,
            fingerprint: true,
            honor_response_address: false,
            initial_dropped_requests: 0,
        }
    }
}

impl StunMiniServerConfig {
    /// Creates the production default configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a SOFTWARE response attribute.
    pub fn software(mut self, software: impl Into<String>) -> Self {
        self.software = Some(software.into());
        self
    }

    /// Enables or disables FINGERPRINT generation.
    pub fn fingerprint(mut self, enabled: bool) -> Self {
        self.fingerprint = enabled;
        self
    }

    /// Controls RESPONSE-ADDRESS handling.
    pub fn honor_response_address(mut self, enabled: bool) -> Self {
        self.honor_response_address = enabled;
        self
    }

    /// Drops the first `count` valid Binding Requests.
    pub fn drop_first_requests(mut self, count: usize) -> Self {
        self.initial_dropped_requests = count;
        self
    }
}

#[derive(Debug)]
struct MiniSocket {
    socket: UdpSocket,
    local_addr: SocketAddr,
}

#[derive(Debug)]
struct MiniServerInner {
    config: StunMiniServerConfig,
    sockets: StdRwLock<Vec<Arc<MiniSocket>>>,
    shutdown: Notify,
    requests_received: AtomicUsize,
    responses_sent: AtomicUsize,
    remaining_drops: AtomicUsize,
}

/// Lightweight STUN server. Dropping the server aborts its receive tasks.
#[derive(Debug)]
pub struct StunMiniServer {
    inner: Arc<MiniServerInner>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl StunMiniServer {
    /// Binds a UDP socket and starts a responder with the production defaults.
    pub async fn bind(local_address: SocketAddr) -> Result<Self> {
        Self::bind_with_config(local_address, StunMiniServerConfig::default()).await
    }

    /// Binds a UDP socket and starts a responder with explicit configuration.
    pub async fn bind_with_config(
        local_address: SocketAddr,
        config: StunMiniServerConfig,
    ) -> Result<Self> {
        let socket = UdpSocket::bind(local_address)
            .await
            .map_err(|error| StunError::network("binding STUN mini-server socket", error))?;
        Self::from_socket(socket, config)
    }

    /// Starts a responder on an already bound Tokio UDP socket.
    ///
    /// This method spawns Tokio tasks and therefore must be called in a Tokio
    /// runtime context.
    pub fn from_socket(socket: UdpSocket, config: StunMiniServerConfig) -> Result<Self> {
        let remaining_drops = config.initial_dropped_requests;
        let server = Self {
            inner: Arc::new(MiniServerInner {
                config,
                sockets: StdRwLock::new(Vec::new()),
                shutdown: Notify::new(),
                requests_received: AtomicUsize::new(0),
                responses_sent: AtomicUsize::new(0),
                remaining_drops: AtomicUsize::new(remaining_drops),
            }),
            tasks: StdMutex::new(Vec::new()),
        };
        server.add_socket(socket)?;
        Ok(server)
    }

    /// Adds another already bound socket to the server. Additional sockets
    /// let CHANGE-REQUEST handling select a different source port or address,
    /// mirroring the multi-socket behavior of upstream `stun_mini`.
    pub fn add_socket(&self, socket: UdpSocket) -> Result<SocketAddr> {
        let local_addr = socket
            .local_addr()
            .map_err(|error| StunError::network("reading mini-server socket address", error))?;
        let mini_socket = Arc::new(MiniSocket { socket, local_addr });
        self.inner
            .sockets
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(mini_socket.clone());
        let task = tokio::spawn(serve_socket(self.inner.clone(), mini_socket));
        self.tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(task);
        Ok(local_addr)
    }

    /// Returns the first registered local socket address.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.inner
            .sockets
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .first()
            .map(|socket| socket.local_addr)
            .ok_or_else(|| StunError::InvalidOperation("mini-server has no sockets".to_owned()))
    }

    /// Number of valid Binding Requests observed, including retransmissions.
    pub fn requests_received(&self) -> usize {
        self.inner.requests_received.load(Ordering::Relaxed)
    }

    /// Number of successful or error responses sent.
    pub fn responses_sent(&self) -> usize {
        self.inner.responses_sent.load(Ordering::Relaxed)
    }

    /// Stops all receive tasks.
    pub fn shutdown(&self) {
        self.inner.shutdown.notify_waiters();
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for task in tasks.drain(..) {
            task.abort();
        }
    }
}

impl Drop for StunMiniServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn serve_socket(inner: Arc<MiniServerInner>, mini_socket: Arc<MiniSocket>) {
    let mut buffer = vec![0_u8; 65535];
    loop {
        let received = tokio::select! {
            () = inner.shutdown.notified() => break,
            received = mini_socket.socket.recv_from(&mut buffer) => received,
        };
        let (len, peer) = match received {
            Ok(received) => received,
            Err(error) => {
                warn!(%error, "STUN mini-server receive failed");
                continue;
            }
        };
        if let Err(error) = handle_datagram(&inner, &mini_socket, &buffer[..len], peer).await {
            trace!(%peer, %error, "failed to handle STUN datagram");
        }
    }
}

async fn handle_datagram(
    inner: &Arc<MiniServerInner>,
    mini_socket: &Arc<MiniSocket>,
    packet: &[u8],
    peer: SocketAddr,
) -> Result<()> {
    if !is_stun_message(packet) {
        trace!(%peer, "ignoring non-STUN datagram");
        return Ok(());
    }
    let request = StunMessage::decode(packet)?;
    let has_fingerprint = request.attributes.iter().any(|attribute| {
        matches!(
            attribute,
            StunAttribute::Fingerprint(_) | StunAttribute::DraftFingerprint(_)
        )
    });
    if has_fingerprint && verify_fingerprint(packet).is_err() {
        trace!(%peer, "ignoring STUN datagram with an invalid fingerprint");
        return Ok(());
    }
    if request.message_type != StunMessageType::BindingRequest {
        trace!(%peer, message_type = %request.message_type, "ignoring non-binding STUN message");
        return Ok(());
    }

    inner.requests_received.fetch_add(1, Ordering::Relaxed);
    let mut remaining = inner.remaining_drops.load(Ordering::Relaxed);
    let should_drop = loop {
        if remaining == 0 {
            break false;
        }
        match inner.remaining_drops.compare_exchange_weak(
            remaining,
            remaining - 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break true,
            Err(actual) => remaining = actual,
        }
    };
    if should_drop {
        debug!(%peer, "dropping binding request for deterministic retransmission test");
        return Ok(());
    }

    let unknown_required = unknown_comprehension_required(&request);
    if !unknown_required.is_empty() {
        let mut response = error_response(
            &request,
            420,
            StunErrorCode::standard_reason(420).unwrap_or("Unknown Attribute"),
        );
        response.push_attribute(StunAttribute::UnknownAttributes(unknown_required));
        return send_response(inner, mini_socket, response, peer, request.is_rfc5389()).await;
    }

    let response_address = socket_address_attribute(&request, ATTR_RESPONSE_ADDRESS);
    if response_address.is_some() && !inner.config.honor_response_address {
        let response = error_response(
            &request,
            600,
            StunErrorCode::standard_reason(600).unwrap_or("Global Failure"),
        );
        return send_response(inner, mini_socket, response, peer, request.is_rfc5389()).await;
    }

    let destination = response_address.unwrap_or(peer);
    let change_request = change_request_attribute(&request).unwrap_or_default();
    let (response_socket, response_source) =
        select_response_socket(inner, mini_socket, change_request, destination);

    let mut response =
        StunMessage::with_transaction_id(StunMessageType::BindingResponse, request.transaction_id);
    response.push_attribute(StunAttribute::MappedAddress(peer));
    if request.is_rfc5389() {
        response.push_attribute(StunAttribute::XorMappedAddress(peer));
    }
    if !request.is_rfc5389() {
        response.push_attribute(StunAttribute::SourceAddress(response_source));
        if let Some(changed_address) = changed_address_socket(inner, mini_socket, destination) {
            response.push_attribute(StunAttribute::ChangedAddress(changed_address));
        }
    }
    if response_address.is_some() {
        response.push_attribute(StunAttribute::ReflectedFrom(peer));
    }
    if let Some(software) = &inner.config.software {
        response.push_attribute(StunAttribute::Software(software.clone()));
    }

    send_response(
        inner,
        &response_socket,
        response,
        destination,
        request.is_rfc5389(),
    )
    .await
}

fn sockets(inner: &MiniServerInner) -> Vec<Arc<MiniSocket>> {
    inner
        .sockets
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .map(|socket| (*socket).clone())
        .collect()
}

fn with_preserved_ipv6_metadata(address: SocketAddr, port: u16) -> SocketAddr {
    match address {
        SocketAddr::V4(mut address) => {
            address.set_port(port);
            SocketAddr::V4(address)
        }
        SocketAddr::V6(mut address) => {
            address.set_port(port);
            SocketAddr::V6(address)
        }
    }
}

fn wildcard_probe_addresses(
    local: SocketAddr,
    peer: SocketAddr,
) -> Option<(SocketAddr, SocketAddr)> {
    let peer = canonicalize_sockaddr(peer);
    match (local, peer) {
        (SocketAddr::V4(_), SocketAddr::V4(peer)) => Some((
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V4(peer),
        )),
        (SocketAddr::V6(_), SocketAddr::V4(peer)) => Some((
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            SocketAddr::new(IpAddr::V6(peer.ip().to_ipv6_mapped()), peer.port()),
        )),
        (SocketAddr::V6(_), SocketAddr::V6(peer)) => Some((
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            SocketAddr::V6(peer),
        )),
        _ => None,
    }
}

fn is_ipv6_only(socket: &UdpSocket) -> bool {
    SockRef::from(socket).only_v6().unwrap_or(true)
}

fn effective_response_address(socket: &MiniSocket, peer: SocketAddr) -> Option<SocketAddr> {
    let local = canonicalize_sockaddr(socket.local_addr);
    if !local.ip().is_unspecified() {
        return Some(local);
    }
    if socket.local_addr.is_ipv6()
        && canonicalize_sockaddr(peer).is_ipv4()
        && is_ipv6_only(&socket.socket)
    {
        return None;
    }

    let (bind_address, connect_address) = wildcard_probe_addresses(socket.local_addr, peer)?;
    let domain = if bind_address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let probe = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    if bind_address.is_ipv6() {
        probe.set_only_v6(is_ipv6_only(&socket.socket)).ok()?;
    }
    probe.bind(&SockAddr::from(bind_address)).ok()?;
    probe.connect(&SockAddr::from(connect_address)).ok()?;
    let inferred = canonicalize_sockaddr(probe.local_addr().ok()?.as_socket()?);
    Some(with_preserved_ipv6_metadata(inferred, local.port()))
}

fn changed_address_socket(
    inner: &MiniServerInner,
    current: &Arc<MiniSocket>,
    destination: SocketAddr,
) -> Option<SocketAddr> {
    let current_addr = effective_response_address(current, destination)
        .unwrap_or_else(|| canonicalize_sockaddr(current.local_addr));
    for candidate in sockets(inner) {
        let Some(candidate_addr) = effective_response_address(&candidate, destination) else {
            continue;
        };
        if candidate_addr.is_ipv4() == current_addr.is_ipv4()
            && candidate_addr.ip() != current_addr.ip()
            && candidate_addr.port() != current_addr.port()
        {
            return Some(candidate_addr);
        }
    }
    None
}

fn select_response_socket(
    inner: &MiniServerInner,
    current: &Arc<MiniSocket>,
    change_request: ChangeRequest,
    destination: SocketAddr,
) -> (Arc<MiniSocket>, SocketAddr) {
    let current_addr = effective_response_address(current, destination)
        .unwrap_or_else(|| canonicalize_sockaddr(current.local_addr));
    if !change_request.change_ip() && !change_request.change_port() {
        return (current.clone(), current_addr);
    }

    for candidate in sockets(inner) {
        let Some(candidate_addr) = effective_response_address(&candidate, destination) else {
            continue;
        };
        if candidate_addr == current_addr || candidate_addr.is_ipv4() != current_addr.is_ipv4() {
            continue;
        }
        let ip_differs = candidate_addr.ip() != current_addr.ip();
        let port_differs = candidate_addr.port() != current_addr.port();
        if ip_differs == change_request.change_ip() && port_differs == change_request.change_port()
        {
            return (candidate, candidate_addr);
        }
    }

    (current.clone(), current_addr)
}

fn unknown_comprehension_required(request: &StunMessage) -> Vec<u16> {
    request
        .attributes
        .iter()
        .map(StunAttribute::attribute_type)
        .filter(|attribute_type| *attribute_type < 0x8000 && !known_attribute_type(*attribute_type))
        .collect()
}

fn known_attribute_type(attribute_type: u16) -> bool {
    matches!(
        attribute_type,
        ATTR_MAPPED_ADDRESS
            | ATTR_RESPONSE_ADDRESS
            | ATTR_CHANGE_REQUEST
            | ATTR_SOURCE_ADDRESS
            | ATTR_CHANGED_ADDRESS
            | ATTR_USERNAME
            | ATTR_PASSWORD
            | ATTR_MESSAGE_INTEGRITY
            | ATTR_ERROR_CODE
            | ATTR_UNKNOWN_ATTRIBUTES
            | ATTR_REFLECTED_FROM
            | ATTR_REALM
            | ATTR_NONCE
            | ATTR_XOR_MAPPED_ADDRESS
            | ATTR_FINGERPRINT
            | ATTR_FINGERPRINT_DRAFT
            | ATTR_SOFTWARE
    )
}

fn change_request_attribute(request: &StunMessage) -> Option<ChangeRequest> {
    request
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            StunAttribute::ChangeRequest(change_request) => Some(*change_request),
            _ => None,
        })
}

fn socket_address_attribute(request: &StunMessage, attribute_type: u16) -> Option<SocketAddr> {
    request
        .attributes
        .iter()
        .filter(|attribute| attribute.attribute_type() == attribute_type)
        .find_map(|attribute| match attribute {
            StunAttribute::MappedAddress(address)
            | StunAttribute::ResponseAddress(address)
            | StunAttribute::SourceAddress(address)
            | StunAttribute::ChangedAddress(address)
            | StunAttribute::ReflectedFrom(address)
            | StunAttribute::XorMappedAddress(address) => Some(*address),
            _ => None,
        })
}

fn error_response(request: &StunMessage, code: u16, reason: &str) -> StunMessage {
    StunMessage::with_transaction_id(
        StunMessageType::BindingErrorResponse,
        request.transaction_id,
    )
    .with_attribute(StunAttribute::ErrorCode(StunErrorCode::new(code, reason)))
}

async fn send_response(
    inner: &Arc<MiniServerInner>,
    socket: &MiniSocket,
    response: StunMessage,
    destination: SocketAddr,
    modern: bool,
) -> Result<()> {
    let encoded = if modern && inner.config.fingerprint {
        response.encode_with_fingerprint()?
    } else {
        response.encode()?
    };
    let destination = destination_for_socket(socket.local_addr, destination);
    socket
        .socket
        .send_to(&encoded, destination)
        .await
        .map_err(|error| StunError::network("sending STUN mini-server response", error))?;
    inner.responses_sent.fetch_add(1, Ordering::Relaxed);
    debug!(%destination, local = %socket.local_addr, "sent STUN mini-server response");
    Ok(())
}
