//! Asynchronous STUN client, binding discovery, NAT discovery, keepalives,
//! and binding-lifetime probing.
//!
//! The upstream C API interleaves sockets with Sofia's `su_root` event loop.
//! This port instead owns a Tokio UDP socket and serializes STUN transactions
//! with an asynchronous lock so responses cannot be stolen by overlapping
//! operations on the same client.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use sofia_su::net::canonicalize_sockaddr;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::{self, Instant};
use tracing::{debug, trace, warn};

use crate::error::{Result, StunError};
use crate::integrity::{long_term_key, verify_fingerprint, verify_message_integrity};
use crate::message::{
    is_stun_message, ChangeRequest, StunAttribute, StunErrorCode, StunMessage, StunMessageType,
    StunTransactionId,
};
use crate::net::destination_for_socket;

/// Retransmission behavior for UDP STUN transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetransmissionConfig {
    /// Timeout before the first retransmission.
    pub initial_timeout: Duration,
    /// Maximum timeout between retransmissions.
    pub max_timeout: Duration,
    /// Number of retransmissions after the initial transmission.
    pub max_retries: usize,
}

impl Default for RetransmissionConfig {
    fn default() -> Self {
        Self {
            initial_timeout: Duration::from_millis(500),
            max_timeout: Duration::from_millis(1600),
            max_retries: 5,
        }
    }
}

impl RetransmissionConfig {
    fn sanitized(mut self) -> Self {
        if self.initial_timeout.is_zero() {
            self.initial_timeout = Duration::from_millis(1);
        }
        if self.max_timeout < self.initial_timeout {
            self.max_timeout = self.initial_timeout;
        }
        self
    }
}

/// Wire format used for newly created requests.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub enum StunWireFormat {
    /// RFC 5389 messages with the magic cookie and 96-bit transaction IDs.
    #[default]
    Rfc5389,
    /// Legacy RFC 3489 messages with 128-bit transaction IDs.
    Rfc3489,
}

/// Optional credentials used for USERNAME and MESSAGE-INTEGRITY.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunCredentials {
    /// USERNAME bytes.
    pub username: Bytes,
    /// HMAC-SHA1 key bytes.
    pub password: Bytes,
    /// RFC 5389 long-term realm, when these are long-term credentials.
    pub realm: Option<String>,
    /// Server-issued RFC 5389 nonce used for long-term authentication.
    pub nonce: Option<Bytes>,
}

impl StunCredentials {
    /// Creates credentials from byte strings.
    pub fn new(username: impl Into<Bytes>, password: impl Into<Bytes>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            realm: None,
            nonce: None,
        }
    }

    /// Creates RFC 5389 long-term credentials.
    ///
    /// The inputs must already be SASLprep-processed where required. The
    /// stored HMAC key is `MD5(username ":" realm ":" password)` while the
    /// original username is placed in outbound USERNAME attributes after a
    /// 401/438 challenge supplies the server nonce. The challenge realm must
    /// match this constructor's `realm`.
    pub fn long_term(username: &[u8], realm: &str, password: &[u8]) -> Self {
        Self {
            username: Bytes::copy_from_slice(username),
            password: Bytes::copy_from_slice(&long_term_key(username, realm.as_bytes(), password)),
            realm: Some(realm.to_owned()),
            nonce: None,
        }
    }

    /// Supplies an already known server nonce for long-term authentication.
    pub fn with_nonce(mut self, nonce: impl Into<Bytes>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    fn ready_to_authenticate(&self) -> bool {
        self.realm.is_none() || self.nonce.is_some()
    }
}

/// STUN client configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StunClientConfig {
    /// UDP retransmission behavior.
    pub retransmission: RetransmissionConfig,
    /// Wire format used for new requests.
    pub wire_format: StunWireFormat,
    /// Whether unsigned outgoing requests carry a computed FINGERPRINT.
    pub fingerprint: bool,
}

impl Default for StunClientConfig {
    fn default() -> Self {
        Self {
            retransmission: RetransmissionConfig::default(),
            wire_format: StunWireFormat::Rfc5389,
            fingerprint: true,
        }
    }
}

/// NAT filtering and mapping behavior in the terminology of RFC 3489 and the
/// upstream Sofia API.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum NatType {
    /// NAT type has not been determined.
    #[default]
    Unknown,
    /// No NAT between client and server.
    OpenInternet,
    /// UDP traffic is blocked or the server is unreachable.
    UdpBlocked,
    /// No NAT, but address-and-port-dependent filtering is present.
    SymmetricUdpFirewall,
    /// Endpoint-independent mapping and filtering (RFC 3489 full-cone NAT).
    FullCone,
    /// Endpoint-independent mapping with address-dependent filtering.
    RestrictedCone,
    /// Endpoint-independent mapping with address-and-port-dependent filtering.
    PortRestrictedCone,
    /// Endpoint-independent filtering with endpoint-dependent mapping.
    EndpointIndependentFilteringAddressDependentMapping,
    /// Address-dependent filtering with endpoint-dependent mapping.
    AddressDependentFilteringAddressDependentMapping,
    /// Address-and-port-dependent filtering with endpoint-dependent mapping
    /// (RFC 3489 symmetric NAT).
    Symmetric,
}

impl NatType {
    /// Human-readable description matching upstream `stun_nattype_str()`.
    pub const fn description(self) -> &'static str {
        match self {
            Self::Unknown => "NAT type undetermined",
            Self::OpenInternet => "Open Internet",
            Self::UdpBlocked => "UDP traffic is blocked or server unreachable",
            Self::SymmetricUdpFirewall => "Symmetric UDP Firewall",
            Self::FullCone => "Full-Cone NAT (endpoint independent filtering and mapping)",
            Self::RestrictedCone => "Restricted Cone NAT (endpoint independent mapping)",
            Self::PortRestrictedCone => "Port Restricted Cone NAT (endpoint independent mapping)",
            Self::EndpointIndependentFilteringAddressDependentMapping => {
                "Endpoint independent filtering, endpoint dependent mapping"
            }
            Self::AddressDependentFilteringAddressDependentMapping => {
                "Address dependent filtering, endpoint dependent mapping"
            }
            Self::Symmetric => {
                "Symmetric NAT (address and port dependent filtering, endpoint dependent mapping)"
            }
        }
    }
}

/// Result of a STUN binding, NAT-type, or lifetime discovery.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StunDiscovery {
    /// Client address as observed by the STUN server. XOR-MAPPED-ADDRESS is
    /// preferred over MAPPED-ADDRESS when both are present.
    pub mapped_address: Option<SocketAddr>,
    /// SOURCE-ADDRESS reported by the server, when present.
    pub source_address: Option<SocketAddr>,
    /// CHANGED-ADDRESS reported by the server, when present.
    pub changed_address: Option<SocketAddr>,
    /// NAT-type result. This is [`NatType::Unknown`] for a plain binding.
    pub nat_type: NatType,
    /// Measured binding lifetime when lifetime discovery completed.
    pub lifetime: Option<Duration>,
}

impl StunDiscovery {
    fn from_response(response: &StunMessage) -> Self {
        let mut xor_mapped = None;
        let mut mapped = None;
        let mut source = None;
        let mut changed = None;

        for attribute in &response.attributes {
            match attribute {
                StunAttribute::XorMappedAddress(address) => xor_mapped = Some(*address),
                StunAttribute::MappedAddress(address) => mapped = Some(*address),
                StunAttribute::SourceAddress(address) => source = Some(*address),
                StunAttribute::ChangedAddress(address) => changed = Some(*address),
                _ => {}
            }
        }

        Self {
            mapped_address: xor_mapped.or(mapped),
            source_address: source,
            changed_address: changed,
            nat_type: NatType::Unknown,
            lifetime: None,
        }
    }

    /// Returns true when a mapped address was learned.
    pub fn has_mapped_address(&self) -> bool {
        self.mapped_address.is_some()
    }
}

/// Parameters controlling RFC 3489 binding-lifetime probing.
///
/// Lifetime discovery inherently waits for real time to pass. The defaults
/// mirror the upstream numeric constants interpreted as milliseconds: an
/// initial 3.5 second estimate, an 18 second upper bound, and a 500 ms
/// confidence interval. Tests and embedded callers can shrink them explicitly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifetimeOptions {
    /// Initial lifetime guess.
    pub initial_estimate: Duration,
    /// Maximum lifetime to probe.
    pub maximum: Duration,
    /// Stop when the upper and lower bounds are this close.
    pub confidence: Duration,
    /// Time to wait for the indirect probe response after waking.
    pub response_timeout: Duration,
}

impl Default for LifetimeOptions {
    fn default() -> Self {
        Self {
            initial_estimate: Duration::from_millis(3500),
            maximum: Duration::from_millis(18_000),
            confidence: Duration::from_millis(500),
            response_timeout: Duration::from_millis(500),
        }
    }
}

impl LifetimeOptions {
    fn validate(self) -> Result<Self> {
        if self.initial_estimate.is_zero()
            || self.maximum.is_zero()
            || self.confidence.is_zero()
            || self.response_timeout.is_zero()
        {
            return Err(StunError::InvalidOperation(
                "lifetime durations must be nonzero".to_owned(),
            ));
        }
        if self.initial_estimate > self.maximum {
            return Err(StunError::InvalidOperation(
                "initial lifetime estimate exceeds the maximum".to_owned(),
            ));
        }
        Ok(self)
    }
}

/// Options accepted by the detailed binding-request API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BindingRequestOptions {
    /// Optional RFC 3489 CHANGE-REQUEST value.
    pub change_request: Option<ChangeRequest>,
    /// Optional RFC 3489 RESPONSE-ADDRESS value.
    pub response_address: Option<SocketAddr>,
}

#[derive(Debug)]
struct StunClientInner {
    socket: UdpSocket,
    config: StunClientConfig,
    credentials: StdMutex<Option<StunCredentials>>,
    transaction_lock: tokio::sync::Mutex<()>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LifetimeProbeReceiver {
    Original,
    Probe,
}

fn source_probe_bind_address(destination: SocketAddr) -> SocketAddr {
    let destination = canonicalize_sockaddr(destination);
    let ip = match destination.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    SocketAddr::new(ip, 0)
}

/// Cloneable asynchronous STUN client over a UDP socket.
#[derive(Clone, Debug)]
pub struct StunClient {
    inner: Arc<StunClientInner>,
}

impl StunClient {
    /// Binds a UDP socket and creates a client with default configuration.
    pub async fn bind(local_address: SocketAddr) -> Result<Self> {
        Self::bind_with_config(local_address, StunClientConfig::default()).await
    }

    /// Binds a UDP socket and creates a client with explicit configuration.
    pub async fn bind_with_config(
        local_address: SocketAddr,
        config: StunClientConfig,
    ) -> Result<Self> {
        let socket = UdpSocket::bind(local_address)
            .await
            .map_err(|error| StunError::network("binding UDP socket", error))?;
        Ok(Self::from_socket(socket, config))
    }

    /// Creates a client from an already bound Tokio UDP socket.
    pub fn from_socket(socket: UdpSocket, mut config: StunClientConfig) -> Self {
        config.retransmission = config.retransmission.sanitized();
        Self {
            inner: Arc::new(StunClientInner {
                socket,
                config,
                credentials: StdMutex::new(None),
                transaction_lock: tokio::sync::Mutex::new(()),
            }),
        }
    }

    /// Returns the local socket address.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.inner
            .socket
            .local_addr()
            .map_err(|error| StunError::network("reading local socket address", error))
    }

    async fn source_addr_towards(&self, destination: SocketAddr) -> Result<Option<SocketAddr>> {
        let local = canonicalize_sockaddr(self.local_addr()?);
        if !local.ip().is_unspecified() {
            return Ok(Some(local));
        }

        let destination = canonicalize_sockaddr(destination);
        let probe = match UdpSocket::bind(source_probe_bind_address(destination)).await {
            Ok(probe) => probe,
            Err(error) => {
                trace!(%error, "could not bind UDP source-address probe socket");
                return Ok(None);
            }
        };
        if let Err(error) = probe.connect(destination).await {
            trace!(%error, %destination, "could not infer UDP source address");
            return Ok(None);
        }
        let inferred = match probe.local_addr() {
            Ok(inferred) => inferred,
            Err(error) => {
                trace!(%error, "could not read inferred UDP source address");
                return Ok(None);
            }
        };
        Ok(Some(SocketAddr::new(inferred.ip(), local.port())))
    }

    /// Returns the immutable configuration.
    pub fn config(&self) -> &StunClientConfig {
        &self.inner.config
    }

    /// Installs credentials for subsequent requests.
    pub fn set_credentials(&self, credentials: StunCredentials) {
        *self.credentials_lock() = Some(credentials);
    }

    /// Removes credentials for subsequent requests.
    pub fn clear_credentials(&self) {
        *self.credentials_lock() = None;
    }

    fn credentials_lock(&self) -> std::sync::MutexGuard<'_, Option<StunCredentials>> {
        self.inner
            .credentials
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn credentials(&self) -> Option<StunCredentials> {
        self.credentials_lock().clone()
    }

    fn signing_credentials(&self) -> Option<StunCredentials> {
        self.credentials()
            .filter(StunCredentials::ready_to_authenticate)
    }

    fn encode_outgoing(&self, message: &StunMessage) -> Result<Bytes> {
        if let Some(credentials) = self.signing_credentials() {
            message.encode_authenticated(&credentials.password, self.inner.config.fingerprint)
        } else if self.inner.config.fingerprint {
            message.encode_with_fingerprint()
        } else {
            message.encode()
        }
    }

    fn make_binding_request_with_format(
        &self,
        options: BindingRequestOptions,
        wire_format: StunWireFormat,
    ) -> StunMessage {
        let mut request = match wire_format {
            StunWireFormat::Rfc5389 => StunMessage::new(StunMessageType::BindingRequest),
            StunWireFormat::Rfc3489 => StunMessage::new_legacy(StunMessageType::BindingRequest),
        };
        if let Some(credentials) = self.signing_credentials() {
            request.push_attribute(StunAttribute::Username(credentials.username));
            if let Some(realm) = credentials.realm {
                request.push_attribute(StunAttribute::Realm(realm));
            }
            if let Some(nonce) = credentials.nonce {
                request.push_attribute(StunAttribute::Nonce(nonce));
            }
        }
        if let Some(change_request) = options.change_request {
            if !change_request.is_empty() {
                request.push_attribute(StunAttribute::ChangeRequest(change_request));
            }
        }
        if let Some(response_address) = options.response_address {
            request.push_attribute(StunAttribute::ResponseAddress(response_address));
        }
        request
    }

    async fn receive_matching(
        socket: &UdpSocket,
        transaction_id: &StunTransactionId,
        timeout: Duration,
    ) -> Result<Option<(StunMessage, Bytes, SocketAddr)>> {
        let deadline = Instant::now() + timeout;
        let mut buffer = vec![0_u8; 65535];

        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            let received = match time::timeout(remaining, socket.recv_from(&mut buffer)).await {
                Ok(Ok(received)) => received,
                Ok(Err(error)) => return Err(StunError::network("receiving STUN response", error)),
                Err(_) => return Ok(None),
            };
            let (len, peer) = received;
            let packet = &buffer[..len];
            if !is_stun_message(packet) {
                trace!(%peer, "ignoring non-STUN datagram while waiting for response");
                continue;
            }
            let message = match StunMessage::decode(packet) {
                Ok(message) => message,
                Err(error) => {
                    trace!(%peer, %error, "ignoring malformed STUN datagram");
                    continue;
                }
            };
            if &message.transaction_id != transaction_id {
                trace!(%peer, "ignoring STUN datagram with unmatched transaction ID");
                continue;
            }
            return Ok(Some((message, Bytes::copy_from_slice(packet), peer)));
        }
    }

    fn integrity_protected_response(message: &StunMessage) -> StunMessage {
        let Some(integrity_index) = message
            .attributes
            .iter()
            .position(|attribute| matches!(attribute, StunAttribute::MessageIntegrity(_)))
        else {
            return message.clone();
        };
        let mut protected = message.clone();
        protected.attributes.truncate(integrity_index);
        protected
    }

    fn validate_incoming(
        packet: &Bytes,
        message: &StunMessage,
        credentials: Option<&StunCredentials>,
    ) -> Result<()> {
        if message.attributes.iter().any(|attribute| {
            matches!(
                attribute,
                StunAttribute::Fingerprint(_) | StunAttribute::DraftFingerprint(_)
            )
        }) {
            verify_fingerprint(packet)?;
        }
        if let Some(credentials) = credentials {
            verify_message_integrity(packet, &credentials.password)?;
        }
        Ok(())
    }

    async fn exchange_unlocked(
        &self,
        server: SocketAddr,
        request: &StunMessage,
        retransmission: RetransmissionConfig,
    ) -> Result<(StunMessage, SocketAddr)> {
        let encoded = self.encode_outgoing(request)?;
        let destination = destination_for_socket(self.local_addr()?, server);
        let attempts = retransmission.max_retries + 1;
        let mut timeout = retransmission.initial_timeout;

        for attempt in 1..=attempts {
            trace!(%server, attempt, "sending STUN request");
            self.inner
                .socket
                .send_to(&encoded, destination)
                .await
                .map_err(|error| StunError::network("sending STUN request", error))?;

            if let Some((response, packet, peer)) =
                Self::receive_matching(&self.inner.socket, &request.transaction_id, timeout).await?
            {
                let credentials = self.signing_credentials();
                Self::validate_incoming(&packet, &response, credentials.as_ref())?;
                debug!(%server, %peer, attempt, "received matching STUN response");
                return Ok((Self::integrity_protected_response(&response), peer));
            }

            timeout = timeout.saturating_mul(2).min(retransmission.max_timeout);
        }

        Err(StunError::Timeout { attempts })
    }

    fn error_response_error(response: &StunMessage) -> Option<StunError> {
        if response.message_type != StunMessageType::BindingErrorResponse {
            return None;
        }
        let error = response
            .error_code()
            .cloned()
            .unwrap_or_else(|| StunErrorCode::new(600, "Global Failure"));
        Some(StunError::ErrorResponse {
            code: error.code,
            reason: error.reason,
        })
    }

    fn apply_authentication_challenge(&self, response: &StunMessage) -> Result<bool> {
        if response.message_type != StunMessageType::BindingErrorResponse {
            return Ok(false);
        }
        let Some(error) = response.error_code() else {
            return Ok(false);
        };
        if error.code != 401 && error.code != 438 {
            return Ok(false);
        }
        let Some(mut credentials) = self.credentials() else {
            return Ok(false);
        };
        let Some(expected_realm) = credentials.realm.clone() else {
            return Ok(false);
        };

        let mut realm = None;
        let mut nonce = None;
        for attribute in &response.attributes {
            match attribute {
                StunAttribute::Realm(value) => realm = Some(value.as_str()),
                StunAttribute::Nonce(value) => nonce = Some(value.clone()),
                _ => {}
            }
        }
        let (Some(realm), Some(nonce)) = (realm, nonce) else {
            return Err(StunError::InvalidOperation(
                "STUN authentication challenge is missing REALM or NONCE".to_owned(),
            ));
        };
        if realm != expected_realm {
            return Err(StunError::InvalidOperation(
                "STUN authentication challenge used an unexpected realm".to_owned(),
            ));
        }
        if credentials.nonce.as_ref() == Some(&nonce) {
            return Ok(false);
        }

        credentials.nonce = Some(nonce);
        self.set_credentials(credentials);
        Ok(true)
    }

    async fn binding_unlocked_with_format_and_retransmission(
        &self,
        server: SocketAddr,
        options: BindingRequestOptions,
        wire_format: StunWireFormat,
        retransmission: RetransmissionConfig,
    ) -> Result<(StunDiscovery, SocketAddr)> {
        let mut challenge_retries = 0;
        loop {
            let request = self.make_binding_request_with_format(options, wire_format);
            let (response, peer) = self
                .exchange_unlocked(server, &request, retransmission)
                .await?;
            if wire_format == StunWireFormat::Rfc5389
                && challenge_retries < 2
                && self.apply_authentication_challenge(&response)?
            {
                challenge_retries += 1;
                continue;
            }
            if let Some(error) = Self::error_response_error(&response) {
                return Err(error);
            }
            if response.message_type != StunMessageType::BindingResponse {
                return Err(StunError::InvalidOperation(format!(
                    "unexpected response type to Binding Request: {}",
                    response.message_type
                )));
            }
            let discovery = StunDiscovery::from_response(&response);
            if discovery.mapped_address.is_none() {
                return Err(StunError::InvalidOperation(
                    "binding response did not contain a mapped address".to_owned(),
                ));
            }
            return Ok((discovery, peer));
        }
    }

    async fn binding_unlocked_with_format(
        &self,
        server: SocketAddr,
        options: BindingRequestOptions,
        wire_format: StunWireFormat,
    ) -> Result<StunDiscovery> {
        self.binding_unlocked_with_format_and_retransmission(
            server,
            options,
            wire_format,
            self.inner.config.retransmission,
        )
        .await
        .map(|(discovery, _peer)| discovery)
    }

    async fn binding_unlocked(
        &self,
        server: SocketAddr,
        options: BindingRequestOptions,
    ) -> Result<StunDiscovery> {
        self.binding_unlocked_with_format(server, options, self.inner.config.wire_format)
            .await
    }

    /// Performs a plain Binding Request/Response transaction with RFC-style
    /// retransmission.
    pub async fn binding_request(&self, server: SocketAddr) -> Result<StunDiscovery> {
        self.binding_request_with_options(server, BindingRequestOptions::default())
            .await
    }

    /// Performs a Binding Request with explicit CHANGE-REQUEST and
    /// RESPONSE-ADDRESS options.
    pub async fn binding_request_with_options(
        &self,
        server: SocketAddr,
        options: BindingRequestOptions,
    ) -> Result<StunDiscovery> {
        let _guard = self.inner.transaction_lock.lock().await;
        self.binding_unlocked(server, options).await
    }

    /// Sends an RFC 5389 Binding Indication. No response is expected.
    pub async fn send_binding_indication(&self, server: SocketAddr) -> Result<()> {
        let mut indication = StunMessage::new(StunMessageType::BindingIndication);
        if let Some(credentials) = self.signing_credentials() {
            indication.push_attribute(StunAttribute::Username(credentials.username));
            if let Some(realm) = credentials.realm {
                indication.push_attribute(StunAttribute::Realm(realm));
            }
            if let Some(nonce) = credentials.nonce {
                indication.push_attribute(StunAttribute::Nonce(nonce));
            }
        }
        let encoded = self.encode_outgoing(&indication)?;
        let destination = destination_for_socket(self.local_addr()?, server);
        self.inner
            .socket
            .send_to(&encoded, destination)
            .await
            .map_err(|error| StunError::network("sending STUN binding indication", error))?;
        Ok(())
    }

    async fn nat_probe(
        &self,
        server: SocketAddr,
        options: BindingRequestOptions,
    ) -> Result<Option<(StunDiscovery, SocketAddr)>> {
        let mut one_shot = self.inner.config.retransmission;
        one_shot.max_retries = 0;
        match self
            .binding_unlocked_with_format_and_retransmission(
                server,
                options,
                StunWireFormat::Rfc3489,
                one_shot,
            )
            .await
        {
            Ok((discovery, peer)) => Ok(Some((discovery, peer))),
            Err(StunError::Timeout { .. }) | Err(StunError::ErrorResponse { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Performs the RFC 3489 NAT-type discovery sequence as a best-effort
    /// sequential probe. CHANGE-REQUEST was removed by RFC 5389, so these
    /// probes intentionally use legacy RFC 3489 transaction IDs even when the
    /// client is otherwise configured for RFC 5389 binding requests.
    ///
    /// `alternate_server` is used for the mapping-consistency test when the
    /// first response does not carry CHANGED-ADDRESS. NAT behavior can be
    /// nondeterministic; as in upstream, the result is a hint rather than a
    /// guarantee about future packets.
    pub async fn discover_nat_type(
        &self,
        primary_server: SocketAddr,
        alternate_server: Option<SocketAddr>,
    ) -> Result<StunDiscovery> {
        let _guard = self.inner.transaction_lock.lock().await;

        let mut first = match self
            .nat_probe(primary_server, BindingRequestOptions::default())
            .await?
        {
            Some((discovery, _peer)) => discovery,
            None => {
                return Ok(StunDiscovery {
                    nat_type: NatType::UdpBlocked,
                    ..StunDiscovery::default()
                })
            }
        };

        let change_both = BindingRequestOptions {
            change_request: Some(ChangeRequest::new(true, true)),
            response_address: None,
        };
        let second = self
            .nat_probe(primary_server, change_both)
            .await?
            .is_some_and(|(_discovery, peer)| {
                change_request_honored(
                    change_both.change_request.unwrap_or_default(),
                    primary_server,
                    peer,
                )
            });

        let Some(local_source) = self.source_addr_towards(primary_server).await? else {
            first.nat_type = NatType::Unknown;
            return Ok(first);
        };
        if first.mapped_address.map(canonicalize_sockaddr) == Some(local_source) {
            first.nat_type = if second {
                NatType::OpenInternet
            } else {
                NatType::SymmetricUdpFirewall
            };
            return Ok(first);
        }

        let change_port = BindingRequestOptions {
            change_request: Some(ChangeRequest::new(false, true)),
            response_address: None,
        };
        let third = self
            .nat_probe(primary_server, change_port)
            .await?
            .is_some_and(|(_discovery, peer)| {
                change_request_honored(
                    change_port.change_request.unwrap_or_default(),
                    primary_server,
                    peer,
                )
            });

        let consistency_server = first.changed_address.or(alternate_server);
        let mapping_consistent = if let Some(consistency_server) = consistency_server {
            self.nat_probe(consistency_server, BindingRequestOptions::default())
                .await?
                .map(|(fourth, _peer)| {
                    fourth.mapped_address.map(canonicalize_sockaddr)
                        == first.mapped_address.map(canonicalize_sockaddr)
                })
        } else {
            None
        };
        let Some(same_mapping) = mapping_consistent else {
            first.nat_type = NatType::Unknown;
            return Ok(first);
        };

        first.nat_type = if second {
            if same_mapping {
                NatType::FullCone
            } else {
                NatType::EndpointIndependentFilteringAddressDependentMapping
            }
        } else if third {
            if same_mapping {
                NatType::RestrictedCone
            } else {
                NatType::AddressDependentFilteringAddressDependentMapping
            }
        } else if same_mapping {
            NatType::PortRestrictedCone
        } else {
            NatType::Symmetric
        };

        Ok(first)
    }

    /// Measures NAT binding lifetime using the indirect-response technique of
    /// RFC 3489. RESPONSE-ADDRESS was removed by RFC 5389, so these probes
    /// intentionally use legacy RFC 3489 transaction IDs. This method waits for
    /// wall-clock time and can therefore run for many seconds with default options.
    pub async fn discover_lifetime(&self, server: SocketAddr) -> Result<StunDiscovery> {
        self.discover_lifetime_with_options(server, LifetimeOptions::default())
            .await
    }

    /// Measures NAT binding lifetime with explicit timing parameters.
    pub async fn discover_lifetime_with_options(
        &self,
        server: SocketAddr,
        options: LifetimeOptions,
    ) -> Result<StunDiscovery> {
        let options = options.validate()?;
        let _guard = self.inner.transaction_lock.lock().await;

        let mut first = self
            .binding_unlocked_with_format(
                server,
                BindingRequestOptions::default(),
                StunWireFormat::Rfc3489,
            )
            .await?;
        let mapped_address = first.mapped_address.ok_or_else(|| {
            StunError::InvalidOperation(
                "binding response did not contain a mapped address".to_owned(),
            )
        })?;

        let local = self.local_addr()?;
        let bind_ip = match local.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let second_socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .map_err(|error| StunError::network("binding lifetime probe socket", error))?;
        let second_socket_addr = second_socket
            .local_addr()
            .map_err(|error| StunError::network("reading lifetime probe socket address", error))?;
        let probe_server = destination_for_socket(second_socket_addr, server);

        let mut lower = Duration::ZERO;
        let mut upper = options.maximum;
        let mut guess = options.initial_estimate.min(options.maximum);
        let mut mapped_address = mapped_address;
        let mut refresh_mapping = false;

        loop {
            if refresh_mapping {
                let refreshed = self
                    .binding_unlocked_with_format(
                        server,
                        BindingRequestOptions::default(),
                        StunWireFormat::Rfc3489,
                    )
                    .await?;
                if let Some(refreshed_mapped) = refreshed.mapped_address {
                    mapped_address = refreshed_mapped;
                }
            }
            refresh_mapping = true;

            time::sleep(guess).await;

            let probe_request = self.make_binding_request_with_format(
                BindingRequestOptions {
                    change_request: None,
                    response_address: Some(mapped_address),
                },
                StunWireFormat::Rfc3489,
            );
            let encoded = self.encode_outgoing(&probe_request)?;
            second_socket
                .send_to(&encoded, probe_server)
                .await
                .map_err(|error| StunError::network("sending lifetime probe", error))?;

            let (receiver, received) = tokio::select! {
                received = Self::receive_matching(
                    &self.inner.socket,
                    &probe_request.transaction_id,
                    options.response_timeout,
                ) => (LifetimeProbeReceiver::Original, received?),
                received = Self::receive_matching(
                    &second_socket,
                    &probe_request.transaction_id,
                    options.response_timeout,
                ) => (LifetimeProbeReceiver::Probe, received?),
            };

            let mut probe_succeeded = false;
            if let Some((response, packet, _peer)) = received {
                let credentials = self.signing_credentials();
                Self::validate_incoming(&packet, &response, credentials.as_ref())?;
                let response = Self::integrity_protected_response(&response);
                if let Some(error) = Self::error_response_error(&response) {
                    return Err(error);
                }
                probe_succeeded = receiver == LifetimeProbeReceiver::Original
                    && response.message_type == StunMessageType::BindingResponse;
            }

            if probe_succeeded {
                lower = guess;
            } else {
                upper = guess;
            }

            if upper.saturating_sub(lower) <= options.confidence {
                break;
            }
            let midpoint = lower + (upper - lower) / 2;
            if midpoint == lower || midpoint == upper {
                break;
            }
            guess = midpoint;
        }

        first.lifetime = Some(lower);
        Ok(first)
    }

    /// Starts periodic RFC 5389 Binding Indications. The returned guard stops
    /// the task when dropped or when [`StunKeepalive::stop`] is called.
    pub fn start_keepalive(&self, server: SocketAddr, interval: Duration) -> StunKeepalive {
        let client = self.clone();
        let interval = interval.max(Duration::from_millis(1));
        let task = tokio::spawn(async move {
            let mut ticker = time::interval(interval);
            ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if let Err(error) = client.send_binding_indication(server).await {
                    warn!(%server, %error, "STUN keepalive indication failed");
                    break;
                }
            }
        });
        StunKeepalive::new(task)
    }

    /// Starts periodic Binding Requests, mirroring upstream `stun_keepalive`.
    /// The task stops after the first failed transaction, just as upstream
    /// destroys a timed-out keepalive dispatcher.
    pub fn start_binding_keepalive(&self, server: SocketAddr, interval: Duration) -> StunKeepalive {
        let client = self.clone();
        let interval = interval.max(Duration::from_millis(1));
        let task = tokio::spawn(async move {
            let mut ticker = time::interval(interval);
            ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                match client.binding_request(server).await {
                    Ok(discovery) => {
                        trace!(%server, mapped = ?discovery.mapped_address, "STUN binding keepalive succeeded");
                    }
                    Err(error) => {
                        warn!(%server, %error, "STUN binding keepalive failed");
                        break;
                    }
                }
            }
        });
        StunKeepalive::new(task)
    }
}

fn change_request_honored(
    change_request: ChangeRequest,
    primary_server: SocketAddr,
    peer: SocketAddr,
) -> bool {
    let primary_server = canonicalize_sockaddr(primary_server);
    let peer = canonicalize_sockaddr(peer);
    (peer.ip() != primary_server.ip()) == change_request.change_ip()
        && (peer.port() != primary_server.port()) == change_request.change_port()
}

/// Guard for a spawned STUN keepalive task.
#[derive(Debug)]
pub struct StunKeepalive {
    task: Option<JoinHandle<()>>,
}

impl StunKeepalive {
    fn new(task: JoinHandle<()>) -> Self {
        Self { task: Some(task) }
    }

    /// Returns true when the background task has finished.
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_some_and(|task| task.is_finished())
    }

    /// Stops the keepalive task.
    pub fn stop(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }

    /// Detaches the task so it continues after this guard is dropped.
    pub fn detach(mut self) {
        drop(self.task.take());
    }
}

impl Drop for StunKeepalive {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_probe_uses_the_canonical_destination_address_family() {
        let ipv4_mapped: SocketAddr = "[::ffff:127.0.0.1]:3478".parse().unwrap();
        assert_eq!(
            source_probe_bind_address(ipv4_mapped),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        );

        let ipv6: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
        assert_eq!(
            source_probe_bind_address(ipv6),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        );
    }
}
