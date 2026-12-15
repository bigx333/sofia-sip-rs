use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use sofia_stun::{
    long_term_key, verify_fingerprint, verify_message_integrity, BindingRequestOptions,
    ChangeRequest, LifetimeOptions, NatType, RetransmissionConfig, StunAttribute, StunClient,
    StunClientConfig, StunCredentials, StunError, StunMessage, StunMessageType, StunMiniServer,
    StunMiniServerConfig, StunWireFormat,
};
use sofia_su::net::canonicalize_sockaddr;
use tokio::net::UdpSocket;
use tokio::time;

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

fn loopback2(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), port)
}

fn loopback6(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)
}

fn any6(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
}

fn ipv4_mapped6(ip: Ipv4Addr, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), port)
}

fn loopback4_mapped6(port: u16) -> SocketAddr {
    ipv4_mapped6(Ipv4Addr::LOCALHOST, port)
}

fn ipv6_only_any_socket() -> UdpSocket {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    socket.set_only_v6(true).unwrap();
    socket.set_nonblocking(true).unwrap();
    socket.bind(&SockAddr::from(any6(0))).unwrap();
    UdpSocket::from_std(socket.into()).unwrap()
}

fn fast_config() -> StunClientConfig {
    StunClientConfig {
        retransmission: RetransmissionConfig {
            initial_timeout: Duration::from_millis(20),
            max_timeout: Duration::from_millis(40),
            max_retries: 2,
        },
        wire_format: StunWireFormat::Rfc5389,
        fingerprint: true,
    }
}

async fn client_and_server(
    client_config: StunClientConfig,
    server_config: StunMiniServerConfig,
) -> (StunClient, StunMiniServer) {
    let server = StunMiniServer::bind_with_config(loopback(0), server_config)
        .await
        .unwrap();
    let client = StunClient::bind_with_config(loopback(0), client_config)
        .await
        .unwrap();
    (client, server)
}

#[tokio::test]
async fn modern_binding_request_round_trips_over_loopback() {
    let (client, server) = client_and_server(
        fast_config(),
        StunMiniServerConfig {
            software: Some("sofia-stun-test".to_owned()),
            ..StunMiniServerConfig::default()
        },
    )
    .await;
    let server_address = server.local_addr().unwrap();
    let client_address = client.local_addr().unwrap();

    let discovery = client.binding_request(server_address).await.unwrap();

    assert_eq!(discovery.mapped_address, Some(client_address));
    assert_eq!(discovery.source_address, None);
    assert_eq!(discovery.changed_address, None);
    assert_eq!(server.requests_received(), 1);
    assert_eq!(server.responses_sent(), 1);
}

#[tokio::test]
async fn legacy_rfc3489_binding_request_round_trips_over_loopback() {
    let mut config = fast_config();
    config.wire_format = StunWireFormat::Rfc3489;
    config.fingerprint = false;
    let (client, server) = client_and_server(config, StunMiniServerConfig::default()).await;
    let server_address = server.local_addr().unwrap();
    let client_address = client.local_addr().unwrap();

    let discovery = client.binding_request(server_address).await.unwrap();

    assert_eq!(discovery.mapped_address, Some(client_address));
    assert_eq!(discovery.source_address, Some(server_address));
}

#[tokio::test]
async fn dual_stack_client_reaches_a_native_ipv4_server() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let server_address = server.local_addr().unwrap();
    let client = StunClient::bind_with_config(any6(0), fast_config())
        .await
        .unwrap();

    let discovery = client.binding_request(server_address).await.unwrap();
    let mapped_address = discovery.mapped_address.unwrap();

    assert_eq!(mapped_address.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(mapped_address.port(), client.local_addr().unwrap().port());
}

#[tokio::test]
async fn ipv4_client_reaches_an_ipv4_mapped_server_address() {
    let server = StunMiniServer::bind(loopback4_mapped6(0)).await.unwrap();
    let server_address = server.local_addr().unwrap();
    let client = StunClient::bind_with_config(loopback(0), fast_config())
        .await
        .unwrap();
    let client_address = client.local_addr().unwrap();

    let discovery = client.binding_request(server_address).await.unwrap();

    assert_eq!(
        discovery.mapped_address.map(canonicalize_sockaddr),
        Some(canonicalize_sockaddr(client_address))
    );
}

#[tokio::test]
async fn authenticated_binding_request_and_response_round_trip() {
    const USERNAME: &[u8] = b"test-user";
    const PASSWORD: &[u8] = b"long-term-secret";
    const REALM: &str = "example.org";
    const NONCE: &[u8] = b"server-nonce";

    let socket = UdpSocket::bind(loopback(0)).await.unwrap();
    let server_address = socket.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 2048];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let packet = &buffer[..len];
        verify_fingerprint(packet).unwrap();
        let request = StunMessage::decode(packet).unwrap();
        assert_eq!(request.message_type, StunMessageType::BindingRequest);
        assert!(!request.attributes.iter().any(|attribute| matches!(
            attribute,
            StunAttribute::Username(_) | StunAttribute::MessageIntegrity(_)
        )));

        let challenge = StunMessage::with_transaction_id(
            StunMessageType::BindingErrorResponse,
            request.transaction_id,
        )
        .with_attribute(StunAttribute::ErrorCode(sofia_stun::StunErrorCode::new(
            401,
            "Unauthorized",
        )))
        .with_attribute(StunAttribute::Realm("example.org".to_owned()))
        .with_attribute(StunAttribute::Nonce(Bytes::from_static(NONCE)))
        .encode_with_fingerprint()
        .unwrap();
        socket.send_to(&challenge, peer).await.unwrap();

        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let packet = &buffer[..len];
        verify_fingerprint(packet).unwrap();
        verify_message_integrity(packet, &long_term_key(USERNAME, REALM.as_bytes(), PASSWORD))
            .unwrap();
        let request = StunMessage::decode(packet).unwrap();
        assert_eq!(request.message_type, StunMessageType::BindingRequest);
        assert!(request
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, StunAttribute::Username(username) if username.as_ref() == USERNAME)));
        assert!(request.attributes.iter().any(
            |attribute| matches!(attribute, StunAttribute::Realm(realm) if realm == "example.org")
        ));
        assert!(request.attributes.iter().any(
            |attribute| matches!(attribute, StunAttribute::Nonce(nonce) if nonce.as_ref() == NONCE)
        ));

        let stale_nonce = StunMessage::with_transaction_id(
            StunMessageType::BindingErrorResponse,
            request.transaction_id,
        )
        .with_attribute(StunAttribute::ErrorCode(sofia_stun::StunErrorCode::new(
            438,
            "Stale Nonce",
        )))
        .with_attribute(StunAttribute::Realm(REALM.to_owned()))
        .with_attribute(StunAttribute::Nonce(Bytes::from_static(b"fresh-nonce")))
        .encode_authenticated(&long_term_key(USERNAME, REALM.as_bytes(), PASSWORD), true)
        .unwrap();
        socket.send_to(&stale_nonce, peer).await.unwrap();

        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let packet = &buffer[..len];
        verify_fingerprint(packet).unwrap();
        verify_message_integrity(packet, &long_term_key(USERNAME, REALM.as_bytes(), PASSWORD))
            .unwrap();
        let request = StunMessage::decode(packet).unwrap();
        assert!(request
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, StunAttribute::Nonce(nonce) if nonce.as_ref() == b"fresh-nonce")));

        let response = StunMessage::with_transaction_id(
            StunMessageType::BindingResponse,
            request.transaction_id,
        )
        .with_attribute(StunAttribute::MappedAddress(peer))
        .with_attribute(StunAttribute::XorMappedAddress(peer))
        .encode_authenticated(&long_term_key(USERNAME, REALM.as_bytes(), PASSWORD), true)
        .unwrap();
        socket.send_to(&response, peer).await.unwrap();
    });

    let client = StunClient::bind_with_config(loopback(0), fast_config())
        .await
        .unwrap();
    client.set_credentials(StunCredentials::long_term(USERNAME, REALM, PASSWORD));

    let discovery = client.binding_request(server_address).await.unwrap();

    assert_eq!(discovery.mapped_address, Some(client.local_addr().unwrap()));
    server_task.await.unwrap();
}

#[tokio::test]
async fn client_ignores_unauthenticated_attributes_after_message_integrity() {
    const USERNAME: &[u8] = b"test-user";
    const PASSWORD: &[u8] = b"secret";

    let socket = UdpSocket::bind(loopback(0)).await.unwrap();
    let server_address = socket.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 2048];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let request_packet = &buffer[..len];
        verify_message_integrity(request_packet, PASSWORD).unwrap();
        let request = StunMessage::decode(request_packet).unwrap();

        let correct_address = peer;
        let attacker_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)), 9999);
        let response = StunMessage::with_transaction_id(
            StunMessageType::BindingResponse,
            request.transaction_id,
        )
        .with_attribute(StunAttribute::MappedAddress(correct_address))
        .encode_authenticated(PASSWORD, false)
        .unwrap();
        let mut packet = response.to_vec();
        let body_len = u16::from_be_bytes([packet[2], packet[3]]) + 12;
        packet[2..4].copy_from_slice(&body_len.to_be_bytes());
        packet.extend_from_slice(&0x0001_u16.to_be_bytes());
        packet.extend_from_slice(&8_u16.to_be_bytes());
        packet.push(0);
        packet.push(1);
        packet.extend_from_slice(&attacker_address.port().to_be_bytes());
        if let IpAddr::V4(address) = attacker_address.ip() {
            packet.extend_from_slice(&address.octets());
        }
        verify_message_integrity(&packet, PASSWORD).unwrap();
        socket.send_to(&packet, peer).await.unwrap();
    });

    let client = StunClient::bind_with_config(loopback(0), fast_config())
        .await
        .unwrap();
    client.set_credentials(StunCredentials::new(
        Bytes::from_static(USERNAME),
        Bytes::from_static(PASSWORD),
    ));

    let discovery = client.binding_request(server_address).await.unwrap();

    assert_eq!(discovery.mapped_address, Some(client.local_addr().unwrap()));
    server_task.await.unwrap();
}

#[tokio::test]
async fn client_retransmits_until_the_mini_server_answers() {
    let (client, server) = client_and_server(
        fast_config(),
        StunMiniServerConfig {
            initial_dropped_requests: 1,
            ..StunMiniServerConfig::default()
        },
    )
    .await;

    let discovery = client
        .binding_request(server.local_addr().unwrap())
        .await
        .unwrap();

    assert_eq!(discovery.mapped_address, Some(client.local_addr().unwrap()));
    assert_eq!(server.requests_received(), 2);
    assert_eq!(server.responses_sent(), 1);
}

#[tokio::test]
async fn client_reports_timeout_after_configured_retransmissions() {
    let mut config = fast_config();
    config.retransmission = RetransmissionConfig {
        initial_timeout: Duration::from_millis(10),
        max_timeout: Duration::from_millis(10),
        max_retries: 1,
    };
    let (client, server) = client_and_server(
        config,
        StunMiniServerConfig {
            initial_dropped_requests: 99,
            ..StunMiniServerConfig::default()
        },
    )
    .await;

    let error = client
        .binding_request(server.local_addr().unwrap())
        .await
        .unwrap_err();

    assert!(matches!(error, StunError::Timeout { attempts: 2 }));
    time::sleep(Duration::from_millis(20)).await;
    assert_eq!(server.requests_received(), 2);
    assert_eq!(server.responses_sent(), 0);
}

#[tokio::test]
async fn mini_server_rejects_response_address_like_upstream_by_default() {
    let (client, server) = client_and_server(fast_config(), StunMiniServerConfig::default()).await;
    let client_address = client.local_addr().unwrap();

    let error = client
        .binding_request_with_options(
            server.local_addr().unwrap(),
            BindingRequestOptions {
                change_request: None,
                response_address: Some(client_address),
            },
        )
        .await
        .unwrap_err();

    assert!(matches!(error, StunError::ErrorResponse { code: 600, .. }));
}

#[tokio::test]
async fn mini_server_reports_unknown_comprehension_required_attributes() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();
    let request = StunMessage::binding_request().with_attribute(StunAttribute::Unknown {
        attribute_type: 0x7777,
        value: Bytes::from_static(b"test"),
    });
    socket
        .send_to(&request.encode().unwrap(), server.local_addr().unwrap())
        .await
        .unwrap();

    let mut buffer = [0_u8; 2048];
    let (len, _peer) = socket.recv_from(&mut buffer).await.unwrap();
    let packet = &buffer[..len];
    let response = StunMessage::decode(packet).unwrap();

    assert_eq!(response.message_type, StunMessageType::BindingErrorResponse);
    assert_eq!(response.transaction_id, request.transaction_id);
    assert_eq!(response.error_code().unwrap().code, 420);
    assert!(response.attributes.iter().any(|attribute| matches!(
        attribute,
        StunAttribute::UnknownAttributes(types) if types == &[0x7777]
    )));
    verify_fingerprint(packet).unwrap();
}

#[tokio::test]
async fn mini_server_drops_requests_with_invalid_fingerprints() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();
    let mut packet = StunMessage::binding_request()
        .encode_with_fingerprint()
        .unwrap()
        .to_vec();
    let last = packet.len() - 1;
    packet[last] ^= 1;

    socket
        .send_to(&packet, server.local_addr().unwrap())
        .await
        .unwrap();
    time::sleep(Duration::from_millis(30)).await;

    assert_eq!(server.requests_received(), 0);
    assert_eq!(server.responses_sent(), 0);
}

#[tokio::test]
async fn mini_server_advertises_changed_address_when_an_alternate_socket_exists() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let alternate_socket = UdpSocket::bind(loopback2(0)).await.unwrap();
    let alternate_address = server.add_socket(alternate_socket).unwrap();
    let mut client_config = fast_config();
    client_config.wire_format = StunWireFormat::Rfc3489;
    client_config.fingerprint = false;
    let client = StunClient::bind_with_config(loopback(0), client_config)
        .await
        .unwrap();

    let discovery = client
        .binding_request(server.local_addr().unwrap())
        .await
        .unwrap();

    assert_eq!(discovery.changed_address, Some(alternate_address));
}

#[tokio::test]
async fn mini_server_omits_changed_address_without_a_both_changed_socket() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let same_ip_socket = UdpSocket::bind(loopback(0)).await.unwrap();
    server.add_socket(same_ip_socket).unwrap();
    let mut client_config = fast_config();
    client_config.wire_format = StunWireFormat::Rfc3489;
    client_config.fingerprint = false;
    let client = StunClient::bind_with_config(loopback(0), client_config)
        .await
        .unwrap();

    let discovery = client
        .binding_request(server.local_addr().unwrap())
        .await
        .unwrap();

    assert_eq!(discovery.changed_address, None);
}

#[tokio::test]
async fn mini_server_omits_cross_family_changed_addresses() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let ipv6_socket = UdpSocket::bind(loopback6(0)).await.unwrap();
    server.add_socket(ipv6_socket).unwrap();
    let mut client_config = fast_config();
    client_config.wire_format = StunWireFormat::Rfc3489;
    client_config.fingerprint = false;
    let client = StunClient::bind_with_config(loopback(0), client_config)
        .await
        .unwrap();

    let discovery = client
        .binding_request(server.local_addr().unwrap())
        .await
        .unwrap();

    assert_eq!(discovery.changed_address, None);
}

#[tokio::test]
async fn mini_server_advertises_ipv4_changed_address_on_a_dual_stack_listener() {
    let server = StunMiniServer::bind(any6(0)).await.unwrap();
    let server_v4_address = loopback(server.local_addr().unwrap().port());
    let alternate_socket = UdpSocket::bind(loopback2(0)).await.unwrap();
    let alternate_address = server.add_socket(alternate_socket).unwrap();
    let mut client_config = fast_config();
    client_config.wire_format = StunWireFormat::Rfc3489;
    client_config.fingerprint = false;
    let client = StunClient::bind_with_config(loopback(0), client_config)
        .await
        .unwrap();

    let discovery = client.binding_request(server_v4_address).await.unwrap();

    assert_eq!(discovery.changed_address, Some(alternate_address));
}

#[tokio::test]
async fn mini_server_reports_the_effective_source_on_a_dual_stack_listener() {
    let server = StunMiniServer::bind(any6(0)).await.unwrap();
    let server_port = server.local_addr().unwrap().port();
    let server_v4_address = loopback(server_port);
    let mut client_config = fast_config();
    client_config.wire_format = StunWireFormat::Rfc3489;
    client_config.fingerprint = false;
    let client = StunClient::bind_with_config(loopback(0), client_config)
        .await
        .unwrap();

    let discovery = client.binding_request(server_v4_address).await.unwrap();

    assert_eq!(discovery.source_address, Some(loopback(server_port)));
}

#[tokio::test]
async fn mini_server_omits_same_ip_changed_address_on_a_dual_stack_listener() {
    let server = StunMiniServer::bind(any6(0)).await.unwrap();
    let server_v4_address = loopback(server.local_addr().unwrap().port());
    let alternate_socket = UdpSocket::bind(loopback(0)).await.unwrap();
    server.add_socket(alternate_socket).unwrap();
    let mut client_config = fast_config();
    client_config.wire_format = StunWireFormat::Rfc3489;
    client_config.fingerprint = false;
    let client = StunClient::bind_with_config(loopback(0), client_config)
        .await
        .unwrap();

    let discovery = client.binding_request(server_v4_address).await.unwrap();

    assert_eq!(discovery.changed_address, None);
}

#[tokio::test]
async fn mini_server_replies_to_a_mapped_ipv4_peer_from_a_native_ipv4_alternate() {
    let server = StunMiniServer::bind(loopback4_mapped6(0)).await.unwrap();
    let server_v4_address = loopback(server.local_addr().unwrap().port());
    let alternate_socket = UdpSocket::bind(loopback(0)).await.unwrap();
    let alternate_address = server.add_socket(alternate_socket).unwrap();
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();

    let request = StunMessage::new_legacy(StunMessageType::BindingRequest).with_attribute(
        StunAttribute::ChangeRequest(ChangeRequest::new(false, true)),
    );
    socket
        .send_to(&request.encode().unwrap(), server_v4_address)
        .await
        .unwrap();

    let mut buffer = [0_u8; 2048];
    let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
    let response = StunMessage::decode(&buffer[..len]).unwrap();

    assert_eq!(peer, alternate_address);
    assert_eq!(response.message_type, StunMessageType::BindingResponse);
}

#[tokio::test]
async fn mini_server_skips_same_ip_alternates_for_change_both_on_dual_stack_listeners() {
    let server = StunMiniServer::bind(any6(0)).await.unwrap();
    let server_v4_address = loopback(server.local_addr().unwrap().port());
    let same_ip_socket = UdpSocket::bind(loopback(0)).await.unwrap();
    server.add_socket(same_ip_socket).unwrap();
    let both_changed_socket = UdpSocket::bind(loopback2(0)).await.unwrap();
    let both_changed_address = server.add_socket(both_changed_socket).unwrap();
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();

    let request = StunMessage::new_legacy(StunMessageType::BindingRequest)
        .with_attribute(StunAttribute::ChangeRequest(ChangeRequest::new(true, true)));
    socket
        .send_to(&request.encode().unwrap(), server_v4_address)
        .await
        .unwrap();

    let mut buffer = [0_u8; 2048];
    let (len, peer) = time::timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let response = StunMessage::decode(&buffer[..len]).unwrap();

    assert_eq!(peer, both_changed_address);
    assert_eq!(response.message_type, StunMessageType::BindingResponse);
}

#[tokio::test]
async fn mini_server_uses_a_dual_stack_wildcard_alternate_for_port_changes() {
    let server = StunMiniServer::bind(any6(0)).await.unwrap();
    let server_v4_address = loopback(server.local_addr().unwrap().port());
    let alternate_socket = UdpSocket::bind(any6(0)).await.unwrap();
    let alternate_address = server.add_socket(alternate_socket).unwrap();
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();

    let request = StunMessage::new_legacy(StunMessageType::BindingRequest).with_attribute(
        StunAttribute::ChangeRequest(ChangeRequest::new(false, true)),
    );
    socket
        .send_to(&request.encode().unwrap(), server_v4_address)
        .await
        .unwrap();

    let mut buffer = [0_u8; 2048];
    let (len, peer) = time::timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let response = StunMessage::decode(&buffer[..len]).unwrap();

    assert_eq!(peer.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(peer.port(), alternate_address.port());
    assert_eq!(response.message_type, StunMessageType::BindingResponse);
}

#[tokio::test]
async fn mini_server_rejects_ipv6_only_wildcard_alternates_for_ipv4_clients() {
    let server = StunMiniServer::bind(any6(0)).await.unwrap();
    let server_port = server.local_addr().unwrap().port();
    let server_v4_address = loopback(server_port);
    server.add_socket(ipv6_only_any_socket()).unwrap();
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();

    let request = StunMessage::new_legacy(StunMessageType::BindingRequest).with_attribute(
        StunAttribute::ChangeRequest(ChangeRequest::new(false, true)),
    );
    socket
        .send_to(&request.encode().unwrap(), server_v4_address)
        .await
        .unwrap();

    let mut buffer = [0_u8; 2048];
    let (len, peer) = time::timeout(Duration::from_secs(1), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let response = StunMessage::decode(&buffer[..len]).unwrap();

    assert_eq!(peer.port(), server_port);
    assert_eq!(response.message_type, StunMessageType::BindingResponse);
}

#[tokio::test]
async fn mini_server_does_not_use_cross_family_sockets_for_change_requests() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let server_address = server.local_addr().unwrap();
    let ipv6_socket = UdpSocket::bind(loopback6(0)).await.unwrap();
    server.add_socket(ipv6_socket).unwrap();
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();

    let request = StunMessage::new_legacy(StunMessageType::BindingRequest)
        .with_attribute(StunAttribute::ChangeRequest(ChangeRequest::new(true, true)));
    socket
        .send_to(&request.encode().unwrap(), server_address)
        .await
        .unwrap();

    let mut buffer = [0_u8; 2048];
    let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
    let response = StunMessage::decode(&buffer[..len]).unwrap();

    assert_eq!(peer, server_address);
    assert_eq!(response.message_type, StunMessageType::BindingResponse);
    assert!(response
        .attributes
        .iter()
        .any(|attribute| matches!(attribute, StunAttribute::SourceAddress(address) if *address == server_address)));
}

#[tokio::test]
async fn mini_server_honors_change_request_with_an_alternate_socket() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let alternate_socket = UdpSocket::bind(loopback2(0)).await.unwrap();
    let alternate_address = server.add_socket(alternate_socket).unwrap();
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();

    let request = StunMessage::new_legacy(StunMessageType::BindingRequest)
        .with_attribute(StunAttribute::ChangeRequest(ChangeRequest::new(true, true)));
    socket
        .send_to(
            &request.encode_with_fingerprint().unwrap(),
            server.local_addr().unwrap(),
        )
        .await
        .unwrap();

    let mut buffer = [0_u8; 2048];
    let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
    let response = StunMessage::decode(&buffer[..len]).unwrap();

    assert_eq!(peer, alternate_address);
    assert_eq!(response.message_type, StunMessageType::BindingResponse);
    assert!(response
        .attributes
        .iter()
        .any(|attribute| matches!(attribute, StunAttribute::SourceAddress(address) if *address == alternate_address)));
    assert!(response
        .attributes
        .iter()
        .any(|attribute| matches!(attribute, StunAttribute::ChangedAddress(address) if *address == alternate_address)));
}

#[tokio::test]
async fn mini_server_prefers_same_ip_alternate_for_port_only_change_request() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let different_ip_socket = UdpSocket::bind(loopback2(0)).await.unwrap();
    server.add_socket(different_ip_socket).unwrap();
    let same_ip_socket = UdpSocket::bind(loopback(0)).await.unwrap();
    let same_ip_address = server.add_socket(same_ip_socket).unwrap();
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();

    let request = StunMessage::new_legacy(StunMessageType::BindingRequest).with_attribute(
        StunAttribute::ChangeRequest(ChangeRequest::new(false, true)),
    );
    socket
        .send_to(&request.encode().unwrap(), server.local_addr().unwrap())
        .await
        .unwrap();

    let mut buffer = [0_u8; 2048];
    let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
    let response = StunMessage::decode(&buffer[..len]).unwrap();

    assert_eq!(peer, same_ip_address);
    assert!(response
        .attributes
        .iter()
        .any(|attribute| matches!(attribute, StunAttribute::SourceAddress(address) if *address == same_ip_address)));
}

#[tokio::test]
async fn nat_discovery_classifies_loopback_as_open_internet() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let alternate_socket = UdpSocket::bind(loopback2(0)).await.unwrap();
    server.add_socket(alternate_socket).unwrap();
    let client = StunClient::bind_with_config(loopback(0), fast_config())
        .await
        .unwrap();

    let discovery = client
        .discover_nat_type(server.local_addr().unwrap(), None)
        .await
        .unwrap();

    assert_eq!(discovery.nat_type, NatType::OpenInternet);
}

#[tokio::test]
async fn nat_discovery_canonicalizes_ipv4_mapped_loopback_endpoints() {
    let server = StunMiniServer::bind(any6(0)).await.unwrap();
    let server_address = loopback4_mapped6(server.local_addr().unwrap().port());
    let alternate_socket = UdpSocket::bind(ipv4_mapped6(Ipv4Addr::new(127, 0, 0, 2), 0))
        .await
        .unwrap();
    server.add_socket(alternate_socket).unwrap();
    let client = StunClient::bind_with_config(any6(0), fast_config())
        .await
        .unwrap();

    let discovery = client
        .discover_nat_type(server_address, None)
        .await
        .unwrap();

    assert_eq!(discovery.nat_type, NatType::OpenInternet);
}

#[tokio::test]
async fn nat_discovery_treats_a_wildcard_loopback_source_as_open_internet() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let alternate_socket = UdpSocket::bind(loopback2(0)).await.unwrap();
    server.add_socket(alternate_socket).unwrap();
    let wildcard = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let client = StunClient::bind_with_config(wildcard, fast_config())
        .await
        .unwrap();

    let discovery = client
        .discover_nat_type(server.local_addr().unwrap(), None)
        .await
        .unwrap();

    assert_eq!(discovery.nat_type, NatType::OpenInternet);
}

#[tokio::test]
async fn nat_discovery_rejects_change_replies_from_an_unchanged_ip() {
    let server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let alternate_socket = UdpSocket::bind(loopback(0)).await.unwrap();
    server.add_socket(alternate_socket).unwrap();
    let client = StunClient::bind_with_config(loopback(0), fast_config())
        .await
        .unwrap();

    let discovery = client
        .discover_nat_type(server.local_addr().unwrap(), None)
        .await
        .unwrap();

    assert_eq!(discovery.nat_type, NatType::SymmetricUdpFirewall);
}

#[tokio::test]
async fn nat_discovery_is_unknown_when_mapping_consistency_cannot_be_tested() {
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();
    let server_address = socket.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 2048];
        for request_index in 0..3 {
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            if request_index == 0 {
                let request = StunMessage::decode(&buffer[..len]).unwrap();
                let natted_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)), 40000);
                let response = StunMessage::with_transaction_id(
                    StunMessageType::BindingResponse,
                    request.transaction_id,
                )
                .with_attribute(StunAttribute::MappedAddress(natted_address))
                .encode()
                .unwrap();
                socket.send_to(&response, peer).await.unwrap();
            }
        }
    });
    let client = StunClient::bind_with_config(loopback(0), fast_config())
        .await
        .unwrap();

    let discovery = client
        .discover_nat_type(server_address, None)
        .await
        .unwrap();

    assert_eq!(discovery.nat_type, NatType::Unknown);
    server_task.await.unwrap();
}

#[tokio::test]
async fn lifetime_discovery_uses_response_address_probe_on_loopback() {
    let (client, server) = client_and_server(
        fast_config(),
        StunMiniServerConfig {
            honor_response_address: true,
            ..StunMiniServerConfig::default()
        },
    )
    .await;

    let discovery = client
        .discover_lifetime_with_options(
            server.local_addr().unwrap(),
            LifetimeOptions {
                initial_estimate: Duration::from_millis(30),
                maximum: Duration::from_millis(50),
                confidence: Duration::from_millis(25),
                response_timeout: Duration::from_millis(100),
            },
        )
        .await
        .unwrap();

    assert_eq!(discovery.lifetime, Some(Duration::from_millis(30)));
}

#[tokio::test]
async fn lifetime_discovery_surfaces_response_address_rejection() {
    let (client, server) = client_and_server(fast_config(), StunMiniServerConfig::default()).await;

    let error = client
        .discover_lifetime_with_options(
            server.local_addr().unwrap(),
            LifetimeOptions {
                initial_estimate: Duration::from_millis(10),
                maximum: Duration::from_millis(40),
                confidence: Duration::from_millis(10),
                response_timeout: Duration::from_millis(100),
            },
        )
        .await
        .unwrap_err();

    assert!(matches!(error, StunError::ErrorResponse { code: 600, .. }));
}

#[tokio::test]
async fn lifetime_discovery_treats_direct_probe_replies_as_expired() {
    let socket = UdpSocket::bind(loopback(0)).await.unwrap();
    let server_address = socket.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 2048];
        loop {
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let request = StunMessage::decode(&buffer[..len]).unwrap();
            let response = StunMessage::with_transaction_id(
                StunMessageType::BindingResponse,
                request.transaction_id,
            )
            .with_attribute(StunAttribute::MappedAddress(peer))
            .encode()
            .unwrap();
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    let client = StunClient::bind_with_config(loopback(0), fast_config())
        .await
        .unwrap();

    let discovery = client
        .discover_lifetime_with_options(
            server_address,
            LifetimeOptions {
                initial_estimate: Duration::from_millis(10),
                maximum: Duration::from_millis(40),
                confidence: Duration::from_millis(10),
                response_timeout: Duration::from_millis(20),
            },
        )
        .await
        .unwrap();

    assert_eq!(discovery.lifetime, Some(Duration::ZERO));
    server_task.abort();
}

#[tokio::test]
async fn lifetime_discovery_refreshes_the_original_mapping_between_probes() {
    let (client, server) = client_and_server(
        fast_config(),
        StunMiniServerConfig {
            honor_response_address: true,
            ..StunMiniServerConfig::default()
        },
    )
    .await;

    let discovery = client
        .discover_lifetime_with_options(
            server.local_addr().unwrap(),
            LifetimeOptions {
                initial_estimate: Duration::from_millis(10),
                maximum: Duration::from_millis(40),
                confidence: Duration::from_millis(10),
                response_timeout: Duration::from_millis(100),
            },
        )
        .await
        .unwrap();

    assert!(discovery.lifetime.unwrap() >= Duration::from_millis(25));
    assert_eq!(server.requests_received(), 6);
    assert_eq!(server.responses_sent(), 6);
}

#[tokio::test]
async fn binding_keepalive_repeats_successful_binding_requests() {
    let (client, server) = client_and_server(fast_config(), StunMiniServerConfig::default()).await;
    let keepalive =
        client.start_binding_keepalive(server.local_addr().unwrap(), Duration::from_millis(15));

    time::sleep(Duration::from_millis(90)).await;
    keepalive.stop();

    assert!(server.requests_received() >= 2);
    assert!(server.responses_sent() >= 2);
}

#[tokio::test]
async fn binding_indications_are_sent_without_being_counted_as_requests() {
    let (client, server) = client_and_server(fast_config(), StunMiniServerConfig::default()).await;

    client
        .send_binding_indication(server.local_addr().unwrap())
        .await
        .unwrap();
    time::sleep(Duration::from_millis(30)).await;

    assert_eq!(server.requests_received(), 0);
    assert_eq!(server.responses_sent(), 0);
}
