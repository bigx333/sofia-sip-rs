//! WebSocket transport integration tests: RFC 7118 `sip` subprotocol
//! negotiation, text/binary frame exchange, handshake rejection, and `wss`.

mod common;

use sofia_tport::{SelfSignedTlsIdentity, TportConfig, TransportProtocol, WsTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use common::{loopback, sip_invite, sip_message_with_body, sip_ok, TEST_TIMEOUT};

#[tokio::test]
async fn ws_rfc7118_sip_message_exchange() {
    let server = WsTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let client = WsTransport::connect(server.local_addr(), TportConfig::default())
        .await
        .unwrap();

    client
        .send_to_addr(server.local_addr(), sip_invite("ws-call-1"))
        .await
        .unwrap();

    let request = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("server did not receive the WebSocket INVITE")
        .expect("server event channel closed");
    assert_eq!(request.protocol, TransportProtocol::Ws);
    assert_eq!(
        request.message.header(b"call-id").unwrap().value.as_ref(),
        b"ws-call-1"
    );
    assert!(request.message.start_line.is_request());

    server
        .send_to_addr(request.remote_addr, sip_ok("ws-call-1"))
        .await
        .unwrap();

    let response = timeout(TEST_TIMEOUT, client.recv())
        .await
        .expect("client did not receive the WebSocket 200 OK")
        .unwrap();
    assert!(response.message.start_line.is_status());

    // Both directions reused the single established WebSocket connection.
    assert_eq!(client.connection_count().await, 1);
    assert_eq!(server.connection_count().await, 1);
    assert_eq!(client.stats().sent_errors, 0);

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn ws_binary_frames_carry_non_utf8_bodies() {
    let server = WsTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let client = WsTransport::connect(server.local_addr(), TportConfig::default())
        .await
        .unwrap();

    // A body that is not valid UTF-8 forces the sender onto a binary frame;
    // the receiver must accept both frame types per RFC 7118.
    let body = [0xff, 0xfe, 0x00, 0x01, 0x80];
    let message = sip_message_with_body("ws-binary-1", &body);
    assert!(std::str::from_utf8(&message).is_err());
    client
        .send_to_addr(server.local_addr(), message)
        .await
        .unwrap();

    let received = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("binary-frame message missing")
        .unwrap();
    assert_eq!(
        received.message.header(b"call-id").unwrap().value.as_ref(),
        b"ws-binary-1"
    );
    assert_eq!(received.message.body.as_ref(), body);

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn ws_handshake_without_sip_subprotocol_is_rejected() {
    let server = WsTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    // A well-formed WebSocket upgrade that does not offer the RFC 7118
    // `sip` subprotocol must not be accepted.
    let request = format!(
        "GET / HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n",
        server.local_addr()
    );
    raw.write_all(request.as_bytes()).await.unwrap();

    let mut response = vec![0_u8; 1024];
    let read = timeout(TEST_TIMEOUT, raw.read(&mut response))
        .await
        .expect("no handshake response")
        .unwrap();
    let head = String::from_utf8_lossy(&response[..read]);
    assert!(
        !head.contains("101"),
        "upgrade without the sip subprotocol must not succeed: {head}"
    );

    // The rejected connection must not enter the connection pool.
    assert_eq!(server.connection_count().await, 0);

    server.shutdown().await;
}

#[tokio::test]
async fn ws_handshake_with_sip_subprotocol_echoes_it() {
    let server = WsTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    let request = format!(
        "GET / HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: sip\r\n\
         \r\n",
        server.local_addr()
    );
    raw.write_all(request.as_bytes()).await.unwrap();

    let mut response = vec![0_u8; 1024];
    let read = timeout(TEST_TIMEOUT, raw.read(&mut response))
        .await
        .expect("no handshake response")
        .unwrap();
    let head = String::from_utf8_lossy(&response[..read]).to_lowercase();
    assert!(head.contains("101"), "expected upgrade acceptance: {head}");
    assert!(
        head.contains("sec-websocket-protocol: sip"),
        "server must echo the negotiated sip subprotocol: {head}"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn wss_secure_message_exchange() {
    let identity = SelfSignedTlsIdentity::loopback().unwrap();
    let (server_tls, client_tls) = identity.configs().unwrap();
    let server = WsTransport::bind_secure(
        loopback(),
        TportConfig::default().with_tls_server_config(server_tls),
    )
    .await
    .unwrap();
    let client = WsTransport::connect_secure(
        server.local_addr(),
        "127.0.0.1",
        TportConfig::default().with_tls_client_config(client_tls),
    )
    .await
    .unwrap();

    client
        .send_to(
            server.local_addr(),
            Some("127.0.0.1"),
            sip_invite("wss-call-1"),
        )
        .await
        .unwrap();

    let request = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("wss server did not receive the INVITE")
        .unwrap();
    assert_eq!(request.protocol, TransportProtocol::Wss);
    assert_eq!(
        request.message.header(b"call-id").unwrap().value.as_ref(),
        b"wss-call-1"
    );

    server
        .send_to(request.remote_addr, None, sip_ok("wss-call-1"))
        .await
        .unwrap();

    let response = timeout(TEST_TIMEOUT, client.recv())
        .await
        .expect("wss client did not receive the response")
        .unwrap();
    assert!(response.message.start_line.is_status());

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn ws_multiple_frames_over_one_connection() {
    let server = WsTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let client = WsTransport::connect(server.local_addr(), TportConfig::default())
        .await
        .unwrap();

    for call_id in ["ws-frame-1", "ws-frame-2", "ws-frame-3"] {
        client
            .send_to_addr(server.local_addr(), sip_invite(call_id))
            .await
            .unwrap();
    }
    for call_id in ["ws-frame-1", "ws-frame-2", "ws-frame-3"] {
        let message = timeout(TEST_TIMEOUT, server.recv())
            .await
            .expect("WebSocket frame message missing")
            .unwrap();
        assert_eq!(
            message.message.header(b"call-id").unwrap().value.as_ref(),
            call_id.as_bytes()
        );
    }

    assert_eq!(client.connection_count().await, 1);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn ws_virtual_hosts_on_one_socket_use_separate_connections() {
    // Two virtual hosts resolving to the same socket must not share one
    // upgrade: messages for the second host would travel the first host's
    // connection otherwise.
    let server = WsTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let target = server.local_addr();
    let client = WsTransport::connect(target, TportConfig::default())
        .await
        .unwrap();

    // `connect` itself pooled one connection upgraded without a server name;
    // each distinct virtual host adds its own rather than sharing it.
    client
        .send_to(target, Some("a.example.com"), sip_invite("ws-vhost-a"))
        .await
        .unwrap();
    client
        .send_to(target, Some("b.example.com"), sip_invite("ws-vhost-b"))
        .await
        .unwrap();
    assert_eq!(client.connection_count().await, 3);

    // Repeated sends for an already-upgraded host reuse its connection, as
    // does a send without a server name for the original one.
    client
        .send_to(target, Some("a.example.com"), sip_invite("ws-vhost-a2"))
        .await
        .unwrap();
    client
        .send_to(target, None, sip_invite("ws-vhost-none"))
        .await
        .unwrap();
    assert_eq!(client.connection_count().await, 3);

    for expected in ["ws-vhost-a", "ws-vhost-b"] {
        let message = timeout(TEST_TIMEOUT, server.recv())
            .await
            .expect("virtual-host message missing")
            .unwrap();
        assert_eq!(
            message.message.header(b"call-id").unwrap().value.as_ref(),
            expected.as_bytes()
        );
    }

    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn wss_address_only_send_reuses_dns_named_connection() {
    // The certificate covers only the DNS name: redialing for an
    // address-only send would fail certificate verification against the
    // bare-IP fallback, so the existing named pipe must be reused.
    let identity = SelfSignedTlsIdentity::generate(&["sip.example.test"]).unwrap();
    let (server_config, client_config) = identity.configs().unwrap();
    let server = WsTransport::bind_secure(
        loopback(),
        TportConfig::default().with_tls_server_config(server_config),
    )
    .await
    .unwrap();
    let target = server.local_addr();
    let client = WsTransport::connect_secure(
        target,
        "sip.example.test",
        TportConfig::default().with_tls_client_config(client_config),
    )
    .await
    .unwrap();

    client
        .send_to(target, None, sip_invite("wss-dns-reuse"))
        .await
        .expect("address-only send did not reuse the DNS-named connection");
    assert_eq!(client.connection_count().await, 1);

    let message = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("server did not receive the message")
        .unwrap();
    assert_eq!(
        message.message.header(b"call-id").unwrap().value.as_ref(),
        b"wss-dns-reuse"
    );

    client.shutdown().await;
    server.shutdown().await;
}
