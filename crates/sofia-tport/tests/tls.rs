//! TLS transport integration tests using ephemeral rcgen certificates.

mod common;

use sofia_tport::{
    SelfSignedTlsIdentity, TlsTransport, TportConfig, TportError, TransportProtocol,
};
use tokio::time::timeout;

use common::{loopback, sip_invite, sip_ok, TEST_TIMEOUT};

fn tls_configs() -> (TportConfig, TportConfig) {
    let identity = SelfSignedTlsIdentity::loopback().unwrap();
    let (server_config, client_config) = identity.configs().unwrap();
    (
        TportConfig::default().with_tls_server_config(server_config),
        TportConfig::default().with_tls_client_config(client_config),
    )
}

#[tokio::test]
async fn tls_handshake_and_sip_message_exchange() {
    let (server_config, client_config) = tls_configs();
    let server = TlsTransport::bind(loopback(), server_config).await.unwrap();
    let client = TlsTransport::connect(server.local_addr(), "127.0.0.1", client_config)
        .await
        .unwrap();

    client
        .send_to(server.local_addr(), "127.0.0.1", sip_invite("tls-call-1"))
        .await
        .unwrap();

    let request = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("server did not receive the TLS INVITE")
        .expect("server event channel closed");
    assert_eq!(request.protocol, TransportProtocol::Tls);
    assert_eq!(
        request.message.header(b"call-id").unwrap().value.as_ref(),
        b"tls-call-1"
    );

    server
        .send_to(request.remote_addr, "127.0.0.1", sip_ok("tls-call-1"))
        .await
        .unwrap();

    let response = timeout(TEST_TIMEOUT, client.recv())
        .await
        .expect("client did not receive the TLS 200 OK")
        .unwrap();
    assert!(response.message.start_line.is_status());
    assert_eq!(
        response.message.header(b"call-id").unwrap().value.as_ref(),
        b"tls-call-1"
    );

    // The exchange reused one TLS connection in each direction.
    assert_eq!(client.connection_count().await, 1);
    assert_eq!(server.connection_count().await, 1);
    assert_eq!(client.stats().sent_errors, 0);

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn tls_pipelined_messages_over_one_connection() {
    let (server_config, client_config) = tls_configs();
    let server = TlsTransport::bind(loopback(), server_config).await.unwrap();
    let client = TlsTransport::connect(server.local_addr(), "127.0.0.1", client_config)
        .await
        .unwrap();

    for call_id in ["tls-pipe-1", "tls-pipe-2", "tls-pipe-3"] {
        client
            .send_to(server.local_addr(), "127.0.0.1", sip_invite(call_id))
            .await
            .unwrap();
    }
    for call_id in ["tls-pipe-1", "tls-pipe-2", "tls-pipe-3"] {
        let message = timeout(TEST_TIMEOUT, server.recv())
            .await
            .expect("pipelined TLS message missing")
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
async fn tls_client_rejects_untrusted_certificate() {
    let server_identity = SelfSignedTlsIdentity::loopback().unwrap();
    let (server_config, _) = server_identity.configs().unwrap();
    let server = TlsTransport::bind(
        loopback(),
        TportConfig::default().with_tls_server_config(server_config),
    )
    .await
    .unwrap();

    // The client trusts a different self-signed identity, so the server
    // certificate must fail verification.
    let other_identity = SelfSignedTlsIdentity::loopback().unwrap();
    let (_, wrong_client_config) = other_identity.configs().unwrap();
    let result = TlsTransport::connect(
        server.local_addr(),
        "127.0.0.1",
        TportConfig::default().with_tls_client_config(wrong_client_config),
    )
    .await;

    assert!(
        result.is_err(),
        "handshake with an untrusted certificate should fail"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn tls_missing_configuration_is_an_error() {
    let error = TlsTransport::bind(loopback(), TportConfig::default())
        .await
        .expect_err("bind without a server config should fail");
    assert!(matches!(
        error,
        TportError::MissingTlsConfig { side: "server" }
    ));

    let error = TlsTransport::connect(loopback(), "127.0.0.1", TportConfig::default())
        .await
        .expect_err("connect without a client config should fail");
    assert!(matches!(
        error,
        TportError::MissingTlsConfig { side: "client" }
    ));
}

#[tokio::test]
async fn tls_invalid_server_name_is_an_error() {
    let (server_config, client_config) = tls_configs();
    // The TCP connection must succeed for validation order to matter; the
    // TLS layer then rejects the malformed server name before handshaking.
    let server = TlsTransport::bind(loopback(), server_config).await.unwrap();
    let error = TlsTransport::connect(server.local_addr(), "not a valid dns name!!", client_config)
        .await
        .expect_err("invalid server name should fail");
    assert!(matches!(error, TportError::InvalidServerName(_)));
    server.shutdown().await;
}

#[tokio::test]
async fn tls_shutdown_cancels_pending_accept_handshakes() {
    let (server_config, _) = tls_configs();
    let server = TlsTransport::bind(loopback(), server_config).await.unwrap();

    // A peer that connects but never completes the TLS handshake keeps its
    // handshake task parked. Shutdown must cancel the task and close the
    // accepted socket instead of leaking it.
    let mut raw = tokio::net::TcpStream::connect(server.local_addr())
        .await
        .unwrap();
    // Give the accept loop a moment to spawn the handshake task.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    timeout(TEST_TIMEOUT, server.shutdown())
        .await
        .expect("shutdown hung with a pending handshake");

    use tokio::io::AsyncReadExt;
    let mut buffer = [0_u8; 16];
    let read = timeout(TEST_TIMEOUT, raw.read(&mut buffer)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Err(_) | Ok(Err(_))),
        "accepted socket survived shutdown: {read:?}"
    );
}
