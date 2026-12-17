//! TportManager integration tests: multi-transport binding, unified event
//! stream, outbound routing by transport name, statistics, and shutdown.

mod common;

use sofia_tport::{
    SelfSignedTlsIdentity, TpName, TportConfig, TportError, TportManager, TransportProtocol,
};
use tokio::time::timeout;

use common::{sip_invite, TEST_TIMEOUT};

fn manager_config() -> TportConfig {
    let identity = SelfSignedTlsIdentity::loopback().unwrap();
    let (server_tls, client_tls) = identity.configs().unwrap();
    TportConfig::default()
        .with_tls_server_config(server_tls)
        .with_tls_client_config(client_tls)
}

fn bind_name(protocol: TransportProtocol) -> TpName {
    TpName::new(protocol, "127.0.0.1", None)
}

#[tokio::test]
async fn manager_multi_transport_lifecycle() {
    let manager = TportManager::new(manager_config());

    let udp = manager
        .bind(&bind_name(TransportProtocol::Udp))
        .await
        .unwrap();
    let tcp = manager
        .bind(&bind_name(TransportProtocol::Tcp))
        .await
        .unwrap();
    let tls = manager
        .bind(&bind_name(TransportProtocol::Tls))
        .await
        .unwrap();
    let ws = manager
        .bind(&bind_name(TransportProtocol::Ws))
        .await
        .unwrap();
    assert_eq!(manager.transport_count().await, 4);

    // Each transport receives one message sent through the manager's unified
    // outbound routing. UDP is datagram-based, the others pool connections.
    for (handle, call_id) in [
        (udp.clone(), "mgr-udp"),
        (tcp.clone(), "mgr-tcp"),
        (tls.clone(), "mgr-tls"),
        (ws.clone(), "mgr-ws"),
    ] {
        let target = TpName::new(
            handle.protocol(),
            "127.0.0.1",
            Some(handle.local_addr().port()),
        );
        manager.send(&target, sip_invite(call_id)).await.unwrap();

        let incoming = timeout(TEST_TIMEOUT, manager.recv())
            .await
            .unwrap_or_else(|_| panic!("no incoming message for {call_id}"))
            .expect("incoming channel closed");
        assert_eq!(incoming.transport_id, handle.id());
        assert_eq!(incoming.protocol, handle.protocol());
        assert_eq!(
            incoming.message.header(b"call-id").unwrap().value.as_ref(),
            call_id.as_bytes()
        );
    }

    // Every transport recorded both send and receive activity. Note the
    // loopback sender and receiver are the same managed transport here.
    let stats = manager.stats().await;
    assert!(stats.sent_msgs >= 4, "aggregate sent_msgs was {stats:?}");
    assert!(stats.recv_msgs >= 4, "aggregate recv_msgs was {stats:?}");
    assert_eq!(stats.sent_errors, 0);
    assert!(stats.sent_bytes > 0 && stats.recv_bytes > 0);

    let udp_stats = manager.transport_stats(udp.id()).await.unwrap();
    assert!(udp_stats.recv_msgs >= 1);

    let handles = manager.handles().await;
    assert_eq!(handles.len(), 4);
    assert!(handles.iter().any(|handle| handle.id() == tls.id()));

    manager.shutdown().await;
    assert!(manager.is_closed());
    assert_eq!(manager.transport_count().await, 0);

    // After shutdown the incoming channel drains and closes.
    assert!(manager.recv().await.is_none());
}

#[tokio::test]
async fn manager_send_to_unbound_protocol_fails() {
    let manager = TportManager::new(TportConfig::default());
    manager
        .bind(&bind_name(TransportProtocol::Udp))
        .await
        .unwrap();

    let target = TpName::new(TransportProtocol::Tcp, "127.0.0.1", Some(5060));
    let error = manager
        .send(&target, sip_invite("mgr-none"))
        .await
        .expect_err("send without a matching transport should fail");
    assert!(matches!(error, TportError::UnsupportedProtocol(_)));

    manager.shutdown().await;
}

#[tokio::test]
async fn manager_bidirectional_tcp_exchange_uses_one_connection() {
    // Two managers communicate over TCP: the responder replies to the
    // sender's ephemeral address, reusing the accepted connection.
    let first = TportManager::new(TportConfig::default());
    let second = TportManager::new(TportConfig::default());
    let first_tcp = first
        .bind(&bind_name(TransportProtocol::Tcp))
        .await
        .unwrap();
    let second_tcp = second
        .bind(&bind_name(TransportProtocol::Tcp))
        .await
        .unwrap();

    let target = TpName::new(
        TransportProtocol::Tcp,
        "127.0.0.1",
        Some(second_tcp.local_addr().port()),
    );
    first.send(&target, sip_invite("mgr-bidi")).await.unwrap();

    let request = timeout(TEST_TIMEOUT, second.recv())
        .await
        .expect("second manager received nothing")
        .unwrap();
    assert_eq!(request.protocol, TransportProtocol::Tcp);

    // Reply over the connection the request arrived on, addressed to the
    // sender's ephemeral port as reported in the incoming event.
    let reply_target = TpName::new(
        TransportProtocol::Tcp,
        "127.0.0.1",
        Some(request.remote_addr.port()),
    );
    second
        .send(
            &reply_target,
            b"SIP/2.0 200 OK\r\nCall-ID: mgr-bidi\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();

    let response = timeout(TEST_TIMEOUT, first.recv())
        .await
        .expect("first manager received no response")
        .unwrap();
    assert!(response.message.start_line.is_status());
    assert_eq!(response.transport_id, first_tcp.id());

    first.shutdown().await;
    second.shutdown().await;
}

#[tokio::test]
async fn manager_wss_transport_with_shared_tls_config() {
    let manager = TportManager::new(manager_config());
    let wss = manager
        .bind(&bind_name(TransportProtocol::Wss))
        .await
        .unwrap();

    let target = TpName::new(
        TransportProtocol::Wss,
        "127.0.0.1",
        Some(wss.local_addr().port()),
    );
    manager.send(&target, sip_invite("mgr-wss")).await.unwrap();

    let incoming = timeout(TEST_TIMEOUT, manager.recv())
        .await
        .expect("no wss message received")
        .unwrap();
    assert_eq!(incoming.protocol, TransportProtocol::Wss);
    assert_eq!(incoming.transport_id, wss.id());
    assert_eq!(
        incoming.message.header(b"call-id").unwrap().value.as_ref(),
        b"mgr-wss"
    );

    manager.shutdown().await;
}

#[tokio::test]
async fn manager_ident_selects_matching_transport() {
    let manager = TportManager::new(TportConfig::default());
    let named = bind_name(TransportProtocol::Udp).with_ident("edge-a");
    let handle = manager.bind(&named).await.unwrap();

    // A target carrying the ident routes to the matching transport.
    let mut target = TpName::new(
        TransportProtocol::Udp,
        "127.0.0.1",
        Some(handle.local_addr().port()),
    )
    .with_ident("edge-a");
    manager
        .send(&target, sip_invite("mgr-ident"))
        .await
        .unwrap();
    let incoming = timeout(TEST_TIMEOUT, manager.recv())
        .await
        .expect("ident-routed message missing")
        .unwrap();
    assert_eq!(incoming.transport_id, handle.id());

    // A target carrying a different ident finds no transport.
    target.ident = Some("edge-b".to_owned());
    let error = manager
        .send(&target, sip_invite("mgr-ident-2"))
        .await
        .expect_err("non-matching ident should not route");
    assert!(matches!(error, TportError::UnsupportedProtocol(_)));

    manager.shutdown().await;
}
