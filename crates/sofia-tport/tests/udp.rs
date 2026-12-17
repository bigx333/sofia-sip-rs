//! UDP transport integration tests: SIP datagram exchange, STUN demuxing,
//! runt discard, MTU enforcement, and shutdown semantics.

mod common;

use std::time::Duration;

use sofia_msg::MessageParser;
use sofia_stun::StunMessage;
use sofia_tport::{TportConfig, TportError, UdpEvent, UdpTransport};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

use common::{loopback, sip_invite, sip_ok, TEST_TIMEOUT};

#[tokio::test]
async fn udp_sip_datagram_roundtrip() {
    let server = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let client = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();

    client
        .send_to(server.local_addr(), sip_invite("udp-call-1"))
        .await
        .unwrap();

    let received = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("server timed out waiting for the INVITE")
        .expect("server receive channel closed");
    assert_eq!(received.remote_addr, client.local_addr());
    assert_eq!(received.local_addr, server.local_addr());

    let message = MessageParser::parse_datagram(sofia_msg::ProtocolMode::Sip, &received.data)
        .expect("received datagram is not a valid SIP message");
    assert!(message.start_line.is_request());
    assert_eq!(
        message.header(b"call-id").unwrap().value.as_ref(),
        b"udp-call-1"
    );

    server
        .send_to(received.remote_addr, sip_ok("udp-call-1"))
        .await
        .unwrap();

    let reply = timeout(TEST_TIMEOUT, client.recv())
        .await
        .expect("client timed out waiting for the 200 OK")
        .expect("client receive channel closed");
    let reply = MessageParser::parse_datagram(sofia_msg::ProtocolMode::Sip, &reply.data).unwrap();
    assert!(reply.start_line.is_status());

    let client_stats = client.stats();
    assert_eq!(client_stats.sent_msgs, 1);
    assert_eq!(client_stats.sent_errors, 0);
    assert_eq!(client_stats.recv_msgs, 1);
    assert!(client_stats.sent_bytes > 0);
    let server_stats = server.stats();
    assert_eq!(server_stats.recv_msgs, 1);
    assert_eq!(server_stats.sent_msgs, 1);

    server.shutdown().await;
    client.shutdown().await;
    assert!(server.is_closed());
}

#[tokio::test]
async fn udp_stun_packets_are_demultiplexed_to_stun_channel() {
    let server = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let client = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let (stun_tx, mut stun_rx) = mpsc::channel(8);
    server.set_stun_channel(stun_tx);

    let stun_bytes = StunMessage::binding_request().encode().unwrap();
    assert!(sofia_stun::is_stun_message(&stun_bytes));
    client
        .send_to(server.local_addr(), &stun_bytes)
        .await
        .unwrap();

    let stun = timeout(TEST_TIMEOUT, stun_rx.recv())
        .await
        .expect("STUN handler channel did not receive the binding request")
        .expect("STUN channel closed");
    assert_eq!(stun.data.as_ref(), stun_bytes.as_ref());
    assert_eq!(stun.remote_addr, client.local_addr());

    // The STUN packet must not appear on the SIP datagram stream. A SIP
    // datagram sent afterward does.
    client
        .send_to(server.local_addr(), sip_invite("udp-call-2"))
        .await
        .unwrap();
    let datagram = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("server did not receive the SIP datagram")
        .unwrap();
    MessageParser::parse_datagram(sofia_msg::ProtocolMode::Sip, &datagram.data)
        .expect("demuxed datagram should be the SIP message");

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn udp_stun_events_without_handler_channel() {
    let server = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let client = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();

    let stun_bytes = StunMessage::binding_request().encode().unwrap();
    client
        .send_to(server.local_addr(), &stun_bytes)
        .await
        .unwrap();

    let event = timeout(TEST_TIMEOUT, server.recv_event())
        .await
        .expect("no event received")
        .expect("event channel closed");
    assert!(event.is_stun(), "expected UdpEvent::Stun, got {event:?}");
    assert_eq!(event.into_datagram().data.as_ref(), stun_bytes.as_ref());

    // recv() skips STUN events and returns only SIP datagrams.
    client
        .send_to(server.local_addr(), &stun_bytes)
        .await
        .unwrap();
    client
        .send_to(server.local_addr(), sip_invite("udp-call-3"))
        .await
        .unwrap();
    let datagram = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("recv() did not skip to the SIP datagram")
        .unwrap();
    assert!(datagram.data.starts_with(b"INVITE"));

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn udp_stun_demux_can_be_disabled() {
    let config = TportConfig::default().with_stun_demux(false);
    let server = UdpTransport::bind(loopback(), config).await.unwrap();
    let client = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();

    let stun_bytes = StunMessage::binding_request().encode().unwrap();
    client
        .send_to(server.local_addr(), &stun_bytes)
        .await
        .unwrap();

    let event = timeout(TEST_TIMEOUT, server.recv_event())
        .await
        .expect("no event received")
        .unwrap();
    assert!(
        matches!(event, UdpEvent::Datagram(_)),
        "STUN packet should not be demultiplexed when disabled"
    );

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn udp_runt_datagrams_are_discarded() {
    let server = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let client = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();

    // Upstream discards datagrams of length <= 1 without reporting them.
    client.send_to(server.local_addr(), b"\n").await.unwrap();
    client
        .send_to(server.local_addr(), sip_invite("udp-call-4"))
        .await
        .unwrap();

    let datagram = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("server did not receive the SIP datagram")
        .unwrap();
    assert!(
        datagram.data.starts_with(b"INVITE"),
        "the runt datagram must have been discarded before the SIP datagram"
    );

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn udp_send_larger_than_mtu_is_rejected() {
    let config = TportConfig {
        mtu: 128,
        ..TportConfig::default()
    };
    let client = UdpTransport::bind(loopback(), config).await.unwrap();

    let error = client
        .send_to(loopback(), vec![0_u8; 256])
        .await
        .expect_err("oversized datagram should be rejected");
    assert!(matches!(error, TportError::MessageTooLarge { .. }));
    assert_eq!(client.stats().sent_errors, 1);

    client.shutdown().await;
}

#[tokio::test]
async fn udp_send_after_shutdown_fails() {
    let client = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    client.shutdown().await;

    let error = client
        .send_to(loopback(), b"OPTIONS sip:x SIP/2.0\r\n\r\n")
        .await
        .expect_err("send after shutdown should fail");
    assert!(matches!(error, TportError::Closed));
}

#[tokio::test]
async fn udp_shutdown_releases_socket_port() {
    let transport = UdpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let address = transport.local_addr();
    transport.shutdown().await;

    // Shutdown awaits teardown of the receive task, so rebinding the same
    // address succeeds immediately.
    let rebound = UdpTransport::bind(address, TportConfig::default())
        .await
        .expect("socket port not released by shutdown");
    assert_eq!(rebound.local_addr(), address);
    rebound.shutdown().await;
}

#[tokio::test]
async fn udp_drop_without_shutdown_releases_socket() {
    let address = {
        let transport = UdpTransport::bind(loopback(), TportConfig::default())
            .await
            .unwrap();
        let address = transport.local_addr();
        drop(transport);
        address
    };

    // Aborting the receive task is scheduler-driven; poll briefly for the
    // port to become bindable instead of leaking the socket forever.
    let mut rebound = None;
    for _ in 0..50 {
        match UdpTransport::bind(address, TportConfig::default()).await {
            Ok(transport) => {
                rebound = Some(transport);
                break;
            }
            Err(_) => sleep(Duration::from_millis(20)).await,
        }
    }
    let rebound = rebound.expect("socket port leaked after transport drop");
    rebound.shutdown().await;
}
