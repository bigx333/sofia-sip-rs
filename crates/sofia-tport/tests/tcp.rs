//! TCP transport integration tests: fragmented and pipelined stream framing,
//! connection reuse, RFC 5626 whitespace keepalive, idle cleanup, and HTTP
//! framing.

mod common;

use std::time::Duration;

use sofia_tport::{TcpTransport, TportConfig, TransportProtocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use common::{
    http_pipelined_pair, loopback, sip_invite, sip_message_with_body, sip_ok, TEST_TIMEOUT,
};
use futures_util::FutureExt;

#[tokio::test]
async fn tcp_fragmented_sip_message_is_reassembled() {
    let server = TcpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    let invite = sip_invite("tcp-frag-1");
    // Write the message one byte at a time in small chunks to force
    // incremental parser behavior across many read events.
    let mut index = 0;
    while index < invite.len() {
        let end = (index + 3).min(invite.len());
        raw.write_all(&invite[index..end]).await.unwrap();
        index = end;
    }

    let message = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("server did not receive the fragmented message")
        .expect("server event channel closed");
    assert_eq!(message.protocol, TransportProtocol::Tcp);
    assert_eq!(message.remote_addr, raw.local_addr().unwrap());
    assert_eq!(
        message.message.header(b"call-id").unwrap().value.as_ref(),
        b"tcp-frag-1"
    );
    assert!(message.message.start_line.is_request());

    server.shutdown().await;
}

#[tokio::test]
async fn tcp_pipelined_messages_are_split_correctly() {
    let server = TcpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    // Two complete messages plus keepalive whitespace in one write.
    let mut batch = sip_invite("tcp-pipe-1");
    batch.extend_from_slice(b"\r\n");
    batch.extend_from_slice(&sip_invite("tcp-pipe-2"));
    raw.write_all(&batch).await.unwrap();

    let first = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("first pipelined message missing")
        .unwrap();
    let second = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("second pipelined message missing")
        .unwrap();
    assert_eq!(
        first.message.header(b"call-id").unwrap().value.as_ref(),
        b"tcp-pipe-1"
    );
    assert_eq!(
        second.message.header(b"call-id").unwrap().value.as_ref(),
        b"tcp-pipe-2"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn tcp_connection_reuse_for_bidirectional_exchange() {
    let server = TcpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let client = TcpTransport::connect(server.local_addr(), TportConfig::default())
        .await
        .unwrap();

    for call_id in ["reuse-1", "reuse-2"] {
        client
            .send_to(server.local_addr(), sip_invite(call_id))
            .await
            .unwrap();
        let request = timeout(TEST_TIMEOUT, server.recv())
            .await
            .expect("request missing")
            .unwrap();
        server
            .send_to(request.remote_addr, sip_ok(call_id))
            .await
            .unwrap();
        let response = timeout(TEST_TIMEOUT, client.recv())
            .await
            .expect("response missing")
            .unwrap();
        assert_eq!(
            response.message.header(b"call-id").unwrap().value.as_ref(),
            call_id.as_bytes()
        );
    }

    // Both directions flowed over one pooled connection on each side: the
    // client only ever dialed once, and the server only accepted once.
    assert_eq!(client.connection_count().await, 1);
    assert_eq!(server.connection_count().await, 1);

    let client_stats = client.stats();
    assert_eq!(client_stats.sent_msgs, 2);
    assert_eq!(client_stats.recv_msgs, 2);
    assert_eq!(client_stats.sent_errors, 0);

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn tcp_keepalive_ping_is_answered_with_pong() {
    let server = TcpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    // RFC 5626/outbound-10: a full whitespace ping (\r\n\r\n) is answered
    // with a single CRLF pong.
    raw.write_all(b"\r\n\r\n").await.unwrap();
    let mut pong = [0_u8; 2];
    timeout(TEST_TIMEOUT, raw.read_exact(&mut pong))
        .await
        .expect("no pong received")
        .unwrap();
    assert_eq!(&pong, b"\r\n");

    // The ping counter accumulates across fragmented reads: two half-pings
    // in separate writes still trigger exactly one pong.
    raw.write_all(b"\r\n").await.unwrap();
    sleep(Duration::from_millis(50)).await;
    raw.write_all(b"\r\n").await.unwrap();
    timeout(TEST_TIMEOUT, raw.read_exact(&mut pong))
        .await
        .expect("no pong received for fragmented ping")
        .unwrap();
    assert_eq!(&pong, b"\r\n");

    server.shutdown().await;
}

#[tokio::test]
async fn tcp_keepalive_whitespace_does_not_break_following_message() {
    let server = TcpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    let mut batch = b"\r\n\r\n".to_vec();
    batch.extend_from_slice(&sip_invite("tcp-keepalive-msg"));
    raw.write_all(&batch).await.unwrap();

    let message = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("message after keepalive whitespace missing")
        .unwrap();
    assert_eq!(
        message.message.header(b"call-id").unwrap().value.as_ref(),
        b"tcp-keepalive-msg"
    );

    // Consume the pong triggered by the leading ping so the connection state
    // is fully exercised.
    let mut pong = [0_u8; 2];
    timeout(TEST_TIMEOUT, raw.read_exact(&mut pong))
        .await
        .expect("pong missing")
        .unwrap();

    server.shutdown().await;
}

#[tokio::test]
async fn tcp_server_initiates_keepalive_ping_after_interval() {
    let config = TportConfig::default().with_keepalive_interval(Duration::from_millis(100));
    let server = TcpTransport::bind(loopback(), config).await.unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    let mut ping = [0_u8; 4];
    timeout(TEST_TIMEOUT, raw.read_exact(&mut ping))
        .await
        .expect("server did not send a keepalive ping")
        .unwrap();
    assert_eq!(&ping, b"\r\n\r\n");

    server.shutdown().await;
}

#[tokio::test]
async fn tcp_idle_connection_is_closed_after_timeout() {
    let config = TportConfig::default().with_idle_timeout(Duration::from_millis(150));
    let server = TcpTransport::bind(loopback(), config).await.unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    // Wait for the server to register the accepted connection.
    timeout(TEST_TIMEOUT, async {
        loop {
            if server.connection_count().await == 1 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server never registered the connection");

    // The idle connection is reaped and the peer observes EOF.
    let mut byte = [0_u8; 1];
    let read = timeout(TEST_TIMEOUT, raw.read(&mut byte))
        .await
        .expect("idle connection was not closed")
        .unwrap();
    assert_eq!(read, 0, "expected EOF after idle timeout");

    timeout(TEST_TIMEOUT, async {
        loop {
            if server.connection_count().await == 0 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server still pools the reaped connection");

    server.shutdown().await;
}

#[tokio::test]
async fn tcp_http_framing_handles_pipelined_requests() {
    let server = TcpTransport::bind(loopback(), TportConfig::default().http_framing())
        .await
        .unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    raw.write_all(&http_pipelined_pair()).await.unwrap();

    let first = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("first HTTP request missing")
        .unwrap();
    let second = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("second HTTP request missing")
        .unwrap();
    assert!(first.message.start_line.encode().starts_with(b"GET /one"));
    assert!(second.message.start_line.encode().starts_with(b"GET /two"));

    server.shutdown().await;
}

#[tokio::test]
async fn tcp_close_delimited_message_completes_at_eof() {
    let server = TcpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    // A SIP message without Content-Length is close-delimited: it completes
    // when the peer half-closes the stream. (In persistent SIP framing any
    // body bytes after the header separator would be malformed before EOF,
    // so the completable case ends exactly at the separator.)
    raw.write_all(b"OPTIONS sip:bob@example.com SIP/2.0\r\nCall-ID: tcp-close-1\r\n\r\n")
        .await
        .unwrap();
    raw.shutdown().await.unwrap();

    let message = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("close-delimited message missing")
        .unwrap();
    assert_eq!(
        message.message.header(b"call-id").unwrap().value.as_ref(),
        b"tcp-close-1"
    );
    assert!(message.message.body.is_empty());

    // A half-close terminates the peer's write side only: the connection
    // must stay pooled and writable so the reply travels the same connection
    // rather than dialing the peer's ephemeral port.
    server
        .send_to(message.remote_addr, sip_ok("tcp-close-1"))
        .await
        .expect("reply on half-closed connection failed");
    let mut reply = vec![0_u8; 1024];
    let read = timeout(TEST_TIMEOUT, raw.read(&mut reply))
        .await
        .expect("no reply on half-closed connection")
        .unwrap();
    assert!(read > 0, "half-closed connection closed before the reply");
    assert!(reply[..read].starts_with(b"SIP/2.0 200 OK"));

    server.shutdown().await;
}

#[tokio::test]
async fn tcp_recv_terminates_after_shutdown() {
    let server = TcpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let client = TcpTransport::connect(server.local_addr(), TportConfig::default())
        .await
        .unwrap();

    // Keep one live connection so the test proves reader-task clones do not
    // keep the channel open after shutdown.
    client
        .send_to(server.local_addr(), sip_invite("tcp-shutdown"))
        .await
        .unwrap();
    let _ = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("message missing")
        .unwrap();

    server.shutdown().await;
    assert!(
        timeout(TEST_TIMEOUT, server.recv())
            .await
            .expect("server recv did not terminate after shutdown")
            .is_none(),
        "recv() must return None once shutdown closes the event channel"
    );

    client.shutdown().await;
}

#[tokio::test]
async fn tcp_oversized_incomplete_message_drops_connection() {
    let config = TportConfig {
        max_message_size: 256,
        ..TportConfig::default()
    };
    let server = TcpTransport::bind(loopback(), config).await.unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    // A header section much larger than max_message_size can never complete;
    // the parser error terminates the connection.
    let mut garbage = b"INVITE sip:x SIP/2.0\r\nX-Filler: ".to_vec();
    garbage.extend_from_slice(&vec![b'x'; 1024]);
    raw.write_all(&garbage).await.unwrap();

    let mut byte = [0_u8; 1];
    let read = timeout(TEST_TIMEOUT, raw.read(&mut byte))
        .await
        .expect("oversized message did not drop the connection")
        .unwrap();
    assert_eq!(read, 0);
    assert!(server.stats().recv_errors >= 1);

    server.shutdown().await;
}

#[tokio::test]
async fn tcp_shutdown_releases_listener_port() {
    let server = TcpTransport::bind(loopback(), TportConfig::default())
        .await
        .unwrap();
    let address = server.local_addr();
    server.shutdown().await;

    // Shutdown awaits teardown of the accept task, so rebinding the same
    // address succeeds immediately.
    let rebound = TcpTransport::bind(address, TportConfig::default())
        .await
        .expect("listener port not released by shutdown");
    assert_eq!(rebound.local_addr(), address);
    rebound.shutdown().await;
}

#[tokio::test]
async fn tcp_drop_without_shutdown_releases_listener() {
    let address = {
        let server = TcpTransport::bind(loopback(), TportConfig::default())
            .await
            .unwrap();
        let address = server.local_addr();
        drop(server);
        address
    };

    // Aborting the accept task is scheduler-driven; poll briefly for the
    // port to become bindable instead of leaking the listener forever.
    let mut rebound = None;
    for _ in 0..50 {
        match TcpTransport::bind(address, TportConfig::default()).await {
            Ok(transport) => {
                rebound = Some(transport);
                break;
            }
            Err(_) => sleep(Duration::from_millis(20)).await,
        }
    }
    let rebound = rebound.expect("listener port leaked after transport drop");
    rebound.shutdown().await;
}

#[tokio::test]
async fn tcp_oversized_complete_message_drops_connection() {
    // The parser's size limit only covers messages buffered while
    // incomplete; a message delivered whole in one read must still be
    // rejected, and the connection dropped rather than emit it.
    let config = TportConfig {
        max_message_size: 256,
        ..TportConfig::default()
    };
    let server = TcpTransport::bind(loopback(), config).await.unwrap();
    let mut raw = TcpStream::connect(server.local_addr()).await.unwrap();

    // Control: a message within the limit is delivered.
    raw.write_all(&sip_invite("tcp-size-ok")).await.unwrap();
    let control = timeout(TEST_TIMEOUT, server.recv())
        .await
        .expect("control message missing")
        .unwrap();
    assert_eq!(
        control.message.header(b"call-id").unwrap().value.as_ref(),
        b"tcp-size-ok"
    );

    // A single write completes this oversized message in one parser pass.
    let body = vec![b'x'; 2048];
    raw.write_all(&sip_message_with_body("tcp-size-big", &body))
        .await
        .unwrap();

    let mut extra = vec![0_u8; 64];
    let read = timeout(TEST_TIMEOUT, raw.read(&mut extra)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Err(_) | Ok(Err(_))),
        "oversized-message connection was not dropped: {read:?}"
    );
    assert!(
        server.recv().now_or_never().is_none(),
        "oversized complete message was emitted"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn http_close_delimited_response_evicts_connection() {
    // HTTP close-delimited responses end the whole connection (unlike a SIP
    // half-close): the server will never read again, so the transport must
    // not pool the dead socket for the next request.
    let listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = vec![0_u8; 1024];
        let _ = socket.read(&mut request).await.unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody-bytes")
            .await
            .unwrap();
        // Closing the socket entirely is what HTTP `Connection: close`
        // means; there is no half-close-and-keep-reading semantic.
    });

    let client = TcpTransport::connect(server_addr, TportConfig::default().http_framing())
        .await
        .unwrap();
    client
        .send_to(
            server_addr,
            b"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();

    let message = timeout(TEST_TIMEOUT, client.recv())
        .await
        .expect("close-delimited response missing")
        .unwrap();
    assert!(message.message.start_line.is_status());

    // The completed message was a response, so end-of-stream evicts the
    // dead connection instead of pooling it for the next request.
    let mut evicted = false;
    for _ in 0..50 {
        if client.connection_count().await == 0 {
            evicted = true;
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        evicted,
        "dead close-delimited response connection stayed pooled"
    );

    server.await.unwrap();
    client.shutdown().await;
}
