#![allow(dead_code)]

//! Shared helpers for loopback integration tests.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

/// Timeout applied to every receive expectation. Loopback exchanges complete
/// in milliseconds; this bound exists to fail rather than hang on regressions.
pub const TEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Loopback bind address with an ephemeral port.
pub fn loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

/// A complete SIP INVITE with a zero-length body.
pub fn sip_invite(call_id: &str) -> Vec<u8> {
    format!(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/TCP client.example.com;branch=z9hG4bK776\r\n\
         To: <sip:bob@example.com>\r\n\
         From: <sip:alice@example.com>;tag=1234\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Max-Forwards: 70\r\n\
         Content-Length: 0\r\n\
         \r\n"
    )
    .into_bytes()
}

/// A complete SIP 200 OK response with a zero-length body.
pub fn sip_ok(call_id: &str) -> Vec<u8> {
    format!(
        "SIP/2.0 200 OK\r\n\
         Via: SIP/2.0/TCP client.example.com;branch=z9hG4bK776\r\n\
         To: <sip:bob@example.com>;tag=5678\r\n\
         From: <sip:alice@example.com>;tag=1234\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Content-Length: 0\r\n\
         \r\n"
    )
    .into_bytes()
}

/// A SIP MESSAGE request carrying `body` bytes verbatim.
pub fn sip_message_with_body(call_id: &str, body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "MESSAGE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/WS client.example.com;branch=z9hG4bK112\r\n\
         To: <sip:bob@example.com>\r\n\
         From: <sip:alice@example.com>;tag=4321\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 MESSAGE\r\n\
         Content-Length: {}\r\n\
         \r\n",
        body.len()
    )
    .into_bytes();
    head.extend_from_slice(body);
    head
}

/// Two complete pipelined HTTP/1.1 requests.
pub fn http_pipelined_pair() -> Vec<u8> {
    b"GET /one HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n\
      GET /two HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
        .to_vec()
}
