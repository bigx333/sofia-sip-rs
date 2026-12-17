use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use sofia_nta::{IncomingHandle, Leg, NtaAgent, NtaConfig, NtaEvent, OutgoingEvent};
use sofia_sip::{
    Addr, CSeq, CallId, Contact, MaxForwards, NameAddr, SipHeaderValue, SipMessage, SipMethod, Via,
};
use sofia_sresolv::{Header, Packet, RData, RecordType, ResourceRecord, SresConfig, SresResolver};
use sofia_tport::{SelfSignedTlsIdentity, TpName, TransportProtocol};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration as TokioDuration};

fn test_config() -> NtaConfig {
    let mut config = NtaConfig::fast_test();
    config.timer_overrides.timer_b = Some(Duration::from_millis(160));
    config.timer_overrides.timer_c = Some(Duration::from_millis(500));
    config.timer_overrides.timer_d = Some(Duration::from_millis(80));
    config.timer_overrides.timer_f = Some(Duration::from_millis(160));
    config.timer_overrides.timer_h = Some(Duration::from_millis(200));
    config.timer_overrides.timer_i = Some(Duration::from_millis(50));
    config.timer_overrides.timer_j = Some(Duration::from_millis(80));
    config.timer_overrides.timer_k = Some(Duration::from_millis(80));
    config.user_agent = Some("sofia-nta-test".to_owned());
    config
}

async fn udp_agent() -> (NtaAgent, SocketAddr) {
    agent(TransportProtocol::Udp).await
}

async fn tcp_agent() -> (NtaAgent, SocketAddr) {
    agent(TransportProtocol::Tcp).await
}

async fn agent(protocol: TransportProtocol) -> (NtaAgent, SocketAddr) {
    agent_with_config(protocol, test_config()).await
}

async fn agent_with_config(
    protocol: TransportProtocol,
    config: NtaConfig,
) -> (NtaAgent, SocketAddr) {
    let agent = NtaAgent::new(config).unwrap();
    let handle = agent
        .bind_tport(&TpName::new(protocol, "127.0.0.1", Some(0)))
        .await
        .unwrap();
    (agent, handle.local_addr())
}

fn addr(text: &str) -> Addr {
    Addr::parse(text.as_bytes()).unwrap()
}

fn request(method: SipMethod, uri: String, call_id: &str, cseq: u32) -> SipMessage {
    let mut message = SipMessage::request_str(method.clone(), &uri).unwrap();
    message.set_typed_header(
        "From",
        SipHeaderValue::From(Box::new(addr("<sip:alice@example.com>"))),
    );
    message.set_typed_header(
        "To",
        SipHeaderValue::To(Box::new(addr(&format!("<{uri}>")))),
    );
    message.set_typed_header(
        "Call-ID",
        SipHeaderValue::CallId(CallId {
            id: call_id.as_bytes().into(),
        }),
    );
    message.set_typed_header(
        "CSeq",
        SipHeaderValue::CSeq(CSeq {
            sequence: cseq,
            method,
        }),
    );
    message.set_typed_header("Max-Forwards", SipHeaderValue::MaxForwards(MaxForwards(70)));
    message
}

async fn next_incoming(agent: &NtaAgent) -> (IncomingHandle, Option<sofia_nta::Leg>) {
    timeout(TokioDuration::from_secs(2), async {
        loop {
            if let Some(NtaEvent::IncomingRequest { transaction, leg }) = agent.next_event().await {
                return (transaction, leg);
            }
        }
    })
    .await
    .expect("timed out waiting for incoming request")
}

async fn next_ack(agent: &NtaAgent) -> IncomingHandle {
    timeout(TokioDuration::from_secs(2), async {
        loop {
            if let Some(NtaEvent::AckReceived { transaction, .. }) = agent.next_event().await {
                return transaction;
            }
        }
    })
    .await
    .expect("timed out waiting for ACK")
}

async fn next_end_to_end_ack(agent: &NtaAgent) -> SipMessage {
    timeout(TokioDuration::from_secs(2), async {
        loop {
            if let Some(NtaEvent::EndToEndAckReceived { request, .. }) = agent.next_event().await {
                return request;
            }
        }
    })
    .await
    .expect("timed out waiting for end-to-end ACK")
}

async fn next_cancel(agent: &NtaAgent) -> IncomingHandle {
    timeout(TokioDuration::from_secs(2), async {
        loop {
            if let Some(NtaEvent::CancelReceived { transaction, .. }) = agent.next_event().await {
                return transaction;
            }
        }
    })
    .await
    .expect("timed out waiting for CANCEL")
}

async fn next_response(handle: &sofia_nta::OutgoingHandle) -> SipMessage {
    timeout(TokioDuration::from_secs(2), handle.next_response())
        .await
        .expect("timed out waiting for response")
        .expect("transaction terminated without response")
}

fn status(message: &SipMessage) -> u16 {
    message.status_line().unwrap().status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_invite_486_generates_automatic_ack() {
    let (server, server_addr) = udp_agent().await;
    let (client, client_addr) = udp_agent().await;

    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "invite-486", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    assert_eq!(incoming.method(), SipMethod::Invite);
    let received_request = incoming.request();
    let via = received_request.vias()[0];
    assert_eq!(
        via.rport,
        Some(client_addr.port().to_string().into_bytes().into()),
        "server must fill RFC 3581 rport"
    );

    incoming.reply(180, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 180);
    incoming.reply(486, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 486);

    let acked = next_ack(&server).await;
    assert_eq!(acked.id(), incoming.id());

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_invite_cancel_produces_cancel_200_and_invite_487() {
    let (server, server_addr) = udp_agent().await;
    let (client, _client_addr) = udp_agent().await;

    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "invite-cancel", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(180, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 180);

    let cancel_outgoing = outgoing.cancel().await.unwrap();
    let cancelled = next_cancel(&server).await;
    assert_eq!(cancelled.id(), incoming.id());
    assert_eq!(status(&next_response(&cancel_outgoing).await), 200);
    assert_eq!(status(&next_response(&outgoing).await), 487);
    next_ack(&server).await;

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_before_provisional_completes_delayed_cancel() {
    let (_server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:nobody@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "cancel-timeout", 1))
        .await
        .unwrap();
    let cancel_outgoing = outgoing.cancel().await.unwrap();

    let invite_response = next_response(&outgoing).await;
    assert_eq!(status(&invite_response), 408);
    assert_eq!(status(&next_response(&cancel_outgoing).await), 481);

    client.shutdown().await;
    _server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_and_tcp_non_invite_transactions_complete() {
    for protocol in [TransportProtocol::Udp, TransportProtocol::Tcp] {
        for (method, cseq) in [
            (SipMethod::Options, 11),
            (SipMethod::Register, 12),
            (SipMethod::Bye, 13),
        ] {
            let (server, server_addr) = agent(protocol).await;
            let (client, _) = agent(protocol).await;
            let transport = match protocol {
                TransportProtocol::Udp => "udp",
                TransportProtocol::Tcp => "tcp",
                _ => unreachable!(),
            };
            let uri = format!("sip:service@{server_addr};transport={transport}");
            let outgoing = client
                .send_request(request(method.clone(), uri, "non-invite", cseq))
                .await
                .unwrap();
            let (incoming, _) = next_incoming(&server).await;
            assert_eq!(incoming.method(), method);
            incoming.reply(200, None).await.unwrap();
            assert_eq!(status(&next_response(&outgoing).await), 200);
            server.shutdown().await;
            client.shutdown().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_invite_successful_response_completes() {
    let (server, server_addr) = tcp_agent().await;
    let (client, _) = tcp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=tcp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "tcp-invite", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(100, None).await.unwrap();
    incoming.reply(180, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 180);
    incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_udp_request_fails_over_to_tcp() {
    let (tcp_server, tcp_addr) = tcp_agent().await;
    let client = NtaAgent::new(test_config()).unwrap();
    client
        .bind_tport(&TpName::new(TransportProtocol::Udp, "127.0.0.1", Some(0)))
        .await
        .unwrap();
    client
        .bind_tport(&TpName::new(TransportProtocol::Tcp, "127.0.0.1", Some(0)))
        .await
        .unwrap();
    let uri = format!("sip:service@{tcp_addr}");
    let mut large = request(SipMethod::Options, uri, "udp-mtu-failover", 1);
    large.body = Bytes::from(vec![b'x'; 1400]);
    large.set_typed_header(
        "Content-Length",
        SipHeaderValue::ContentLength(sofia_msg::ContentLength(1400)),
    );

    let outgoing = client.send_request(large).await.unwrap();
    let (incoming, _) = next_incoming(&tcp_server).await;
    assert_eq!(incoming.transport().protocol, TransportProtocol::Tcp);
    incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);
    tcp_server.shutdown().await;
    client.shutdown().await;
}

fn oversized_options(uri: String, call_id: &str) -> SipMessage {
    let mut large = request(SipMethod::Options, uri, call_id, 1);
    large.body = Bytes::from(vec![b'x'; 1400]);
    large.set_typed_header(
        "Content-Length",
        SipHeaderValue::ContentLength(sofia_msg::ContentLength(1400)),
    );
    large
}

async fn oversize_dns_client(
    domain: &str,
    udp_target: (&str, u16),
    tcp_target: (&str, u16),
) -> NtaAgent {
    let mut records = HashMap::new();
    records.insert(
        (canonical_dns_name(domain), RecordType::Naptr),
        vec![
            RData::Naptr {
                order: 10,
                preference: 10,
                flags: "S".to_owned(),
                services: "SIP+D2U".to_owned(),
                regexp: String::new(),
                replacement: canonical_dns_name(&format!("_sip._udp.{domain}")),
            },
            RData::Naptr {
                order: 10,
                preference: 20,
                flags: "S".to_owned(),
                services: "SIP+D2T".to_owned(),
                regexp: String::new(),
                replacement: canonical_dns_name(&format!("_sip._tcp.{domain}")),
            },
        ],
    );
    records.insert(
        (
            canonical_dns_name(&format!("_sip._udp.{domain}")),
            RecordType::Srv,
        ),
        vec![RData::Srv {
            priority: 1,
            weight: 1,
            port: udp_target.1,
            target: canonical_dns_name(udp_target.0),
        }],
    );
    records.insert(
        (
            canonical_dns_name(&format!("_sip._tcp.{domain}")),
            RecordType::Srv,
        ),
        vec![RData::Srv {
            priority: 1,
            weight: 1,
            port: tcp_target.1,
            target: canonical_dns_name(tcp_target.0),
        }],
    );
    records.insert(
        (canonical_dns_name(udp_target.0), RecordType::A),
        vec![RData::A(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        (canonical_dns_name(tcp_target.0), RecordType::A),
        vec![RData::A(Ipv4Addr::LOCALHOST)],
    );
    let dns_addr = spawn_dns_server(records).await;
    let dns_config = SresConfig::builder()
        .nameserver(dns_addr)
        .timeout(Duration::from_millis(40))
        .attempts(2)
        .inet6(false)
        .build();
    let resolver = SresResolver::new(dns_config).unwrap();
    let client = NtaAgent::with_resolver(test_config(), resolver);
    for protocol in [TransportProtocol::Udp, TransportProtocol::Tcp] {
        client
            .bind_tport(&TpName::new(protocol, "127.0.0.1", Some(0)))
            .await
            .unwrap();
    }
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_request_prefers_tcp_even_when_udp_is_first() {
    let (tcp_server, tcp_addr) = tcp_agent().await;
    let (_udp_sink, udp_addr) = udp_agent().await;
    let client = oversize_dns_client(
        "prefer.example.test",
        ("udp.prefer.example.test", udp_addr.port()),
        ("tcp.prefer.example.test", tcp_addr.port()),
    )
    .await;
    let outgoing = client
        .send_request(oversized_options(
            "sip:service@prefer.example.test".to_owned(),
            "oversized-prefer-tcp",
        ))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&tcp_server).await;
    assert_eq!(incoming.transport().protocol, TransportProtocol::Tcp);
    incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);
    tcp_server.shutdown().await;
    _udp_sink.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_request_retries_udp_after_tcp_failure() {
    let (server, server_addr) = udp_agent().await;
    let closed_tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let closed_tcp_port = closed_tcp.local_addr().unwrap().port();
    drop(closed_tcp);
    let client = oversize_dns_client(
        "tcprefused.example.test",
        ("udp.tcprefused.example.test", server_addr.port()),
        ("tcp.tcprefused.example.test", closed_tcp_port),
    )
    .await;
    let outgoing = client
        .send_request(oversized_options(
            "sip:service@tcprefused.example.test".to_owned(),
            "oversized-tcp-refused",
        ))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    assert_eq!(incoming.transport().protocol, TransportProtocol::Udp);
    incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_request_retries_udp_after_tcp_connect_timeout() {
    let (server, server_addr) = udp_agent().await;
    let mut records = HashMap::new();
    records.insert(
        (
            canonical_dns_name("tcptimeout.example.test"),
            RecordType::Naptr,
        ),
        vec![
            RData::Naptr {
                order: 10,
                preference: 10,
                flags: "S".to_owned(),
                services: "SIP+D2U".to_owned(),
                regexp: String::new(),
                replacement: canonical_dns_name("_sip._udp.tcptimeout.example.test"),
            },
            RData::Naptr {
                order: 10,
                preference: 20,
                flags: "S".to_owned(),
                services: "SIP+D2T".to_owned(),
                regexp: String::new(),
                replacement: canonical_dns_name("_sip._tcp.tcptimeout.example.test"),
            },
        ],
    );
    records.insert(
        (
            canonical_dns_name("_sip._udp.tcptimeout.example.test"),
            RecordType::Srv,
        ),
        vec![RData::Srv {
            priority: 1,
            weight: 1,
            port: server_addr.port(),
            target: canonical_dns_name("udp.tcptimeout.example.test"),
        }],
    );
    records.insert(
        (
            canonical_dns_name("_sip._tcp.tcptimeout.example.test"),
            RecordType::Srv,
        ),
        vec![RData::Srv {
            priority: 1,
            weight: 1,
            port: 9999,
            target: canonical_dns_name("blackhole.tcptimeout.example.test"),
        }],
    );
    records.insert(
        (
            canonical_dns_name("udp.tcptimeout.example.test"),
            RecordType::A,
        ),
        vec![RData::A(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        (
            canonical_dns_name("blackhole.tcptimeout.example.test"),
            RecordType::A,
        ),
        vec![RData::A(Ipv4Addr::new(192, 0, 2, 1))],
    );
    let dns_addr = spawn_dns_server(records).await;
    let dns_config = SresConfig::builder()
        .nameserver(dns_addr)
        .timeout(Duration::from_millis(40))
        .attempts(2)
        .inet6(false)
        .build();
    let resolver = SresResolver::new(dns_config).unwrap();
    let client = NtaAgent::with_resolver(test_config(), resolver);
    for protocol in [TransportProtocol::Udp, TransportProtocol::Tcp] {
        client
            .bind_tport(&TpName::new(protocol, "127.0.0.1", Some(0)))
            .await
            .unwrap();
    }

    let outgoing = client
        .send_request(oversized_options(
            "sip:service@tcptimeout.example.test".to_owned(),
            "oversized-tcp-timeout",
        ))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    assert_eq!(incoming.transport().protocol, TransportProtocol::Udp);
    incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_does_not_wait_for_a_full_event_queue() {
    let mut config = test_config();
    config.event_channel_capacity = 1;
    let (server, server_addr) = agent_with_config(TransportProtocol::Udp, config).await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:service@{server_addr};transport=udp");

    let first = client
        .send_request(request(SipMethod::Options, uri.clone(), "full-queue-1", 1))
        .await
        .unwrap();
    timeout(TokioDuration::from_secs(2), async {
        while server.incoming_transaction_count() == 0 {
            tokio::time::sleep(TokioDuration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(TokioDuration::from_millis(10)).await;

    let second = client
        .send_request(request(SipMethod::Options, uri, "full-queue-2", 2))
        .await
        .unwrap();
    timeout(TokioDuration::from_secs(2), async {
        while server.incoming_transaction_count() < 2 {
            tokio::time::sleep(TokioDuration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();

    timeout(TokioDuration::from_millis(500), server.shutdown())
        .await
        .expect("shutdown must not wait for application event consumption");
    first.terminate().await;
    second.terminate().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timer_f_timeout_synthesizes_408() {
    let (_server, server_addr) = udp_agent().await;
    // Do not answer the request; the server agent remains bound only to avoid
    // ICMP port-unreachable noise on the loopback interface.
    let (client, _) = udp_agent().await;
    let uri = format!("sip:nobody@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Options, uri, "timeout-f", 1))
        .await
        .unwrap();
    let response = next_response(&outgoing).await;
    assert_eq!(status(&response), 408);
    client.shutdown().await;
    _server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timer_b_timeout_synthesizes_408_for_invite() {
    let (_server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:nobody@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "timeout-b", 1))
        .await
        .unwrap();
    let response = next_response(&outgoing).await;
    assert_eq!(status(&response), 408);
    client.shutdown().await;
    _server.shutdown().await;
}

fn manual_udp_request(
    method: SipMethod,
    target: SocketAddr,
    raw: SocketAddr,
    call_id: &str,
    cseq: u32,
) -> String {
    format!(
        "{method} sip:bob@{target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:{};branch=z9hG4bKmanual{cseq}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=manual\r\n\
         To: <sip:bob@{target}>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq} {method}\r\n\
         Content-Length: 0\r\n\r\n",
        raw.port()
    )
}

async fn recv_udp(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = vec![0_u8; 65_535];
    let (len, peer) = timeout(TokioDuration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .expect("timed out waiting for UDP packet")
        .unwrap();
    buffer.truncate(len);
    (buffer, peer)
}

fn wire_bytes(mut message: SipMessage) -> Vec<u8> {
    message.prepare();
    message.encode_prepared().to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timer_e_retransmits_non_invite_over_udp() {
    let raw_server = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let raw_addr = raw_server.local_addr().unwrap();
    let (client, _) = udp_agent().await;
    let uri = format!("sip:service@{raw_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Options, uri, "timer-e", 1))
        .await
        .unwrap();

    let (first, peer) = recv_udp(&raw_server).await;
    let first_message = SipMessage::parse(&first).unwrap();
    let (second, _) = recv_udp(&raw_server).await;
    assert_eq!(
        first, second,
        "Timer E should retransmit the same request bytes"
    );

    let response =
        sofia_nta::stateless::build_response(&first_message, 200, None, None, None).unwrap();
    raw_server
        .send_to(&wire_bytes(response), peer)
        .await
        .unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timer_a_retransmits_invite_over_udp() {
    let raw_server = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let raw_addr = raw_server.local_addr().unwrap();
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{raw_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "timer-a", 1))
        .await
        .unwrap();

    let (first, peer) = recv_udp(&raw_server).await;
    let first_message = SipMessage::parse(&first).unwrap();
    let (second, _) = recv_udp(&raw_server).await;
    assert_eq!(
        first, second,
        "Timer A should retransmit the same INVITE bytes"
    );

    let response =
        sofia_nta::stateless::build_response(&first_message, 200, None, None, None).unwrap();
    raw_server
        .send_to(&wire_bytes(response), peer)
        .await
        .unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timer_g_retransmits_final_invite_response_until_ack() {
    let (server, server_addr) = udp_agent().await;
    let raw_client = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let raw_addr = raw_client.local_addr().unwrap();
    let invite = manual_udp_request(SipMethod::Invite, server_addr, raw_addr, "timer-g", 1);
    raw_client
        .send_to(invite.as_bytes(), server_addr)
        .await
        .unwrap();

    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(486, None).await.unwrap();
    let (first, _) = recv_udp(&raw_client).await;
    assert_eq!(status(&SipMessage::parse(&first).unwrap()), 486);
    let (second, _) = recv_udp(&raw_client).await;
    assert_eq!(
        first, second,
        "Timer G should retransmit the final response"
    );
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_non_invite_is_absorbed_and_response_retransmitted() {
    let (server, server_addr) = udp_agent().await;
    let raw_client = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let raw_addr = raw_client.local_addr().unwrap();
    let options = manual_udp_request(SipMethod::Options, server_addr, raw_addr, "duplicate", 7);
    raw_client
        .send_to(options.as_bytes(), server_addr)
        .await
        .unwrap();

    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(200, None).await.unwrap();
    let (first, _) = recv_udp(&raw_client).await;
    assert_eq!(status(&SipMessage::parse(&first).unwrap()), 200);

    raw_client
        .send_to(options.as_bytes(), server_addr)
        .await
        .unwrap();
    let (second, _) = recv_udp(&raw_client).await;
    assert_eq!(status(&SipMessage::parse(&second).unwrap()), 200);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn merged_invite_receives_482_when_enabled() {
    let mut config = test_config();
    config.merge_482 = true;
    let (server, server_addr) = agent_with_config(TransportProtocol::Udp, config).await;
    let raw_client = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let raw_addr = raw_client.local_addr().unwrap();
    let first = manual_udp_request(SipMethod::Invite, server_addr, raw_addr, "merged", 1);
    raw_client
        .send_to(first.as_bytes(), server_addr)
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    assert_eq!(incoming.method(), SipMethod::Invite);

    let merged = first.replace("z9hG4bKmanual1", "z9hG4bKmerged");
    raw_client
        .send_to(merged.as_bytes(), server_addr)
        .await
        .unwrap();
    let (packet, _) = recv_udp(&raw_client).await;
    assert_eq!(status(&SipMessage::parse(&packet).unwrap()), 482);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extra_100_trying_is_sent_automatically() {
    let mut config = test_config();
    config.extra_100 = true;
    let (server, server_addr) = agent_with_config(TransportProtocol::Udp, config).await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "extra-100", 1))
        .await
        .unwrap();

    let (_incoming, _) = next_incoming(&server).await;
    // pass_100 is false by default, so the transaction layer consumes 100.
    _incoming.reply(180, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 180);
    server.shutdown().await;
    client.shutdown().await;
}

fn add_to_tag(message: &mut SipMessage, tag: &str) {
    let Some(sofia_sip::SipHeader {
        value: SipHeaderValue::To(to),
        ..
    }) = message.header_mut("To")
    else {
        panic!("missing To header");
    };
    to.params.push(format!("tag={tag}").into_bytes().into());
    to.tag = Some(tag.as_bytes().to_vec().into());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dialog_leg_routes_in_dialog_bye_enforces_cseq_and_returns_481() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri.clone(), "dialog", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    let server_leg = server.leg_from_incoming(&incoming).unwrap();

    let server_tag = incoming.to_tag();
    let mut ok = sofia_nta::stateless::build_response(
        &incoming.request(),
        200,
        None,
        None,
        Some(&server_tag),
    )
    .unwrap();
    let contacts =
        Contact::parse_list(format!("<sip:bob@{server_addr};transport=udp>").as_bytes()).unwrap();
    ok.set_typed_header("Contact", SipHeaderValue::Contact(contacts));
    incoming.reply_message(ok).await.unwrap();
    let final_response = next_response(&outgoing).await;
    assert_eq!(status(&final_response), 200);

    let original = outgoing.request();
    let client_leg = Leg::new_dialog(
        original.from().unwrap().clone(),
        final_response.to().unwrap().clone(),
        original.call_id().unwrap().id.clone(),
    );
    if let Some(contact) = final_response.contacts().first() {
        client_leg.set_remote_target(contact);
    }
    client.insert_leg(client_leg.clone());

    // The initial INVITE's CSeq is the baseline of the peer sequence space:
    // reusing it for a different in-dialog method is out of order.
    let mut baseline_stale = client_leg
        .build_request(SipMethod::Options, client.config())
        .unwrap();
    if let Some(sofia_sip::SipHeader {
        value: SipHeaderValue::CSeq(cseq),
        ..
    }) = baseline_stale.header_mut("CSeq")
    {
        cseq.sequence = 1;
    }
    let baseline_stale = client.send_request(baseline_stale).await.unwrap();
    assert_eq!(status(&next_response(&baseline_stale).await), 500);

    let reinvite = client
        .send_leg_request(&client_leg, SipMethod::Invite)
        .await
        .unwrap();
    let (reinvite_incoming, reinvite_leg) = next_incoming(&server).await;
    assert_eq!(reinvite_incoming.method(), SipMethod::Invite);
    assert_eq!(reinvite_leg.unwrap().id(), server_leg.id());
    reinvite_incoming.reply(200, None).await.unwrap();
    let reinvite_response = next_response(&reinvite).await;
    assert_eq!(status(&reinvite_response), 200);
    client
        .send_leg_ack(&client_leg, &reinvite.request(), &reinvite_response)
        .await
        .unwrap();
    next_end_to_end_ack(&server).await;

    let bye = client
        .send_leg_request(&client_leg, SipMethod::Bye)
        .await
        .unwrap();
    let (bye_incoming, bye_leg) = next_incoming(&server).await;
    assert_eq!(bye_incoming.method(), SipMethod::Bye);
    assert!(bye_leg.is_some(), "in-dialog BYE must match the server leg");
    assert_eq!(bye_leg.unwrap().id(), server_leg.id());
    let bye_cseq = bye_incoming.request().cseq().unwrap().sequence;
    bye_incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&bye).await), 200);

    // A lower/equal in-dialog CSeq with a new branch is out of order and is
    // rejected automatically with 500.
    let mut stale = client_leg
        .build_request(SipMethod::Options, client.config())
        .unwrap();
    if let Some(sofia_sip::SipHeader {
        value: SipHeaderValue::CSeq(cseq),
        ..
    }) = stale.header_mut("CSeq")
    {
        cseq.sequence = bye_cseq;
    }
    let stale_outgoing = client.send_request(stale).await.unwrap();
    assert_eq!(status(&next_response(&stale_outgoing).await), 500);

    // A tagged request that matches no leg is an unknown dialog and gets 481.
    let mut unknown = request(SipMethod::Bye, uri, "unknown-dialog", 1);
    add_to_tag(&mut unknown, "no-such-tag");
    let unknown_outgoing = client.send_request(unknown).await.unwrap();
    assert_eq!(status(&next_response(&unknown_outgoing).await), 481);

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destination_leg_accepts_independent_sender_cseq_spaces() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:service@{server_addr};transport=udp");
    let destination = Leg::new_destination(
        sofia_url::Url::parse(&uri).unwrap(),
        Some(SipMethod::Options),
    );
    server.insert_leg(destination);

    for call_id in ["destination-caller-a", "destination-caller-b"] {
        let outgoing = client
            .send_request(request(SipMethod::Options, uri.clone(), call_id, 1))
            .await
            .unwrap();
        let (incoming, leg) = next_incoming(&server).await;
        assert!(leg.is_some(), "request must match the destination leg");
        incoming.reply(200, None).await.unwrap();
        assert_eq!(status(&next_response(&outgoing).await), 200);
    }

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nta_check_helpers_generate_expected_error_responses_over_udp() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;

    async fn exchange(
        client: &NtaAgent,
        server: &NtaAgent,
        message: SipMessage,
        rejection: impl Fn(&SipMessage) -> Option<SipMessage>,
    ) -> u16 {
        let outgoing = client.send_request(message).await.unwrap();
        let (incoming, _) = next_incoming(server).await;
        let rejection = rejection(&incoming.request()).expect("expected validation rejection");
        incoming.reply_message(rejection).await.unwrap();
        status(&next_response(&outgoing).await)
    }

    let uri = format!("sip:bob@{server_addr};transport=udp");
    let mut required = request(SipMethod::Options, uri.clone(), "check-required", 1);
    required.set_typed_header(
        "Require",
        SipHeaderValue::Require(sofia_sip::TokenList {
            items: vec![b"unknown-extension".to_vec().into()],
        }),
    );
    assert_eq!(
        exchange(&client, &server, required, |request| {
            sofia_nta::check_required(request, &[b"timer"])
        })
        .await,
        420
    );

    let method = request(SipMethod::Options, uri.clone(), "check-method", 2);
    assert_eq!(
        exchange(&client, &server, method, |request| {
            sofia_nta::check_method(request, &[SipMethod::Invite])
        })
        .await,
        405
    );

    let mut unsupported_media = request(SipMethod::Invite, uri.clone(), "check-media", 3);
    unsupported_media.set_typed_header(
        "Content-Type",
        SipHeaderValue::ContentType(Box::new(
            sofia_msg::ContentType::parse(b"text/plain").unwrap(),
        )),
    );
    unsupported_media.body = Bytes::from_static(b"not sdp");
    unsupported_media.set_typed_header(
        "Content-Length",
        SipHeaderValue::ContentLength(sofia_msg::ContentLength(7)),
    );
    assert_eq!(
        exchange(&client, &server, unsupported_media, |request| {
            sofia_nta::check_session_content(request, &["application/sdp"])
        })
        .await,
        415
    );

    let mut unacceptable = request(SipMethod::Invite, uri.clone(), "check-accept", 4);
    unacceptable.set_typed_header(
        "Accept",
        SipHeaderValue::Accept(sofia_msg::Accept::parse(b"text/plain").unwrap()),
    );
    assert_eq!(
        exchange(&client, &server, unacceptable, |request| {
            sofia_nta::check_accept(request, &["application/sdp"])
        })
        .await,
        406
    );

    let mut small_session = request(SipMethod::Invite, uri.clone(), "check-session", 5);
    small_session.set_typed_header(
        "Session-Expires",
        SipHeaderValue::SessionExpires(sofia_sip::SessionExpires {
            delta: 10,
            params: Vec::new(),
            refresher: None,
        }),
    );
    assert_eq!(
        exchange(&client, &server, small_session, |request| {
            sofia_nta::check_session_expires(request, 90).rejection
        })
        .await,
        422
    );

    let mut missing_support = request(SipMethod::Invite, uri, "check-supported", 6);
    missing_support.set_typed_header(
        "Supported",
        SipHeaderValue::Supported(sofia_sip::TokenList {
            items: vec![b"outbound".to_vec().into()],
        }),
    );
    assert_eq!(
        exchange(&client, &server, missing_support, |request| {
            sofia_nta::check_supported(request, &[b"timer"])
        })
        .await,
        421
    );

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stateless_agent_still_processes_existing_dialog_statefully() {
    let mut server_config = test_config();
    server_config.stateless = true;
    let (server, server_addr) = agent_with_config(TransportProtocol::Udp, server_config).await;
    let (client, _) = udp_agent().await;

    let leg = Leg::new_dialog(
        addr(&format!("<sip:bob@{server_addr}>;tag=local")),
        addr("<sip:alice@example.com>;tag=remote"),
        b"stateless-dialog".to_vec(),
    );
    server.insert_leg(leg);

    let uri = format!("sip:bob@{server_addr};transport=udp");
    let mut bye = request(SipMethod::Bye, uri, "stateless-dialog", 3);
    bye.set_typed_header(
        "From",
        SipHeaderValue::From(Box::new(addr("<sip:alice@example.com>;tag=remote"))),
    );
    bye.set_typed_header(
        "To",
        SipHeaderValue::To(Box::new(addr(&format!(
            "<sip:bob@{server_addr}>;tag=local"
        )))),
    );
    let outgoing = client.send_request(bye).await.unwrap();

    let event = timeout(TokioDuration::from_secs(2), server.next_event())
        .await
        .expect("timed out waiting for dialog request")
        .expect("server event channel closed");
    match event {
        NtaEvent::IncomingRequest { transaction, leg } => {
            assert!(leg.is_some());
            transaction.reply(200, None).await.unwrap();
        }
        other => panic!("expected stateful dialog request, got {other:?}"),
    }
    assert_eq!(status(&next_response(&outgoing).await), 200);
    server.shutdown().await;
    client.shutdown().await;
}

async fn next_stateless_request(agent: &NtaAgent) -> SipMessage {
    timeout(TokioDuration::from_secs(2), async {
        loop {
            if let Some(NtaEvent::StatelessRequest { request, .. }) = agent.next_event().await {
                return request;
            }
        }
    })
    .await
    .expect("timed out waiting for stateless request")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_controlled_maddr_dns_does_not_stall_dispatch() {
    let blackhole_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let blackhole_addr = blackhole_socket.local_addr().unwrap();
    let (query_tx, mut query_rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buffer = vec![0_u8; 4096];
        while blackhole_socket.recv_from(&mut buffer).await.is_ok() {
            let _ = query_tx.send(());
        }
    });
    let dns_config = SresConfig::builder()
        .nameserver(blackhole_addr)
        .timeout(Duration::from_secs(2))
        .attempts(3)
        .build();
    let resolver = SresResolver::new(dns_config).unwrap();
    let server = NtaAgent::with_resolver(test_config(), resolver);
    let server_handle = server
        .bind_tport(&TpName::new(TransportProtocol::Udp, "127.0.0.1", Some(0)))
        .await
        .unwrap();
    let server_addr = server_handle.local_addr();
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

    let cancel = format!(
        "CANCEL sip:bob@{server_addr} SIP/2.0\r\n\
         Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKcancel;maddr=stall.example.test\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=from\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: dns-stall\r\n\
         CSeq: 1 CANCEL\r\n\
         Content-Length: 0\r\n\r\n"
    );
    sender
        .send_to(cancel.as_bytes(), server_addr)
        .await
        .unwrap();
    timeout(TokioDuration::from_millis(500), query_rx.recv())
        .await
        .expect("maddr DNS lookup never started")
        .expect("DNS notification channel closed");

    let options = format!(
        "OPTIONS sip:bob@{server_addr} SIP/2.0\r\n\
         Via: SIP/2.0/UDP 192.0.2.2:5060;branch=z9hG4bKoptions\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=options\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: after-dns-stall\r\n\
         CSeq: 1 OPTIONS\r\n\
         Content-Length: 0\r\n\r\n"
    );
    sender
        .send_to(options.as_bytes(), server_addr)
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    assert_eq!(
        incoming.request().cseq().unwrap().method,
        SipMethod::Options
    );

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_error_response_dns_lookups_are_bounded() {
    let blackhole_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let blackhole_addr = blackhole_socket.local_addr().unwrap();
    let query_count = Arc::new(AtomicUsize::new(0));
    let counted_queries = Arc::clone(&query_count);
    tokio::spawn(async move {
        let mut buffer = vec![0_u8; 4096];
        while blackhole_socket.recv_from(&mut buffer).await.is_ok() {
            counted_queries.fetch_add(1, Ordering::SeqCst);
        }
    });
    let dns_config = SresConfig::builder()
        .nameserver(blackhole_addr)
        .timeout(Duration::from_secs(10))
        .attempts(1)
        .inet6(false)
        .build();
    let resolver = SresResolver::new(dns_config).unwrap();
    let server = NtaAgent::with_resolver(test_config(), resolver);
    let server_handle = server
        .bind_tport(&TpName::new(TransportProtocol::Udp, "127.0.0.1", Some(0)))
        .await
        .unwrap();
    let server_addr = server_handle.local_addr();
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

    for index in 0..80 {
        let cancel = format!(
            "CANCEL sip:bob@{server_addr} SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKcancel{index};maddr=stall-{index}.example.test\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@example.com>;tag=from{index}\r\n\
             To: <sip:bob@example.com>\r\n\
             Call-ID: bounded-dns-{index}\r\n\
             CSeq: 1 CANCEL\r\n\
             Content-Length: 0\r\n\r\n"
        );
        sender
            .send_to(cancel.as_bytes(), server_addr)
            .await
            .unwrap();
    }

    timeout(TokioDuration::from_secs(1), async {
        while query_count.load(Ordering::SeqCst) < 32 {
            tokio::time::sleep(TokioDuration::from_millis(10)).await;
        }
    })
    .await
    .expect("bounded automatic responses never started their DNS lookups");
    tokio::time::sleep(TokioDuration::from_millis(100)).await;
    assert_eq!(
        query_count.load(Ordering::SeqCst),
        32,
        "pending automatic error responses must be bounded even when each one waits on DNS"
    );

    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stateless_agent_publishes_unmatched_ack_and_cancel_for_forwarding() {
    let mut proxy_config = test_config();
    proxy_config.stateless = true;
    let (proxy, proxy_addr) = agent_with_config(TransportProtocol::Udp, proxy_config).await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{proxy_addr};transport=udp");

    let cancel = request(SipMethod::Cancel, uri.clone(), "stateless-cancel", 1);
    client.msg_tsend(&cancel, None).await.unwrap();
    let forwarded_cancel = next_stateless_request(&proxy).await;
    assert_eq!(forwarded_cancel.cseq().unwrap().method, SipMethod::Cancel);

    let ack = request(SipMethod::Ack, uri, "stateless-ack", 1);
    client.msg_tsend(&ack, None).await.unwrap();
    let forwarded_ack = next_stateless_request(&proxy).await;
    assert_eq!(forwarded_ack.cseq().unwrap().method, SipMethod::Ack);

    proxy.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stateless_proxy_forwards_request_and_strips_via_on_response() {
    let (server, server_addr) = udp_agent().await;
    let mut proxy_config = test_config();
    proxy_config.stateless = true;
    let (proxy, proxy_addr) = agent_with_config(TransportProtocol::Udp, proxy_config).await;

    let mut client_config = test_config();
    client_config.default_proxy =
        Some(sofia_url::Url::parse(&format!("sip:{proxy_addr};transport=udp")).unwrap());
    let client = NtaAgent::new(client_config).unwrap();
    client
        .bind_tport(&TpName::new(TransportProtocol::Udp, "127.0.0.1", Some(0)))
        .await
        .unwrap();

    let target_uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(
            SipMethod::Options,
            target_uri,
            "stateless-proxy",
            1,
        ))
        .await
        .unwrap();

    let stateless_request = timeout(TokioDuration::from_secs(2), async {
        loop {
            if let Some(NtaEvent::StatelessRequest { request, .. }) = proxy.next_event().await {
                break request;
            }
        }
    })
    .await
    .expect("proxy did not receive stateless request");
    proxy.msg_tsend(&stateless_request, None).await.unwrap();

    let (incoming, _) = next_incoming(&server).await;
    assert_eq!(
        incoming.request().vias().len(),
        2,
        "proxy must insert its own Via"
    );
    incoming.reply(200, None).await.unwrap();

    let response = timeout(TokioDuration::from_secs(2), async {
        loop {
            if let Some(NtaEvent::UnhandledResponse {
                response,
                transport,
            }) = proxy.next_event().await
            {
                break (response, transport);
            }
        }
    })
    .await
    .expect("proxy did not receive stateless response");
    proxy
        .msg_tsend(&response.0, Some(response.1))
        .await
        .unwrap();

    let final_response = next_response(&outgoing).await;
    assert_eq!(status(&final_response), 200);
    assert_eq!(
        final_response.vias().len(),
        1,
        "proxy must strip its top Via"
    );

    server.shutdown().await;
    proxy.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reliable_provisional_response_is_acked_by_prack() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let mut invite = request(SipMethod::Invite, uri.clone(), "prack", 1);
    invite.set_typed_header(
        "Supported",
        SipHeaderValue::Supported(sofia_sip::TokenList {
            items: vec![b"100rel".to_vec().into()],
        }),
    );
    let outgoing = client.send_request(invite).await.unwrap();
    let (incoming, _) = next_incoming(&server).await;
    let reliable = incoming.reply_reliable(180, None).await.unwrap();
    assert!(reliable.rseq > 0);

    let provisional = next_response(&outgoing).await;
    assert_eq!(status(&provisional), 180);
    let rseq = match provisional.header("RSeq").map(|header| &header.value) {
        Some(SipHeaderValue::RSeq(value)) => value.0,
        other => panic!("missing RSeq in reliable provisional: {other:?}"),
    };
    assert_eq!(rseq, reliable.rseq);

    let leg = client.leg_from_outgoing(&outgoing, &provisional).unwrap();
    let prack_outgoing = client
        .send_prack(&leg, &outgoing, &provisional)
        .await
        .unwrap();
    let prack_cseq = prack_outgoing.request().cseq().unwrap().sequence;
    assert_eq!(prack_cseq, 2, "first in-dialog PRACK follows INVITE CSeq 1");
    let (prack_incoming, _) = next_incoming(&server).await;
    assert_eq!(prack_incoming.method(), SipMethod::Prack);
    prack_incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&prack_outgoing).await), 200);
    assert!(incoming.reliable_acknowledged(reliable.rseq));

    incoming.reply(200, None).await.unwrap();
    let final_response = next_response(&outgoing).await;
    assert_eq!(status(&final_response), 200);

    // Confirming the dialog from the 2xx must not reset sequence state that
    // the early dialog already advanced with PRACK.
    let confirmed_leg = client
        .leg_from_outgoing(&outgoing, &final_response)
        .unwrap();
    assert_eq!(confirmed_leg.local_cseq(), leg.local_cseq());
    let bye = confirmed_leg
        .build_request(SipMethod::Bye, client.config())
        .unwrap();
    assert!(
        bye.cseq().unwrap().sequence > prack_cseq,
        "first confirmed-dialog BYE must use a fresh CSeq"
    );

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_ack_reuses_registered_dialog_route_set() {
    let mut proxy_config = test_config();
    proxy_config.stateless = true;
    let (proxy, proxy_addr) = agent_with_config(TransportProtocol::Udp, proxy_config).await;
    let (client, _) = udp_agent().await;

    let target = "sip:bob@192.0.2.1;transport=udp".to_owned();
    let leg = Leg::new_dialog(
        addr("<sip:alice@example.com>;tag=local"),
        addr("<sip:bob@example.com>;tag=remote"),
        b"ack-route".to_vec(),
    );
    leg.client_route(
        &[NameAddr::parse(format!("<sip:{proxy_addr};lr>").as_bytes()).unwrap()],
        Some(sofia_url::Url::parse(&target).unwrap()),
    );
    client.insert_leg(leg);

    let mut invite = request(SipMethod::Invite, target, "ack-route", 7);
    invite.set_typed_header(
        "From",
        SipHeaderValue::From(Box::new(addr("<sip:alice@example.com>;tag=local"))),
    );
    invite.set_typed_header(
        "To",
        SipHeaderValue::To(Box::new(addr("<sip:bob@example.com>;tag=remote"))),
    );
    invite.set_typed_header(
        "Via",
        SipHeaderValue::Via(
            Via::parse_list(b"SIP/2.0/UDP client.example;branch=z9hG4bKinvite").unwrap(),
        ),
    );
    let response =
        sofia_nta::stateless::build_response(&invite, 200, None, None, Some("remote")).unwrap();

    client.send_ack(&invite, &response).await.unwrap();
    let forwarded_ack = next_stateless_request(&proxy).await;
    assert_eq!(forwarded_ack.cseq().unwrap().method, SipMethod::Ack);
    assert!(
        !forwarded_ack.routes().is_empty(),
        "ACK must retain the dialog route set when traversing the proxy"
    );

    proxy.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_ack_uses_refreshed_contact_for_registered_dialog() {
    let mut observer_config = test_config();
    observer_config.stateless = true;
    let (observer, observer_addr) =
        agent_with_config(TransportProtocol::Udp, observer_config).await;
    let (client, _) = udp_agent().await;

    let old_target = "sip:bob@192.0.2.1;transport=udp".to_owned();
    let leg = Leg::new_dialog(
        addr("<sip:alice@example.com>;tag=local"),
        addr("<sip:bob@example.com>;tag=remote"),
        b"ack-target-refresh".to_vec(),
    );
    leg.client_route(&[], Some(sofia_url::Url::parse(&old_target).unwrap()));
    client.insert_leg(leg);

    let mut invite = request(SipMethod::Invite, old_target, "ack-target-refresh", 9);
    invite.set_typed_header(
        "From",
        SipHeaderValue::From(Box::new(addr("<sip:alice@example.com>;tag=local"))),
    );
    invite.set_typed_header(
        "To",
        SipHeaderValue::To(Box::new(addr("<sip:bob@example.com>;tag=remote"))),
    );
    invite.set_typed_header(
        "Via",
        SipHeaderValue::Via(
            Via::parse_list(b"SIP/2.0/UDP client.example;branch=z9hG4bKinvite").unwrap(),
        ),
    );
    let mut response =
        sofia_nta::stateless::build_response(&invite, 200, None, None, Some("remote")).unwrap();
    let contacts =
        Contact::parse_list(format!("<sip:bob@{observer_addr};transport=udp>").as_bytes()).unwrap();
    response.set_typed_header("Contact", SipHeaderValue::Contact(contacts));

    client.send_ack(&invite, &response).await.unwrap();
    let ack = next_stateless_request(&observer).await;
    assert_eq!(ack.cseq().unwrap().method, SipMethod::Ack);

    observer.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retransmitted_initial_2xx_does_not_roll_back_target_refresh() {
    let (initial_peer, initial_addr) = udp_agent().await;
    let (refreshed_peer, refreshed_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;

    let initial_target = format!("sip:bob@{initial_addr};transport=udp");
    let refreshed_target = format!("sip:bob@{refreshed_addr};transport=udp");
    let leg = Leg::new_dialog(
        addr("<sip:alice@example.com>;tag=local"),
        addr("<sip:bob@example.com>;tag=remote"),
        b"ack-stale-target".to_vec(),
    );
    leg.set_local_cseq(1);
    leg.client_route(&[], Some(sofia_url::Url::parse(&initial_target).unwrap()));
    client.insert_leg(leg.clone());

    let mut initial_invite = request(
        SipMethod::Invite,
        initial_target.clone(),
        "ack-stale-target",
        1,
    );
    initial_invite.set_typed_header(
        "From",
        SipHeaderValue::From(Box::new(addr("<sip:alice@example.com>;tag=local"))),
    );
    initial_invite.set_typed_header(
        "Via",
        SipHeaderValue::Via(
            Via::parse_list(b"SIP/2.0/UDP client.example;branch=z9hG4bKinitial").unwrap(),
        ),
    );
    let mut initial_response =
        sofia_nta::stateless::build_response(&initial_invite, 200, None, None, Some("remote"))
            .unwrap();
    initial_response.set_typed_header(
        "Contact",
        SipHeaderValue::Contact(
            Contact::parse_list(format!("<sip:bob@{initial_addr};transport=udp>").as_bytes())
                .unwrap(),
        ),
    );

    let mut reinvite = request(
        SipMethod::Invite,
        initial_target.clone(),
        "ack-stale-target",
        2,
    );
    reinvite.set_typed_header(
        "From",
        SipHeaderValue::From(Box::new(addr("<sip:alice@example.com>;tag=local"))),
    );
    reinvite.set_typed_header(
        "To",
        SipHeaderValue::To(Box::new(addr("<sip:bob@example.com>;tag=remote"))),
    );
    reinvite.set_typed_header(
        "Via",
        SipHeaderValue::Via(
            Via::parse_list(b"SIP/2.0/UDP client.example;branch=z9hG4bKrefresh").unwrap(),
        ),
    );
    let mut refresh_response =
        sofia_nta::stateless::build_response(&reinvite, 200, None, None, Some("remote")).unwrap();
    refresh_response.set_typed_header(
        "Contact",
        SipHeaderValue::Contact(
            Contact::parse_list(format!("<sip:bob@{refreshed_addr};transport=udp>").as_bytes())
                .unwrap(),
        ),
    );

    client.send_ack(&reinvite, &refresh_response).await.unwrap();
    assert_eq!(
        leg.remote_target().unwrap().to_string(),
        refreshed_target,
        "target-refresh 2xx must install the refreshed Contact"
    );

    client
        .send_ack(&initial_invite, &initial_response)
        .await
        .unwrap();
    assert_eq!(
        leg.remote_target().unwrap().to_string(),
        refreshed_target,
        "retransmitted initial 2xx must not roll back the refreshed target"
    );

    initial_peer.shutdown().await;
    refreshed_peer.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn final_response_without_record_route_replaces_early_routes() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "route-refresh", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    let tag = incoming.to_tag();

    let mut ringing =
        sofia_nta::stateless::build_response(&incoming.request(), 180, None, None, Some(&tag))
            .unwrap();
    ringing.set_typed_header(
        "Record-Route",
        SipHeaderValue::RecordRoute(vec![NameAddr::parse(b"<sip:proxy.example;lr>").unwrap()]),
    );
    incoming.reply_message(ringing).await.unwrap();
    let provisional = next_response(&outgoing).await;
    let early_leg = client.leg_from_outgoing(&outgoing, &provisional).unwrap();
    assert_eq!(early_leg.route_set().len(), 1);

    let mut ok =
        sofia_nta::stateless::build_response(&incoming.request(), 200, None, None, Some(&tag))
            .unwrap();
    let contacts =
        Contact::parse_list(format!("<sip:bob@{server_addr};transport=udp>").as_bytes()).unwrap();
    ok.set_typed_header("Contact", SipHeaderValue::Contact(contacts));
    incoming.reply_message(ok).await.unwrap();
    let final_response = next_response(&outgoing).await;
    let confirmed_leg = client
        .leg_from_outgoing(&outgoing, &final_response)
        .unwrap();
    assert!(
        confirmed_leg.route_set().is_empty(),
        "the dialog-creating 2xx without Record-Route must replace the provisional route set"
    );

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_dialog_contact_refresh_without_record_route_preserves_route_set() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let initial = client
        .send_request(request(
            SipMethod::Invite,
            uri.clone(),
            "in-dialog-route-refresh",
            1,
        ))
        .await
        .unwrap();
    let (initial_incoming, _) = next_incoming(&server).await;
    server.leg_from_incoming(&initial_incoming).unwrap();
    initial_incoming.reply(200, None).await.unwrap();
    let initial_final = next_response(&initial).await;
    let client_leg = client.leg_from_outgoing(&initial, &initial_final).unwrap();
    client_leg.client_route(
        &[NameAddr::parse(format!("<sip:{server_addr};transport=udp;lr>").as_bytes()).unwrap()],
        Some(sofia_url::Url::parse(&uri).unwrap()),
    );

    let reinvite = client
        .send_leg_request(&client_leg, SipMethod::Invite)
        .await
        .unwrap();
    let (reinvite_incoming, _) = next_incoming(&server).await;
    assert_eq!(reinvite_incoming.method(), SipMethod::Invite);
    let mut ok =
        sofia_nta::stateless::build_response(&reinvite_incoming.request(), 200, None, None, None)
            .unwrap();
    let contacts =
        Contact::parse_list(format!("<sip:bob@{server_addr};transport=udp>").as_bytes()).unwrap();
    ok.set_typed_header("Contact", SipHeaderValue::Contact(contacts));
    reinvite_incoming.reply_message(ok).await.unwrap();
    let final_response = next_response(&reinvite).await;
    let refreshed_leg = client
        .leg_from_outgoing(&reinvite, &final_response)
        .unwrap();
    assert_eq!(
        refreshed_leg.route_set().len(),
        1,
        "an in-dialog Contact refresh without Record-Route must preserve the confirmed route set"
    );

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn precious_reliable_provisional_delays_2xx_until_prack() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(invite_with_100rel(uri, "precious-prack"))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;

    let mut reliable_response = sofia_nta::stateless::build_response(
        &incoming.request(),
        180,
        None,
        Some("sofia-nta-test"),
        Some(&incoming.to_tag()),
    )
    .unwrap();
    reliable_response.set_typed_header(
        "Content-Type",
        SipHeaderValue::ContentType(Box::new(
            sofia_msg::ContentType::parse(b"application/sdp").unwrap(),
        )),
    );
    reliable_response.body = Bytes::from_static(b"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\n");
    reliable_response.set_typed_header(
        "Content-Length",
        SipHeaderValue::ContentLength(
            sofia_msg::ContentLength(reliable_response.body.len() as u32),
        ),
    );
    incoming
        .reply_reliable_message(reliable_response)
        .await
        .unwrap();

    let provisional = next_response(&outgoing).await;
    assert_eq!(status(&provisional), 180);
    assert!(!provisional.body.is_empty());

    // The 2xx is accepted by the transaction layer but must not reach the UAC
    // while the reliable provisional carrying a session description is
    // unacknowledged.
    incoming.reply(200, None).await.unwrap();
    assert!(
        timeout(TokioDuration::from_millis(60), async {
            loop {
                if status(&next_response(&outgoing).await) >= 200 {
                    break;
                }
            }
        })
        .await
        .is_err(),
        "2xx must be delayed until the precious reliable provisional is PRACKed"
    );

    let leg = client.leg_from_outgoing(&outgoing, &provisional).unwrap();
    let prack_outgoing = client
        .send_prack(&leg, &outgoing, &provisional)
        .await
        .unwrap();
    let (prack_incoming, _) = next_incoming(&server).await;
    assert_eq!(prack_incoming.method(), SipMethod::Prack);
    prack_incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&prack_outgoing).await), 200);

    let final_response = loop {
        let response = next_response(&outgoing).await;
        if status(&response) >= 200 {
            break response;
        }
    };
    assert_eq!(status(&final_response), 200);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc3263_503_failover_moves_from_udp_to_tcp_and_rekeys_branch() {
    // Bind TCP first, then use the same numeric port for a UDP endpoint that
    // answers 503. A numeric SIP URI without transport resolves to UDP then TCP.
    let (tcp_server, tcp_addr) = tcp_agent().await;
    let udp_503 = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, tcp_addr.port()))
        .await
        .unwrap();
    let udp_task = tokio::spawn(async move {
        let (packet, peer) = recv_udp(&udp_503).await;
        let request = SipMessage::parse(&packet).unwrap();
        let response =
            sofia_nta::stateless::build_response(&request, 503, None, None, None).unwrap();
        udp_503.send_to(&wire_bytes(response), peer).await.unwrap();
    });

    let client = NtaAgent::new(test_config()).unwrap();
    client
        .bind_tport(&TpName::new(TransportProtocol::Udp, "127.0.0.1", Some(0)))
        .await
        .unwrap();
    client
        .bind_tport(&TpName::new(TransportProtocol::Tcp, "127.0.0.1", Some(0)))
        .await
        .unwrap();

    let uri = format!("sip:bob@127.0.0.1:{}", tcp_addr.port());
    let outgoing = client
        .send_request(request(SipMethod::Options, uri, "failover-503", 1))
        .await
        .unwrap();
    let initial_branch = outgoing.branch();
    udp_task.await.unwrap();

    let (incoming, _) = next_incoming(&tcp_server).await;
    incoming.reply(200, None).await.unwrap();

    let mut saw_failover = false;
    let final_response = timeout(TokioDuration::from_secs(2), async {
        loop {
            match outgoing.next_event().await.expect("event stream closed") {
                OutgoingEvent::Failover { from, to } => {
                    assert_eq!(from.protocol, TransportProtocol::Udp);
                    assert_eq!(to.protocol, TransportProtocol::Tcp);
                    saw_failover = true;
                }
                OutgoingEvent::Response { response, target } => {
                    assert_eq!(target.unwrap().protocol, TransportProtocol::Tcp);
                    break response;
                }
                OutgoingEvent::TransportError { .. } => {}
                OutgoingEvent::Terminated { .. } => {
                    panic!("transaction terminated before final response")
                }
            }
        }
    })
    .await
    .expect("timed out waiting for failover final response");
    assert!(saw_failover);
    assert_eq!(status(&final_response), 200);
    assert_ne!(
        outgoing.branch(),
        initial_branch,
        "503 failover must use a fresh branch"
    );

    tcp_server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_invite_success_allows_end_to_end_ack() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "udp-invite-200", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    let _server_leg = server.leg_from_incoming(&incoming).unwrap();
    incoming.reply(100, None).await.unwrap();
    incoming.reply(180, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 180);
    incoming.reply(200, None).await.unwrap();
    let final_response = next_response(&outgoing).await;
    assert_eq!(status(&final_response), 200);

    client
        .send_ack(&outgoing.request(), &final_response)
        .await
        .unwrap();
    let ack = next_end_to_end_ack(&server).await;
    assert_eq!(ack.cseq().unwrap().method, SipMethod::Ack);
    let invite_branch = outgoing.request().vias()[0].branch.clone();
    assert_ne!(ack.vias()[0].branch, invite_branch);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end_ack_uses_response_contact_target() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let ack_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ack_addr = ack_socket.local_addr().unwrap();
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "ack-contact-target", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(180, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 180);

    let mut ok = sofia_nta::stateless::build_response(
        &incoming.request(),
        200,
        None,
        None,
        Some(&incoming.to_tag()),
    )
    .unwrap();
    let contacts =
        Contact::parse_list(format!("<sip:bob@{ack_addr};transport=udp>").as_bytes()).unwrap();
    ok.set_typed_header("Contact", SipHeaderValue::Contact(contacts));
    incoming.reply_message(ok).await.unwrap();
    let final_response = next_response(&outgoing).await;
    assert_eq!(status(&final_response), 200);

    client
        .send_ack(&outgoing.request(), &final_response)
        .await
        .unwrap();
    let mut buffer = vec![0_u8; 4096];
    let (len, _) = timeout(
        TokioDuration::from_secs(2),
        ack_socket.recv_from(&mut buffer),
    )
    .await
    .expect("timed out waiting for ACK at the response Contact target")
    .unwrap();
    let wire = String::from_utf8_lossy(&buffer[..len]);
    assert!(
        wire.starts_with(&format!("ACK sip:bob@{ack_addr}")),
        "ACK must be routed to the response Contact target: {wire}"
    );

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_before_provisional_is_delayed_until_first_provisional() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "delayed-cancel", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;

    // RFC 3261 does not permit sending CANCEL before a provisional response;
    // the transaction layer creates the CANCEL transaction but holds it.
    let cancel_outgoing = outgoing.cancel().await.unwrap();
    assert!(
        timeout(TokioDuration::from_millis(60), next_cancel(&server))
            .await
            .is_err(),
        "CANCEL must not be sent before a provisional response"
    );

    incoming.reply(180, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 180);
    next_cancel(&server).await;
    assert_eq!(status(&next_response(&cancel_outgoing).await), 200);
    let final_invite_response = loop {
        let response = next_response(&outgoing).await;
        if status(&response) >= 200 {
            break response;
        }
    };
    assert_eq!(status(&final_invite_response), 487);
    server.shutdown().await;
    client.shutdown().await;
}

fn invite_with_100rel(uri: String, call_id: &str) -> SipMessage {
    let mut invite = request(SipMethod::Invite, uri, call_id, 1);
    invite.set_typed_header(
        "Supported",
        SipHeaderValue::Supported(sofia_sip::TokenList {
            items: vec![b"100rel".to_vec().into()],
        }),
    );
    invite
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reply_message_completes_mandatory_response_headers() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Options, uri, "complete-response", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming
        .reply_message(SipMessage::response(200, None))
        .await
        .unwrap();
    let response = next_response(&outgoing).await;
    assert_eq!(status(&response), 200);
    assert!(!response.vias().is_empty());
    assert!(response.from().is_some());
    assert!(response.to().is_some());
    assert!(response.call_id().is_some());
    assert!(response.cseq().is_some());
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_100rel_config_adds_supported_token() {
    let mut client_config = test_config();
    client_config.invite_100rel = true;
    let (client, _) = agent_with_config(TransportProtocol::Udp, client_config).await;
    let (server, server_addr) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "offer-100rel", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    assert!(incoming.request().headers_named("Supported").any(|header| {
        match &header.value {
            SipHeaderValue::Supported(list) => list
                .items
                .iter()
                .any(|item| item.eq_ignore_ascii_case(b"100rel")),
            _ => false,
        }
    }));
    incoming.reply(486, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 486);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn require_100rel_promotes_ordinary_provisional_to_reliable() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let mut invite = request(SipMethod::Invite, uri, "require-100rel", 1);
    invite.set_typed_header(
        "Require",
        SipHeaderValue::Require(sofia_sip::TokenList {
            items: vec![b"100rel".to_vec().into()],
        }),
    );
    let outgoing = client.send_request(invite).await.unwrap();
    let (incoming, _) = next_incoming(&server).await;

    // Even though the application used the ordinary reply API, Require:
    // 100rel makes the transaction layer add RSeq/Require and manage PRACK.
    incoming.reply(180, None).await.unwrap();
    let provisional = next_response(&outgoing).await;
    assert_eq!(status(&provisional), 180);
    assert!(matches!(
        provisional.header("RSeq").map(|header| &header.value),
        Some(SipHeaderValue::RSeq(_))
    ));
    assert!(requires_header_token(&provisional, "100rel"));

    let leg = client.leg_from_outgoing(&outgoing, &provisional).unwrap();
    let prack_outgoing = client
        .send_prack(&leg, &outgoing, &provisional)
        .await
        .unwrap();
    let (prack_incoming, _) = next_incoming(&server).await;
    prack_incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&prack_outgoing).await), 200);

    incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);
    server.shutdown().await;
    client.shutdown().await;
}

fn requires_header_token(message: &SipMessage, token: &str) -> bool {
    message
        .headers_named("Require")
        .any(|header| match &header.value {
            SipHeaderValue::Require(list) => list
                .items
                .iter()
                .any(|item| item.eq_ignore_ascii_case(token.as_bytes())),
            _ => false,
        })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reliable_provisional_requires_peer_100rel_support() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "prack-unsupported", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    assert!(incoming.reply_reliable(180, None).await.is_err());
    incoming.reply(486, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 486);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_discards_prack_delayed_2xx_and_completes_with_487() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(invite_with_100rel(uri, "precious-cancel"))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;

    let mut reliable_response = sofia_nta::stateless::build_response(
        &incoming.request(),
        180,
        None,
        Some("sofia-nta-test"),
        Some(&incoming.to_tag()),
    )
    .unwrap();
    reliable_response.set_typed_header(
        "Content-Type",
        SipHeaderValue::ContentType(Box::new(
            sofia_msg::ContentType::parse(b"application/sdp").unwrap(),
        )),
    );
    reliable_response.body = Bytes::from_static(b"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\n");
    reliable_response.set_typed_header(
        "Content-Length",
        SipHeaderValue::ContentLength(
            sofia_msg::ContentLength(reliable_response.body.len() as u32),
        ),
    );
    incoming
        .reply_reliable_message(reliable_response)
        .await
        .unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 180);

    // The 2xx is queued behind the unacknowledged precious provisional. A
    // CANCEL arriving in that window must win because no final response has
    // actually been transmitted yet.
    incoming.reply(200, None).await.unwrap();
    let cancel_outgoing = outgoing.cancel().await.unwrap();
    next_cancel(&server).await;
    assert_eq!(status(&next_response(&cancel_outgoing).await), 200);
    assert_eq!(status(&next_response(&outgoing).await), 487);
    next_ack(&server).await;

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reliable_provisional_responses_are_sent_in_order_after_prack() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(invite_with_100rel(uri, "prack-order"))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    let first_reliable = incoming.reply_reliable(180, None).await.unwrap();
    let second_reliable = incoming.reply_reliable(183, None).await.unwrap();
    assert!(second_reliable.rseq > first_reliable.rseq);

    let first = loop {
        let response = next_response(&outgoing).await;
        if status(&response) == 180 {
            break response;
        }
    };
    let first_rseq = match first.header("RSeq").map(|header| &header.value) {
        Some(SipHeaderValue::RSeq(value)) => value.0,
        other => panic!("missing first RSeq: {other:?}"),
    };
    assert_eq!(first_rseq, first_reliable.rseq);

    let leg = client.leg_from_outgoing(&outgoing, &first).unwrap();
    let prack_outgoing = client.send_prack(&leg, &outgoing, &first).await.unwrap();
    let (prack_incoming, _) = next_incoming(&server).await;
    assert_eq!(prack_incoming.method(), SipMethod::Prack);
    prack_incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&prack_outgoing).await), 200);

    let second = loop {
        let response = next_response(&outgoing).await;
        if status(&response) == 183 {
            break response;
        }
    };
    let second_rseq = match second.header("RSeq").map(|header| &header.value) {
        Some(SipHeaderValue::RSeq(value)) => value.0,
        other => panic!("missing second RSeq: {other:?}"),
    };
    assert_eq!(second_rseq, second_reliable.rseq);

    incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);
    server.shutdown().await;
    client.shutdown().await;
}

fn canonical_dns_name(name: &str) -> String {
    let trimmed = name.trim_end_matches('.').to_ascii_lowercase();
    format!("{trimmed}.")
}

async fn spawn_dns_server(records: HashMap<(String, RecordType), Vec<RData>>) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0_u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                continue;
            };
            let Ok(query) = Packet::decode(&buffer[..len]) else {
                continue;
            };
            let mut answers = Vec::new();
            for question in &query.questions {
                let key = (canonical_dns_name(&question.name), question.qtype);
                if let Some(rdatas) = records.get(&key) {
                    answers.extend(
                        rdatas
                            .iter()
                            .cloned()
                            .map(|data| ResourceRecord::new(question.name.clone(), 30, data)),
                    );
                }
            }
            let response = Packet {
                header: Header::response_for(&query.header),
                questions: query.questions,
                answers,
                authorities: Vec::new(),
                additionals: Vec::new(),
            };
            if let Ok(encoded) = response.encode() {
                let _ = socket.send_to(&encoded, peer).await;
            }
        }
    });
    address
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc3263_naptr_srv_a_resolution_reaches_udp_server() {
    let (server, server_addr) = udp_agent().await;
    let mut records = HashMap::new();
    records.insert(
        (canonical_dns_name("example.test"), RecordType::Naptr),
        vec![RData::Naptr {
            order: 10,
            preference: 20,
            flags: "S".to_owned(),
            services: "SIP+D2U".to_owned(),
            regexp: String::new(),
            replacement: canonical_dns_name("_sip._udp.example.test"),
        }],
    );
    records.insert(
        (
            canonical_dns_name("_sip._udp.example.test"),
            RecordType::Srv,
        ),
        vec![RData::Srv {
            priority: 1,
            weight: 1,
            port: server_addr.port(),
            target: canonical_dns_name("server.example.test"),
        }],
    );
    records.insert(
        (canonical_dns_name("server.example.test"), RecordType::A),
        vec![RData::A(Ipv4Addr::LOCALHOST)],
    );
    let dns_addr = spawn_dns_server(records).await;

    let dns_config = SresConfig::builder()
        .nameserver(dns_addr)
        .timeout(Duration::from_millis(40))
        .attempts(2)
        .inet6(false)
        .build();
    let resolver = SresResolver::new(dns_config).unwrap();
    let client = NtaAgent::with_resolver(test_config(), resolver);
    client
        .bind_tport(&TpName::new(TransportProtocol::Udp, "127.0.0.1", Some(0)))
        .await
        .unwrap();

    let outgoing = client
        .send_request(request(
            SipMethod::Options,
            "sip:service@example.test".to_owned(),
            "rfc3263-dns",
            1,
        ))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv4_only_agent_skips_ipv6_answers_and_uses_ipv4() {
    let (server, server_addr) = udp_agent().await;
    let host = "family.example.test";
    let mut records = HashMap::new();
    records.insert(
        (canonical_dns_name(host), RecordType::Aaaa),
        vec![RData::Aaaa(Ipv6Addr::LOCALHOST)],
    );
    records.insert(
        (canonical_dns_name(host), RecordType::A),
        vec![RData::A(Ipv4Addr::LOCALHOST)],
    );
    let dns_addr = spawn_dns_server(records).await;
    let dns_config = SresConfig::builder()
        .nameserver(dns_addr)
        .timeout(Duration::from_millis(40))
        .attempts(2)
        .build();
    let resolver = SresResolver::new(dns_config).unwrap();
    let client = NtaAgent::with_resolver(test_config(), resolver);
    client
        .bind_tport(&TpName::new(TransportProtocol::Udp, "127.0.0.1", Some(0)))
        .await
        .unwrap();

    let outgoing = client
        .send_request(request(
            SipMethod::Options,
            format!("sip:service@{host}:{};transport=udp", server_addr.port()),
            "ipv4-filter",
            1,
        ))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_failover_can_use_ipv6_backup_with_ipv4_listener() {
    let (bad_server, bad_addr) = tcp_agent().await;
    let good_server = NtaAgent::new(test_config()).unwrap();
    let good_bind = good_server
        .bind_tport(&TpName::new(TransportProtocol::Tcp, "[::1]", Some(0)))
        .await;
    let Ok(good_handle) = good_bind else {
        bad_server.shutdown().await;
        good_server.shutdown().await;
        return;
    };
    let good_addr = good_handle.local_addr();

    let mut records = HashMap::new();
    records.insert(
        (canonical_dns_name("example.test"), RecordType::Naptr),
        vec![RData::Naptr {
            order: 10,
            preference: 10,
            flags: "S".to_owned(),
            services: "SIP+D2T".to_owned(),
            regexp: String::new(),
            replacement: canonical_dns_name("_sip._tcp.example.test"),
        }],
    );
    records.insert(
        (
            canonical_dns_name("_sip._tcp.example.test"),
            RecordType::Srv,
        ),
        vec![
            RData::Srv {
                priority: 1,
                weight: 1,
                port: bad_addr.port(),
                target: canonical_dns_name("bad.example.test"),
            },
            RData::Srv {
                priority: 2,
                weight: 1,
                port: good_addr.port(),
                target: canonical_dns_name("good.example.test"),
            },
        ],
    );
    records.insert(
        (canonical_dns_name("bad.example.test"), RecordType::A),
        vec![RData::A(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        (canonical_dns_name("good.example.test"), RecordType::Aaaa),
        vec![RData::Aaaa(Ipv6Addr::LOCALHOST)],
    );
    let dns_addr = spawn_dns_server(records).await;
    let dns_config = SresConfig::builder()
        .nameserver(dns_addr)
        .timeout(Duration::from_millis(40))
        .attempts(2)
        .build();
    let resolver = SresResolver::new(dns_config).unwrap();
    let client = NtaAgent::with_resolver(test_config(), resolver);
    client
        .bind_tport(&TpName::new(TransportProtocol::Tcp, "127.0.0.1", Some(0)))
        .await
        .unwrap();

    let outgoing = client
        .send_request(request(
            SipMethod::Options,
            "sip:service@example.test".to_owned(),
            "tcp-family-failover",
            1,
        ))
        .await
        .unwrap();
    let (bad_incoming, _) = next_incoming(&bad_server).await;
    bad_incoming.reply(503, None).await.unwrap();
    let (good_incoming, _) = next_incoming(&good_server).await;
    good_incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);

    bad_server.shutdown().await;
    good_server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unroutable_ipv6_tcp_target_does_not_block_ipv4_failover() {
    let (server, server_addr) = tcp_agent().await;
    let unroutable: Ipv6Addr = "fe80::1".parse().unwrap();
    let mut records = HashMap::new();
    records.insert(
        (canonical_dns_name("example.test"), RecordType::Naptr),
        vec![RData::Naptr {
            order: 10,
            preference: 10,
            flags: "S".to_owned(),
            services: "SIP+D2T".to_owned(),
            regexp: String::new(),
            replacement: canonical_dns_name("_sip._tcp.example.test"),
        }],
    );
    records.insert(
        (
            canonical_dns_name("_sip._tcp.example.test"),
            RecordType::Srv,
        ),
        vec![
            RData::Srv {
                priority: 1,
                weight: 1,
                port: 5060,
                target: canonical_dns_name("bad.example.test"),
            },
            RData::Srv {
                priority: 2,
                weight: 1,
                port: server_addr.port(),
                target: canonical_dns_name("good.example.test"),
            },
        ],
    );
    records.insert(
        (canonical_dns_name("bad.example.test"), RecordType::Aaaa),
        vec![RData::Aaaa(unroutable)],
    );
    records.insert(
        (canonical_dns_name("good.example.test"), RecordType::A),
        vec![RData::A(Ipv4Addr::LOCALHOST)],
    );
    let dns_addr = spawn_dns_server(records).await;
    let dns_config = SresConfig::builder()
        .nameserver(dns_addr)
        .timeout(Duration::from_millis(40))
        .attempts(2)
        .build();
    let resolver = SresResolver::new(dns_config).unwrap();
    let client = NtaAgent::with_resolver(test_config(), resolver);
    client
        .bind_tport(&TpName::new(TransportProtocol::Tcp, "0.0.0.0", Some(0)))
        .await
        .unwrap();

    let outgoing = client
        .send_request(request(
            SipMethod::Options,
            "sip:service@example.test".to_owned(),
            "unroutable-ipv6-failover",
            1,
        ))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(200, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 200);

    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc3263_transport_error_failover_uses_next_naptr_target() {
    let (server, server_addr) = udp_agent().await;
    let closed_tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let closed_tcp_port = closed_tcp.local_addr().unwrap().port();
    drop(closed_tcp);

    let mut records = HashMap::new();
    records.insert(
        (canonical_dns_name("example.test"), RecordType::Naptr),
        vec![
            RData::Naptr {
                order: 10,
                preference: 10,
                flags: "S".to_owned(),
                services: "SIP+D2T".to_owned(),
                regexp: String::new(),
                replacement: canonical_dns_name("_sip._tcp.example.test"),
            },
            RData::Naptr {
                order: 10,
                preference: 20,
                flags: "S".to_owned(),
                services: "SIP+D2U".to_owned(),
                regexp: String::new(),
                replacement: canonical_dns_name("_sip._udp.example.test"),
            },
        ],
    );
    records.insert(
        (
            canonical_dns_name("_sip._tcp.example.test"),
            RecordType::Srv,
        ),
        vec![RData::Srv {
            priority: 1,
            weight: 1,
            port: closed_tcp_port,
            target: canonical_dns_name("server.example.test"),
        }],
    );
    records.insert(
        (
            canonical_dns_name("_sip._udp.example.test"),
            RecordType::Srv,
        ),
        vec![RData::Srv {
            priority: 1,
            weight: 1,
            port: server_addr.port(),
            target: canonical_dns_name("server.example.test"),
        }],
    );
    records.insert(
        (canonical_dns_name("server.example.test"), RecordType::A),
        vec![RData::A(Ipv4Addr::LOCALHOST)],
    );
    let dns_addr = spawn_dns_server(records).await;
    let dns_config = SresConfig::builder()
        .nameserver(dns_addr)
        .timeout(Duration::from_millis(40))
        .attempts(2)
        .inet6(false)
        .build();
    let resolver = SresResolver::new(dns_config).unwrap();
    let client = NtaAgent::with_resolver(test_config(), resolver);
    for protocol in [TransportProtocol::Udp, TransportProtocol::Tcp] {
        client
            .bind_tport(&TpName::new(protocol, "127.0.0.1", Some(0)))
            .await
            .unwrap();
    }

    let outgoing = client
        .send_request(request(
            SipMethod::Options,
            "sip:service@example.test".to_owned(),
            "rfc3263-transport-failover",
            1,
        ))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(200, None).await.unwrap();

    let mut saw_transport_error = false;
    let mut saw_failover = false;
    let final_status = loop {
        let event = timeout(TokioDuration::from_secs(2), outgoing.next_event())
            .await
            .expect("timed out waiting for failover events")
            .expect("transaction terminated before response");
        match event {
            OutgoingEvent::TransportError { target, .. } => {
                saw_transport_error = true;
                assert_eq!(target.protocol, TransportProtocol::Tcp);
            }
            OutgoingEvent::Failover { from, to } => {
                saw_failover = true;
                assert_eq!(from.protocol, TransportProtocol::Tcp);
                assert_eq!(to.protocol, TransportProtocol::Udp);
            }
            OutgoingEvent::Response { response, .. } => break status(&response),
            OutgoingEvent::Terminated { .. } => panic!("transaction terminated before response"),
        }
    };
    assert_eq!(final_status, 200);
    assert!(saw_transport_error);
    assert!(saw_failover);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc3263_connect_timeout_failover_uses_next_naptr_target() {
    let (server, server_addr) = udp_agent().await;

    let mut records = HashMap::new();
    records.insert(
        (
            canonical_dns_name("timeout.example.test"),
            RecordType::Naptr,
        ),
        vec![
            RData::Naptr {
                order: 10,
                preference: 10,
                flags: "S".to_owned(),
                services: "SIP+D2T".to_owned(),
                regexp: String::new(),
                replacement: canonical_dns_name("_sip._tcp.timeout.example.test"),
            },
            RData::Naptr {
                order: 10,
                preference: 20,
                flags: "S".to_owned(),
                services: "SIP+D2U".to_owned(),
                regexp: String::new(),
                replacement: canonical_dns_name("_sip._udp.timeout.example.test"),
            },
        ],
    );
    records.insert(
        (
            canonical_dns_name("_sip._tcp.timeout.example.test"),
            RecordType::Srv,
        ),
        vec![RData::Srv {
            priority: 1,
            weight: 1,
            port: 9999,
            target: canonical_dns_name("blackhole.example.test"),
        }],
    );
    records.insert(
        (
            canonical_dns_name("_sip._udp.timeout.example.test"),
            RecordType::Srv,
        ),
        vec![RData::Srv {
            priority: 1,
            weight: 1,
            port: server_addr.port(),
            target: canonical_dns_name("server.example.test"),
        }],
    );
    records.insert(
        (canonical_dns_name("blackhole.example.test"), RecordType::A),
        vec![RData::A(Ipv4Addr::new(192, 0, 2, 1))],
    );
    records.insert(
        (canonical_dns_name("server.example.test"), RecordType::A),
        vec![RData::A(Ipv4Addr::LOCALHOST)],
    );
    let dns_addr = spawn_dns_server(records).await;
    let dns_config = SresConfig::builder()
        .nameserver(dns_addr)
        .timeout(Duration::from_millis(40))
        .attempts(2)
        .inet6(false)
        .build();
    let resolver = SresResolver::new(dns_config).unwrap();
    let client = NtaAgent::with_resolver(test_config(), resolver);
    for protocol in [TransportProtocol::Udp, TransportProtocol::Tcp] {
        client
            .bind_tport(&TpName::new(protocol, "127.0.0.1", Some(0)))
            .await
            .unwrap();
    }

    let outgoing = client
        .send_request(request(
            SipMethod::Options,
            "sip:service@timeout.example.test".to_owned(),
            "rfc3263-connect-timeout",
            1,
        ))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(200, None).await.unwrap();

    let mut saw_transport_error = false;
    let mut saw_failover = false;
    let final_status = loop {
        let event = timeout(TokioDuration::from_secs(2), outgoing.next_event())
            .await
            .expect("timed out waiting for connect-timeout failover")
            .expect("transaction terminated before response");
        match event {
            OutgoingEvent::TransportError { target, .. } => {
                saw_transport_error = true;
                assert_eq!(target.protocol, TransportProtocol::Tcp);
            }
            OutgoingEvent::Failover { from, to } => {
                saw_failover = true;
                assert_eq!(from.protocol, TransportProtocol::Tcp);
                assert_eq!(to.protocol, TransportProtocol::Udp);
            }
            OutgoingEvent::Response { response, .. } => break status(&response),
            OutgoingEvent::Terminated { .. } => panic!("transaction terminated before response"),
        }
    };
    assert_eq!(final_status, 200);
    assert!(saw_transport_error);
    assert!(saw_failover);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc2543_legacy_branch_matches_retransmissions() {
    let (server, server_addr) = udp_agent().await;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client_addr = socket.local_addr().unwrap();
    let request_text = format!(
        "OPTIONS sip:service@{server_addr} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {client_addr};branch=legacy-branch\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=legacy-from\r\n\
         To: <sip:service@{server_addr}>\r\n\
         Call-ID: legacy-call\r\n\
         CSeq: 44 OPTIONS\r\n\
         Content-Length: 0\r\n\r\n"
    );
    socket
        .send_to(request_text.as_bytes(), server_addr)
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(200, None).await.unwrap();

    let mut buffer = vec![0_u8; 4096];
    let (len, _) = timeout(TokioDuration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .expect("timed out waiting for first legacy response")
        .unwrap();
    let first = SipMessage::parse(&buffer[..len]).unwrap();
    assert_eq!(status(&first), 200);

    socket
        .send_to(request_text.as_bytes(), server_addr)
        .await
        .unwrap();
    let (len, _) = timeout(TokioDuration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .expect("legacy retransmission did not retransmit stored response")
        .unwrap();
    let second = SipMessage::parse(&buffer[..len]).unwrap();
    assert_eq!(status(&second), 200);

    assert!(
        timeout(TokioDuration::from_millis(60), async {
            loop {
                if let Some(NtaEvent::IncomingRequest { .. }) = server.next_event().await {
                    return;
                }
            }
        })
        .await
        .is_err(),
        "legacy retransmission must be absorbed instead of creating a new transaction"
    );
    server.shutdown().await;
}

fn tls_test_config() -> NtaConfig {
    let identity = SelfSignedTlsIdentity::loopback().unwrap();
    let (server_tls, client_tls) = identity.configs().unwrap();
    let mut config = test_config();
    config.transport = sofia_tport::TportConfig::default()
        .with_tls_server_config(server_tls)
        .with_tls_client_config(client_tls);
    config
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_and_websocket_non_invite_transactions_complete() {
    for (protocol, transport_parameter) in [
        (TransportProtocol::Tls, "tls"),
        (TransportProtocol::Ws, "ws"),
    ] {
        let config = if protocol == TransportProtocol::Tls {
            tls_test_config()
        } else {
            test_config()
        };
        let (server, server_addr) = agent_with_config(protocol, config.clone()).await;
        let (client, _) = agent_with_config(protocol, config).await;
        let uri = format!("sip:service@{server_addr};transport={transport_parameter}");
        let outgoing = client
            .send_request(request(SipMethod::Options, uri, "tls-ws-options", 1))
            .await
            .unwrap();
        let (incoming, _) = next_incoming(&server).await;
        assert_eq!(incoming.transport().protocol, protocol);
        incoming.reply(200, None).await.unwrap();
        assert_eq!(status(&next_response(&outgoing).await), 200);
        server.shutdown().await;
        client.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_cancel_receives_481_if_final_response_arrives_first() {
    let (server, server_addr) = udp_agent().await;
    let (client, _) = udp_agent().await;
    let uri = format!("sip:bob@{server_addr};transport=udp");
    let outgoing = client
        .send_request(request(SipMethod::Invite, uri, "cancel-final-first", 1))
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    let cancel_outgoing = outgoing.cancel().await.unwrap();
    incoming.reply(486, None).await.unwrap();
    assert_eq!(status(&next_response(&outgoing).await), 486);
    assert_eq!(status(&next_response(&cancel_outgoing).await), 481);
    server.shutdown().await;
    client.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc2543_legacy_ack_matches_invite_after_to_tag() {
    let (server, server_addr) = udp_agent().await;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client_addr = socket.local_addr().unwrap();
    let request_uri = format!("sip:bob@{server_addr}");
    let request_text = format!(
        "INVITE {request_uri} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {client_addr};branch=legacy-invite\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=legacy-from\r\n\
         To: <{request_uri}>\r\n\
         Call-ID: legacy-ack-call\r\n\
         CSeq: 45 INVITE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    socket
        .send_to(request_text.as_bytes(), server_addr)
        .await
        .unwrap();
    let (incoming, _) = next_incoming(&server).await;
    incoming.reply(486, None).await.unwrap();

    let mut buffer = vec![0_u8; 4096];
    let (len, _) = timeout(TokioDuration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .expect("timed out waiting for legacy final response")
        .unwrap();
    let response = SipMessage::parse(&buffer[..len]).unwrap();
    assert_eq!(status(&response), 486);
    let to_tag = String::from_utf8(response.to().unwrap().tag.clone().unwrap().to_vec()).unwrap();
    let ack_text = format!(
        "ACK {request_uri} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {client_addr};branch=legacy-invite\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=legacy-from\r\n\
         To: <{request_uri}>;tag={to_tag}\r\n\
         Call-ID: legacy-ack-call\r\n\
         CSeq: 45 ACK\r\n\
         Content-Length: 0\r\n\r\n"
    );
    socket
        .send_to(ack_text.as_bytes(), server_addr)
        .await
        .unwrap();
    let acked = next_ack(&server).await;
    assert_eq!(acked.id(), incoming.id());
    server.shutdown().await;
}
