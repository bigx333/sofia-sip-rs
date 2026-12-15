use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use sofia_sresolv::wire::{Header, Packet, RData, ResourceRecord, ResponseCode};
use sofia_sresolv::{SresConfig, SresResolver};
use sofia_stun::{lookup_stun_server, StunTransport};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

async fn spawn_mock_dns(records: HashMap<String, Vec<RData>>) -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0_u8; 4096];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                continue;
            };
            let Ok(query) = Packet::decode(&buffer[..len]) else {
                continue;
            };
            let mut response = Packet {
                header: Header::response_for(&query.header),
                questions: query.questions.clone(),
                answers: Vec::new(),
                authorities: Vec::new(),
                additionals: Vec::new(),
            };
            if let Some(question) = query.questions.first() {
                if let Some(data) = records.get(&question.name) {
                    response.answers = data
                        .iter()
                        .cloned()
                        .map(|data| ResourceRecord::new(question.name.clone(), 30, data))
                        .collect();
                } else {
                    response.header.response_code = ResponseCode::NameError;
                }
            }
            if let Ok(encoded) = response.encode() {
                let _ = socket.send_to(&encoded, peer).await;
            }
        }
    });
    (address, task)
}

fn srv(priority: u16, weight: u16, port: u16, target: &str) -> RData {
    RData::Srv {
        priority,
        weight,
        port,
        target: target.to_owned(),
    }
}

fn resolver_for(nameserver: SocketAddr) -> SresResolver {
    let config = SresConfig::builder()
        .nameserver(nameserver)
        .timeout(Duration::from_millis(100))
        .attempts(1)
        .build();
    SresResolver::new(config).unwrap()
}

#[tokio::test]
async fn lookup_stun_server_discovers_udp_and_tcp_srv_records_by_priority() {
    let mut records = HashMap::new();
    records.insert(
        "_stun._udp.example.com.".to_owned(),
        vec![
            srv(20, 10, 3479, "udp-secondary.example.com."),
            srv(10, 10, 3478, "udp-preferred.example.com."),
        ],
    );
    records.insert(
        "_stun._tcp.example.com.".to_owned(),
        vec![srv(10, 10, 5349, "tcp-preferred.example.com.")],
    );
    let (nameserver, server_task) = spawn_mock_dns(records).await;
    let resolver = resolver_for(nameserver);

    let discovery = lookup_stun_server(&resolver, "Example.COM").await.unwrap();

    let udp = discovery.udp.as_ref().unwrap();
    assert_eq!(udp.target, "udp-preferred.example.com");
    assert_eq!(udp.port, 3478);
    assert_eq!(udp.transport, StunTransport::Udp);

    let tcp = discovery.tcp.as_ref().unwrap();
    assert_eq!(tcp.target, "tcp-preferred.example.com");
    assert_eq!(tcp.port, 5349);
    assert_eq!(tcp.transport, StunTransport::Tcp);

    server_task.abort();
}

#[tokio::test]
async fn lookup_stun_server_treats_missing_srv_records_as_absent() {
    let (nameserver, server_task) = spawn_mock_dns(HashMap::new()).await;
    let resolver = resolver_for(nameserver);

    let discovery = lookup_stun_server(&resolver, "missing.example")
        .await
        .unwrap();
    assert!(discovery.udp.is_none());
    assert!(discovery.tcp.is_none());
    assert!(discovery.is_empty());

    server_task.abort();
}
