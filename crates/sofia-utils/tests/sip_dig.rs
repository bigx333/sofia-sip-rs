use std::net::{Ipv4Addr, SocketAddr};
use std::process::Output;

use sofia_sip_ua::sresolv::{Header, Packet, RData, RecordType, ResourceRecord};
use tokio::net::UdpSocket;
use tokio::process::Command;
use tokio::task::JoinHandle;

fn run_sip_dig_sync(args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_sip-dig"))
        .args(args)
        .output()
        .expect("failed to run sip-dig")
}

async fn run_sip_dig(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sip-dig"))
        .args(args)
        .output()
        .await
        .expect("failed to run sip-dig")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout should be UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr should be UTF-8")
}

fn answers_for(question_name: &str, qtype: RecordType) -> Vec<ResourceRecord> {
    match (qtype, question_name.to_ascii_lowercase().as_str()) {
        (RecordType::Naptr, "dig.test.") => vec![ResourceRecord::new(
            "dig.test.",
            60,
            RData::Naptr {
                order: 100,
                preference: 10,
                flags: "s".to_owned(),
                services: "SIP+D2U".to_owned(),
                regexp: String::new(),
                replacement: "_sip._udp.dig.test.".to_owned(),
            },
        )],
        (RecordType::Srv, "_sip._udp.dig.test.") => vec![ResourceRecord::new(
            "_sip._udp.dig.test.",
            60,
            RData::Srv {
                priority: 10,
                weight: 100,
                port: 5070,
                target: "loopback.dig.test.".to_owned(),
            },
        )],
        (RecordType::Srv, "_sip._tcp.dig.test.") => vec![ResourceRecord::new(
            "_sip._tcp.dig.test.",
            60,
            RData::Srv {
                priority: 10,
                weight: 100,
                port: 5071,
                target: "loopback.dig.test.".to_owned(),
            },
        )],
        (RecordType::A, "loopback.dig.test.") | (RecordType::A, "directonly.dig.test.") => {
            vec![ResourceRecord::new(
                question_name.to_ascii_lowercase(),
                60,
                RData::A(Ipv4Addr::LOCALHOST),
            )]
        }
        _ => Vec::new(),
    }
}

async fn spawn_mock_dns() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock DNS server");
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut input = vec![0_u8; 2048];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut input).await else {
                return;
            };
            let Ok(query) = Packet::decode(&input[..len]) else {
                continue;
            };
            let mut answers = Vec::new();
            for question in &query.questions {
                answers.extend(answers_for(&question.name, question.qtype));
            }
            let response = Packet {
                header: Header::response_for(&query.header),
                questions: query.questions.clone(),
                answers,
                authorities: Vec::new(),
                additionals: Vec::new(),
            };
            let Ok(bytes) = response.encode() else {
                continue;
            };
            let _ = socket.send_to(&bytes, peer).await;
        }
    });
    (address, task)
}

#[test]
fn numeric_ip_and_explicit_port_resolve_without_dns() {
    let output = run_sip_dig_sync(&["sip:127.0.0.1:5099;transport=udp"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert_eq!(stdout(&output), "\t1 1.000 udp 5099 127.0.0.1\n");
}

#[test]
fn numeric_ip_defaults_to_udp_then_tcp() {
    let output = run_sip_dig_sync(&["sip:127.0.0.1"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert_eq!(
        stdout(&output),
        "\t1 1.000 udp 5060 127.0.0.1\n\t2 1.000 tcp 5060 127.0.0.1\n"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolves_naptr_srv_and_a_records_against_loopback_dns() {
    let (dns, dns_task) = spawn_mock_dns().await;
    let args = vec![
        "--dns".to_owned(),
        dns.to_string(),
        "--udp".to_owned(),
        "--print".to_owned(),
        "sip:dig.test".to_owned(),
    ];
    let output = tokio::time::timeout(std::time::Duration::from_secs(5), run_sip_dig(&args))
        .await
        .expect("sip-dig timed out");
    dns_task.abort();

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("dig.test.\n\t60 IN NAPTR 100 10 \"s\" \"SIP+D2U\" \"\" _sip._udp.dig.test."),
        "stdout: {text}"
    );
    assert!(
        text.contains("\t1 1.000 udp 5070 127.0.0.1\n"),
        "stdout: {text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn srv_flag_skips_naptr_but_still_resolves_srv_targets() {
    let (dns, dns_task) = spawn_mock_dns().await;
    let args = vec![
        "--dns".to_owned(),
        dns.to_string(),
        "--udp".to_owned(),
        "--srv".to_owned(),
        "sip:dig.test".to_owned(),
    ];
    let output = tokio::time::timeout(std::time::Duration::from_secs(5), run_sip_dig(&args))
        .await
        .expect("sip-dig timed out");
    dns_task.abort();

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("\t1 1.000 udp 5070 127.0.0.1\n"),
        "stdout: {text}"
    );
    assert!(!text.contains("IN NAPTR"), "stdout: {text}");
}

#[test]
fn tls_only_numeric_target_uses_tls_port() {
    let output = run_sip_dig_sync(&["--tls", "sip:127.0.0.1"]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert_eq!(stdout(&output), "\t1 1.000 tls 5061 127.0.0.1\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_only_hostname_falls_back_to_direct_tls_address() {
    let (dns, dns_task) = spawn_mock_dns().await;
    let args = vec![
        "--dns".to_owned(),
        dns.to_string(),
        "--tls".to_owned(),
        "sip:directonly.dig.test".to_owned(),
    ];
    let output = tokio::time::timeout(std::time::Duration::from_secs(5), run_sip_dig(&args))
        .await
        .expect("sip-dig timed out");
    dns_task.abort();

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert_eq!(stdout(&output), "\t1 1.000 tls 5061 127.0.0.1\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incompatible_naptr_answer_suppresses_direct_tls_fallback() {
    let (dns, dns_task) = spawn_mock_dns().await;
    let args = vec![
        "--dns".to_owned(),
        dns.to_string(),
        "--tls".to_owned(),
        "sip:dig.test".to_owned(),
    ];
    let output = tokio::time::timeout(std::time::Duration::from_secs(5), run_sip_dig(&args))
        .await
        .expect("sip-dig timed out");
    dns_task.abort();

    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("sip:dig.test: not found"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_transport_skips_unrelated_naptr_records() {
    let (dns, dns_task) = spawn_mock_dns().await;
    let args = vec![
        "--dns".to_owned(),
        dns.to_string(),
        "sip:dig.test;transport=tcp".to_owned(),
    ];
    let output = tokio::time::timeout(std::time::Duration::from_secs(5), run_sip_dig(&args))
        .await
        .expect("sip-dig timed out");
    dns_task.abort();

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert_eq!(stdout(&output), "\t1 1.000 tcp 5071 127.0.0.1\n");
}

#[test]
fn invalid_uri_exits_nonzero() {
    let output = run_sip_dig_sync(&["http:example.com"]);
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("invalid uri"));
}
