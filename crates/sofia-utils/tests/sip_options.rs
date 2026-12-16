use std::net::SocketAddr;
use std::process::Output;
use std::time::Duration;

use bytes::Bytes;
use sofia_sip_ua::nta::stateless::build_response;
use sofia_sip_ua::nta::{NtaAgent, NtaConfig, NtaEvent};
use sofia_sip_ua::sip::SipMethod;
use sofia_sip_ua::tport::{TpName, TransportProtocol};
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout should be UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr should be UTF-8")
}

async fn run_sip_options(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sip-options"))
        .args(args)
        .output()
        .await
        .expect("failed to run sip-options")
}

async fn spawn_options_server_on(host: &str) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
    let agent = NtaAgent::new(NtaConfig::fast_test()).expect("create responder agent");
    let transport = agent
        .bind_tport(&TpName::new(TransportProtocol::Udp, host, Some(0)))
        .await
        .expect("bind responder UDP transport");
    let address = transport.local_addr();
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        loop {
            let event = tokio::select! {
                event = agent.next_event() => event,
                _ = &mut stop_rx => break,
            };
            let Some(NtaEvent::IncomingRequest { transaction, .. }) = event else {
                continue;
            };
            if transaction.method() != SipMethod::Options {
                continue;
            }
            let user = transaction
                .request()
                .request_line()
                .and_then(|line| line.uri.user.clone());
            let missing = user.as_deref() == Some("missing");
            let slow = user.as_deref() == Some("slow");
            let ringing = user.as_deref() == Some("ringing");
            let hundred = user.as_deref() == Some("hundred");
            let bad_extra = user.as_deref() == Some("extra")
                && (transaction.request().header("X-Probe").is_none()
                    || transaction.request().body.as_ref() != b"probe-body");
            if slow || ringing {
                transaction
                    .reply(180, Some("Ringing"))
                    .await
                    .expect("send provisional OPTIONS response");
                if ringing {
                    continue;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if hundred {
                transaction
                    .reply(100, Some("Trying"))
                    .await
                    .expect("send 100 Trying OPTIONS response");
            }
            let status = if missing {
                404
            } else if bad_extra {
                422
            } else {
                200
            };
            let reason = if missing {
                Some("Not Found")
            } else if bad_extra {
                Some("Bad Extra")
            } else {
                Some("OK")
            };
            let mut response = build_response(
                &transaction.request(),
                status,
                reason,
                Some("sofia-utils-loopback"),
                Some(&transaction.to_tag()),
            )
            .expect("build OPTIONS response");
            response.set_body(Bytes::from_static(b"loopback-body"));
            transaction
                .reply_message(response)
                .await
                .expect("send OPTIONS response");
        }
        agent.shutdown().await;
    });
    (address, stop_tx, task)
}

async fn spawn_options_server() -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
    spawn_options_server_on("127.0.0.1").await
}

async fn stop_options_server(stop: oneshot::Sender<()>, task: JoinHandle<()>) {
    let _ = stop.send(());
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("responder shutdown timed out")
        .expect("responder task panicked");
}

fn options_args(server: SocketAddr, user: &str, extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        "--bind".to_owned(),
        "sip:127.0.0.1:0;transport=udp".to_owned(),
        "--from".to_owned(),
        "sip:alice@example.com".to_owned(),
        "--timeout".to_owned(),
        "2".to_owned(),
    ];
    args.extend(extra.iter().map(|value| (*value).to_owned()));
    args.push(format!("sip:{user}@{server};transport=udp"));
    args
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn options_receives_200_ok_from_loopback_nta_responder() {
    let (server, stop, task) = spawn_options_server().await;
    // Exercise the upstream default `sip:*:*` bind path rather than the
    // explicit UDP-only bind used by the other tests.
    let args = vec![
        "--from".to_owned(),
        "sip:alice@example.com".to_owned(),
        "--timeout".to_owned(),
        "2".to_owned(),
        format!("sip:service@{server};transport=udp"),
    ];
    let output = tokio::time::timeout(Duration::from_secs(5), run_sip_options(&args))
        .await
        .expect("sip-options timed out");
    stop_options_server(stop, task).await;

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.starts_with("SIP/2.0 200 OK"), "stdout: {text}");
    assert!(
        text.contains("Server: sofia-utils-loopback"),
        "stdout: {text}"
    );
    assert!(text.contains("loopback-body"), "stdout: {text}");
    assert!(
        !text.contains("Call-ID:"),
        "default output should filter transaction headers: {text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_bind_reaches_ipv6_loopback_udp_target() {
    let (server, stop, task) = spawn_options_server_on("::1").await;
    let args = vec![
        "--from".to_owned(),
        "sip:alice@example.com".to_owned(),
        "--timeout".to_owned(),
        "2".to_owned(),
        format!("sip:service@{server};transport=udp"),
    ];
    let output = tokio::time::timeout(Duration::from_secs(5), run_sip_options(&args))
        .await
        .expect("sip-options timed out");
    stop_options_server(stop, task).await;

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).starts_with("SIP/2.0 200 OK"),
        "stdout: {}",
        stdout(&output)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_option_prints_transaction_headers() {
    let (server, stop, task) = spawn_options_server().await;
    let args = options_args(server, "service", &["--all"]);
    let output = tokio::time::timeout(Duration::from_secs(5), run_sip_options(&args))
        .await
        .expect("sip-options timed out");
    stop_options_server(stop, task).await;

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("Via: SIP/2.0/UDP"), "stdout: {text}");
    assert!(text.contains("Call-ID:"), "stdout: {text}");
    assert!(text.contains("Content-Length:"), "stdout: {text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preliminary_option_prints_provisional_and_final_responses() {
    let (server, stop, task) = spawn_options_server().await;
    let args = options_args(server, "slow", &["--1XX"]);
    let output = tokio::time::timeout(Duration::from_secs(5), run_sip_options(&args))
        .await
        .expect("sip-options timed out");
    stop_options_server(stop, task).await;

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.starts_with("SIP/2.0 180 Ringing"), "stdout: {text}");
    assert!(text.contains("SIP/2.0 200 OK"), "stdout: {text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preliminary_output_is_preserved_when_no_final_response_arrives() {
    let (server, stop, task) = spawn_options_server().await;
    let mut args = options_args(server, "ringing", &["--1XX"]);
    let timeout = args.iter().position(|arg| arg == "--timeout").unwrap() + 1;
    args[timeout] = "500ms".to_owned();
    let output = tokio::time::timeout(Duration::from_secs(5), run_sip_options(&args))
        .await
        .expect("sip-options timed out");
    stop_options_server(stop, task).await;

    assert_eq!(output.status.code(), Some(2), "stderr: {}", stderr(&output));
    assert!(stderr(&output).is_empty(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.starts_with("SIP/2.0 180 Ringing"), "stdout: {text}");
    assert!(!text.contains("SIP/2.0 200 OK"), "stdout: {text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preliminary_option_includes_100_trying() {
    let (server, stop, task) = spawn_options_server().await;
    let args = options_args(server, "hundred", &["--1XX"]);
    let output = tokio::time::timeout(Duration::from_secs(5), run_sip_options(&args))
        .await
        .expect("sip-options timed out");
    stop_options_server(stop, task).await;

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(text.starts_with("SIP/2.0 100 Trying"), "stdout: {text}");
    assert!(text.contains("SIP/2.0 200 OK"), "stdout: {text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extra_file_adds_headers_and_body_to_request() {
    let (server, stop, task) = spawn_options_server().await;
    let extra_path = std::env::temp_dir().join(format!(
        "sofia-utils-extra-{}-{}.sip",
        std::process::id(),
        server.port()
    ));
    std::fs::write(
        &extra_path,
        b"X-Probe: yes\r\nContent-Type: text/plain\r\n\r\nprobe-body",
    )
    .expect("write extra SIP fragment");
    let mut args = options_args(server, "extra", &[]);
    args.push(extra_path.to_string_lossy().into_owned());

    let output = tokio::time::timeout(Duration::from_secs(5), run_sip_options(&args))
        .await
        .expect("sip-options timed out");
    let _ = std::fs::remove_file(&extra_path);
    stop_options_server(stop, task).await;

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).starts_with("SIP/2.0 200 OK"),
        "stdout: {}",
        stdout(&output)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn error_status_exits_nonzero() {
    let (server, stop, task) = spawn_options_server().await;
    let args = options_args(server, "missing", &[]);
    let output = tokio::time::timeout(Duration::from_secs(5), run_sip_options(&args))
        .await
        .expect("sip-options timed out");
    stop_options_server(stop, task).await;

    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(&output));
    assert!(stdout(&output).starts_with("SIP/2.0 404 Not Found"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_target_exits_nonzero() {
    let probe = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let unused = probe.local_addr().unwrap();
    drop(probe);

    let args = vec![
        "--bind".to_owned(),
        "sip:127.0.0.1:0;transport=udp".to_owned(),
        "--timeout".to_owned(),
        "100ms".to_owned(),
        format!("sip:service@{unused};transport=udp"),
    ];
    let output = tokio::time::timeout(Duration::from_secs(5), run_sip_options(&args))
        .await
        .expect("sip-options timed out");
    assert!(!output.status.success());
}
