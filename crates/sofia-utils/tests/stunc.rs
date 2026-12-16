use std::net::SocketAddr;
use std::process::{Output, Stdio};
use std::time::Duration;

use sofia_sip_ua::stun::StunMiniServer;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

async fn run_stunc(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_stunc"))
        .args(args)
        .output()
        .await
        .expect("failed to run stunc")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout should be UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr should be UTF-8")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binding_request_queries_loopback_stun_mini_server() {
    let server = StunMiniServer::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("start STUN mini-server");
    let server_addr = server.local_addr().unwrap();
    let server_text = server_addr.to_string();

    let output = tokio::time::timeout(
        Duration::from_secs(5),
        run_stunc(&["--server", &server_text, "--bind", "--timeout", "100ms"]),
    )
    .await
    .expect("stunc timed out");
    drop(server);

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.starts_with("Mapped address: 127.0.0.1:"),
        "stdout: {text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_local_server_accepts_queries_from_a_separate_client() {
    let mut server_process = Command::new(env!("CARGO_BIN_EXE_stunc"))
        .args(["--local-server=127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start foreground stunc mini-server");
    let stdout_pipe = server_process
        .stdout
        .take()
        .expect("capture mini-server stdout");
    let mut lines = BufReader::new(stdout_pipe).lines();
    let listening = tokio::time::timeout(Duration::from_secs(2), lines.next_line())
        .await
        .expect("timed out waiting for mini-server startup")
        .expect("failed to read mini-server stdout")
        .expect("mini-server exited before printing its address");
    let server_text = listening
        .strip_prefix("STUN mini-server listening on ")
        .expect("unexpected mini-server startup output")
        .to_owned();

    let output = tokio::time::timeout(
        Duration::from_secs(5),
        run_stunc(&["--server", &server_text, "--bind", "--timeout", "100ms"]),
    )
    .await
    .expect("stunc client timed out");
    server_process
        .kill()
        .await
        .expect("stop foreground mini-server");
    let _ = server_process.wait().await;

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).starts_with("Mapped address: 127.0.0.1:"),
        "stdout: {}",
        stdout(&output)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn embedded_local_server_supports_loopback_binding_self_test() {
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        run_stunc(&["--local-server", "--bind", "--timeout", "100ms"]),
    )
    .await
    .expect("stunc timed out");

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(
        stdout(&output).starts_with("Mapped address: 127.0.0.1:"),
        "stdout: {}",
        stdout(&output)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nat_discovery_prints_a_nat_type() {
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        run_stunc(&["--local-server", "--nat", "--timeout", "100ms"]),
    )
    .await
    .expect("stunc timed out");

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("Mapped address: 127.0.0.1:"),
        "stdout: {text}"
    );
    assert!(text.contains("NAT type: "), "stdout: {text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifetime_discovery_prints_measured_duration() {
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        run_stunc(&[
            "--local-server",
            "--lifetime",
            "--timeout",
            "50ms",
            "--lifetime-initial",
            "100ms",
            "--lifetime-maximum",
            "300ms",
            "--lifetime-confidence",
            "50ms",
        ]),
    )
    .await
    .expect("stunc timed out");

    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("Mapped address: 127.0.0.1:"),
        "stdout: {text}"
    );
    assert!(text.contains("NAT binding lifetime: "), "stdout: {text}");
}
