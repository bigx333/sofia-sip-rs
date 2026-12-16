use std::process::{Command, Output};

fn run_sip_date(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sip-date"))
        .args(args)
        .output()
        .expect("failed to run sip-date")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout should be UTF-8")
}

#[test]
fn rfc1123_date_converts_to_ntp_epoch_seconds() {
    let output = run_sip_date(&["-n", "Thu, 01 Jan 1970 00:00:00 GMT"]);
    assert!(output.status.success());
    assert_eq!(stdout(&output), "2208988800\n");
}

#[test]
fn ntp_epoch_seconds_convert_back_to_rfc1123_date() {
    let output = run_sip_date(&["2208988800"]);
    assert!(output.status.success());
    assert_eq!(stdout(&output), "Thu, 01 Jan 1970 00:00:00 GMT\n");
}

#[test]
fn upstream_year_example_matches_documented_output() {
    let output = run_sip_date(&["-n", "2000y"]);
    assert!(output.status.success());
    assert_eq!(stdout(&output), "3155673600\n");
}

#[test]
fn multiple_offsets_are_added() {
    let output = run_sip_date(&["-n", "1d", "2h", "3m", "4s"]);
    assert!(output.status.success());
    assert_eq!(stdout(&output), "93784\n");
}

#[test]
fn sip_flag_prints_rfc1123_output() {
    let output = run_sip_date(&["-s", "0"]);
    assert!(output.status.success());
    assert_eq!(stdout(&output), "Mon, 01 Jan 1900 00:00:00 GMT\n");
}

#[test]
fn no_arguments_prints_current_gmt_date() {
    let output = run_sip_date(&[]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.ends_with(" GMT\n"), "unexpected output: {text:?}");
    assert_eq!(text.len(), "Sun, 16 Nov 2025 12:34:56 GMT\n".len());
}

#[test]
fn version_exits_successfully() {
    let output = run_sip_date(&["-v"]);
    assert!(output.status.success());
    assert!(stdout(&output).contains("sofia-sip-rs"));
}

#[test]
fn invalid_date_exits_nonzero_and_reports_error() {
    let output = run_sip_date(&["not-a-date"]);
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(stderr.contains("is not valid time"), "stderr: {stderr}");
}
