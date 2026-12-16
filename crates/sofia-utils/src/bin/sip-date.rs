#![forbid(unsafe_code)]

use clap::Parser;
use sofia_utils::sip_date::{execute, SipDateArgs};

fn main() {
    let args = SipDateArgs::parse();
    let output = execute(&args);
    print!("{}", output.stdout);
    eprint!("{}", output.stderr);
    std::process::exit(output.exit_code);
}
