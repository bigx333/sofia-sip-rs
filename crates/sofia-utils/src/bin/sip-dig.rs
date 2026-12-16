#![forbid(unsafe_code)]

use sofia_utils::sip_dig::{execute, parse_args};

#[tokio::main]
async fn main() {
    let options = match parse_args(std::env::args_os()) {
        Ok(options) => options,
        Err(error) => error.exit(),
    };

    match execute(&options).await {
        Ok(output) => {
            print!("{}", output.stdout);
            eprint!("{}", output.stderr);
            std::process::exit(output.exit_code);
        }
        Err(error) => {
            eprintln!("sip-dig: {error}");
            std::process::exit(2);
        }
    }
}
