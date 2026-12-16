#![forbid(unsafe_code)]

use clap::Parser;
use sofia_utils::stunc::{execute, finish_output, serve_forever, StuncArgs};

#[tokio::main]
async fn main() {
    let args = StuncArgs::parse();
    let result = if args.server_only_mode() {
        serve_forever(&args).await.map(|_| String::new())
    } else {
        execute(&args).await.map(finish_output)
    };

    match result {
        Ok(output) => print!("{output}"),
        Err(error) => {
            eprintln!("stunc: {error}");
            std::process::exit(2);
        }
    }
}
