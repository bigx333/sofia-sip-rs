#![forbid(unsafe_code)]

use std::io::{Read as _, Write as _};

use bytes::Bytes;
use clap::Parser;
use sofia_utils::sip_options::{execute, OptionsRequest, SipOptionsArgs, SipOptionsError};

fn read_extra(args: &SipOptionsArgs) -> Result<Option<Bytes>, SipOptionsError> {
    if let Some(path) = &args.extra_file {
        let extra = std::fs::read(path).map_err(|source| SipOptionsError::Io {
            context: "extra file",
            source,
        })?;
        return Ok((!extra.is_empty()).then_some(Bytes::from(extra)));
    }

    if args.extra {
        let mut extra = Vec::new();
        std::io::stdin()
            .read_to_end(&mut extra)
            .map_err(|source| SipOptionsError::Io {
                context: "standard input",
                source,
            })?;
        return Ok((!extra.is_empty()).then_some(Bytes::from(extra)));
    }

    Ok(None)
}

#[tokio::main]
async fn main() {
    let args = SipOptionsArgs::parse();
    let result = async {
        let extra = read_extra(&args)?;
        let request = OptionsRequest::from_args(&args, extra)?;
        execute(&request).await
    }
    .await;

    match result {
        Ok(output) => {
            let mut stdout = std::io::stdout();
            if stdout
                .write_all(&output.stdout)
                .and_then(|()| stdout.flush())
                .is_err()
            {
                std::process::exit(2);
            }
            std::process::exit(output.exit_code);
        }
        Err(error) => {
            eprintln!("sip-options: {error}");
            std::process::exit(2);
        }
    }
}
