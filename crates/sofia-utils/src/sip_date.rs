//! Core logic for the `sip-date` command.
//!
//! This mirrors upstream `utils/sip-date.c`: an RFC 1123/RFC 3261 date is
//! converted to seconds since the NTP epoch (1900-01-01), while numeric input
//! is interpreted as seconds or as one or more offsets with `y`, `d`, `h`,
//! `m`, and `s` suffixes.

use clap::Parser;
use sofia_sip_ua::msg::{msg_date_d, msg_date_e, msg_delta_d, msg_delta_e, msg_now};
use thiserror::Error;

/// Output text for `-v`/`--version`.
#[must_use]
pub fn version_text() -> String {
    format!("sip-date (sofia-sip-rs {})", env!("CARGO_PKG_VERSION"))
}

/// Command-line arguments accepted by `sip-date`.
#[derive(Clone, Debug, Parser)]
#[command(
    name = "sip-date",
    about = "Parse and print SIP/HTTP dates",
    version,
    disable_version_flag = true
)]
pub struct SipDateArgs {
    /// Print numeric seconds since the NTP epoch instead of an RFC 1123 date.
    #[arg(short = 'n', long = "numeric")]
    pub numeric: bool,

    /// Print the time in RFC 1123 SIP date form.
    #[arg(short = 's', long = "sip")]
    pub sip_date: bool,

    /// Print version information and exit.
    #[arg(short = 'v', long = "version")]
    pub version: bool,

    /// RFC 1123 date or numeric time/offset expressions.
    ///
    /// Shells normally split an unquoted RFC 1123 date into several argv
    /// elements; like upstream, these arguments are joined with spaces before
    /// parsing.
    #[arg(value_name = "time-or-offset")]
    pub values: Vec<String>,
}

/// Errors produced while parsing a sip-date input expression.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum SipDateError {
    /// The input did not contain a date or numeric expression.
    #[error("empty time expression")]
    EmptyInput,
    /// The input was neither an RFC 1123 date nor a numeric expression.
    #[error("invalid time expression `{0}`")]
    InvalidTime(String),
    /// A year offset cannot be represented as a nonnegative duration.
    #[error("year offset `{0}` is outside the supported calendar range")]
    InvalidYear(u64),
}

/// Complete output from the testable command implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipDateOutput {
    /// Text written to standard output.
    pub stdout: String,
    /// Text written to standard error.
    pub stderr: String,
    /// Process exit status used by the binary wrapper.
    pub exit_code: i32,
}

/// Number of days before January 1 of `year` in the proleptic Gregorian
/// calendar, using the same leap-year expression as upstream `YEAR_DAYS()`.
fn days_before_year(year: u64) -> i128 {
    let year = i128::from(year);
    365 * year + (year + 3) / 4 - (year + 99) / 100 + (year + 399) / 400
}

/// Seconds represented by a `Ny` year offset. Upstream interprets the suffix
/// as the wall-clock time from the beginning of year N to the beginning of
/// the NTP epoch year 1900.
fn seconds_in_year_offset(year: u64) -> Result<u64, SipDateError> {
    if year > 9999 {
        return Err(SipDateError::InvalidYear(year));
    }
    let days = days_before_year(year) - days_before_year(1900);
    if days < 0 {
        return Err(SipDateError::InvalidYear(year));
    }
    u64::try_from(days)
        .ok()
        .and_then(|days| days.checked_mul(24 * 60 * 60))
        .ok_or(SipDateError::InvalidYear(year))
}

/// Parses upstream numeric time/offset syntax.
///
/// Examples are `2208988800`, `1d`, `1d 2h 3m 4s`, and `2000y`. An unsigned
/// number without a suffix is added as seconds. Numeric fragments can be
/// separated by spaces; suffix whitespace is accepted by the underlying Sofia
/// delta parser just as in the C implementation.
pub fn parse_numeric_offsets(input: &str) -> Result<u64, SipDateError> {
    let bytes = input.as_bytes();
    let mut position = 0usize;
    let mut total = 0u64;
    let mut parsed_any = false;

    while position < bytes.len() {
        while bytes.get(position).is_some_and(u8::is_ascii_whitespace) {
            position += 1;
        }
        if position >= bytes.len() {
            break;
        }

        let (delta, consumed) = msg_delta_d(&bytes[position..])
            .map_err(|_| SipDateError::InvalidTime(input.to_owned()))?;
        position += consumed;
        parsed_any = true;

        let suffix = bytes
            .get(position)
            .copied()
            .map(|byte| byte.to_ascii_lowercase());
        let addition = match suffix {
            Some(b'y') => {
                position += 1;
                seconds_in_year_offset(delta)?
            }
            Some(b'd') => {
                position += 1;
                delta.saturating_mul(24 * 60 * 60)
            }
            Some(b'h') => {
                position += 1;
                delta.saturating_mul(60 * 60)
            }
            Some(b'm') => {
                position += 1;
                delta.saturating_mul(60)
            }
            Some(b's') => {
                position += 1;
                delta
            }
            _ => delta,
        };
        total = total.saturating_add(addition);

        while bytes.get(position).is_some_and(u8::is_ascii_whitespace) {
            position += 1;
        }
    }

    if parsed_any {
        Ok(total)
    } else {
        Err(SipDateError::EmptyInput)
    }
}

/// Joins argv-style time fragments exactly like upstream `sip-date.c` and
/// parses the resulting date or numeric offset expression.
pub fn parse_time_arguments(values: &[String]) -> Result<u64, SipDateError> {
    if values.is_empty() {
        return Err(SipDateError::EmptyInput);
    }

    let mut input = values.join(" ");
    input.push(' ');
    parse_time_expression(&input)
}

/// Parses a complete SIP-date expression.
///
/// If the first byte is decimal, the expression uses the upstream numeric
/// offset grammar. Otherwise it is parsed as one RFC 1123/RFC 3261 date.
pub fn parse_time_expression(input: &str) -> Result<u64, SipDateError> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return Err(SipDateError::EmptyInput);
    }

    if trimmed.as_bytes()[0].is_ascii_digit() {
        parse_numeric_offsets(trimmed)
    } else {
        msg_date_d(trimmed.as_bytes())
            .map(|(time, _)| time)
            .map_err(|_| SipDateError::InvalidTime(input.trim_end().to_owned()))
    }
}

/// Formats seconds since the NTP epoch using either Sofia numeric delta
/// syntax or the canonical RFC 1123 SIP date representation.
#[must_use]
pub fn format_time(time: u64, numeric: bool) -> String {
    let bytes = if numeric {
        msg_delta_e(time)
    } else {
        msg_date_e(time)
    };
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Executes the pure command implementation with an injectable current time.
#[must_use]
pub fn execute_with_now(args: &SipDateArgs, now: u64) -> SipDateOutput {
    if args.version {
        return SipDateOutput {
            stdout: format!("{}\n", version_text()),
            stderr: String::new(),
            exit_code: 0,
        };
    }

    let time = if args.values.is_empty() {
        now
    } else {
        match parse_time_arguments(&args.values) {
            Ok(time) => time,
            Err(_) => {
                let input = args.values.join(" ");
                return SipDateOutput {
                    stdout: String::new(),
                    stderr: format!("sip-date: {input} is not valid time\n"),
                    exit_code: 1,
                };
            }
        }
    };

    SipDateOutput {
        stdout: format!("{}\n", format_time(time, args.numeric)),
        stderr: String::new(),
        exit_code: 0,
    }
}

/// Executes the command using the current Sofia/NTP time.
#[must_use]
pub fn execute(args: &SipDateArgs) -> SipDateOutput {
    execute_with_now(args, msg_now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_epoch_start_and_formats_it() {
        let time = parse_time_expression("Mon, 01 Jan 1900 00:00:00 GMT").unwrap();
        assert_eq!(time, 0);
        assert_eq!(format_time(time, false), "Mon, 01 Jan 1900 00:00:00 GMT");
    }

    #[test]
    fn parses_unix_epoch_in_ntp_seconds() {
        let time = parse_time_expression("Thu, 01 Jan 1970 00:00:00 GMT").unwrap();
        assert_eq!(time, 2_208_988_800);
        assert_eq!(format_time(time, true), "2208988800");
    }

    #[test]
    fn parses_combined_offsets() {
        assert_eq!(parse_numeric_offsets("1d 2h 3m 4s").unwrap(), 93_784);
        assert_eq!(parse_numeric_offsets("1d2h3m4s").unwrap(), 93_784);
    }

    #[test]
    fn concatenated_argv_matches_quoted_date() {
        let pieces = ["Mon,".to_owned(), "01".to_owned(), "Jan".to_owned()];
        assert!(parse_time_arguments(&pieces).is_err());
        let full = [
            "Mon,".to_owned(),
            "01".to_owned(),
            "Jan".to_owned(),
            "1900".to_owned(),
            "00:00:00".to_owned(),
            "GMT".to_owned(),
        ];
        assert_eq!(parse_time_arguments(&full).unwrap(), 0);
    }

    #[test]
    fn year_suffix_counts_elapsed_calendar_time() {
        assert_eq!(parse_numeric_offsets("1900y").unwrap(), 0);
        assert_eq!(parse_numeric_offsets("1901y").unwrap(), 365 * 24 * 60 * 60);
        assert!(parse_numeric_offsets("1899y").is_err());
    }

    #[test]
    fn execute_reports_invalid_input_without_panicking() {
        let args = SipDateArgs {
            numeric: false,
            sip_date: false,
            version: false,
            values: vec!["not-a-date".to_owned()],
        };
        let output = execute_with_now(&args, 0);
        assert_eq!(output.exit_code, 1);
        assert!(output.stdout.is_empty());
        assert!(output.stderr.contains("is not valid time"));
    }
}
