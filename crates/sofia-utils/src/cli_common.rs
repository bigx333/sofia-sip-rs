//! Small shared parsing helpers for the command-line front ends.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Parses a CLI timeout. Bare numbers are seconds; `s`, `ms`, and fractional
/// seconds are accepted so tests and interactive use can express subsecond
/// values without another command-line syntax.
pub(crate) fn parse_duration(input: &str) -> Result<Duration, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty duration".to_owned());
    }

    let (number, multiplier) = if let Some(number) = trimmed.strip_suffix("ms") {
        (number, 0.001)
    } else if let Some(number) = trimmed.strip_suffix('s') {
        (number, 1.0)
    } else {
        (trimmed, 1.0)
    };

    let seconds = number
        .parse::<f64>()
        .map_err(|_| format!("invalid duration `{input}`"))?;
    if !seconds.is_finite() || seconds < 0.0 {
        return Err(format!("invalid duration `{input}`"));
    }
    Duration::try_from_secs_f64(seconds * multiplier)
        .map_err(|_| format!("invalid duration `{input}`"))
}

/// Splits a host endpoint into host and port. A missing port is filled with
/// `default_port`. Both bracketed IPv6 endpoints and ordinary `host:port`
/// endpoints are supported.
pub(crate) fn parse_host_port(input: &str, default_port: u16) -> Result<(String, u16), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty host".to_owned());
    }

    if let Ok(address) = trimmed.parse::<SocketAddr>() {
        return Ok((address.ip().to_string(), address.port()));
    }
    if let Ok(address) = trimmed.parse::<IpAddr>() {
        return Ok((address.to_string(), default_port));
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(format!("invalid bracketed host `{input}`"));
        };
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Ok((host.to_owned(), default_port));
        }
        let Some(port_text) = after.strip_prefix(':') else {
            return Err(format!("invalid host endpoint `{input}`"));
        };
        let port = port_text
            .parse::<u16>()
            .map_err(|_| format!("invalid port in `{input}`"))?;
        return Ok((host.to_owned(), port));
    }

    if trimmed.matches(':').count() == 1 {
        let (host, port_text) = trimmed.split_once(':').expect("one colon was counted");
        if host.is_empty() {
            return Err(format!("missing host in `{input}`"));
        }
        let port = port_text
            .parse::<u16>()
            .map_err(|_| format!("invalid port in `{input}`"))?;
        return Ok((host.to_owned(), port));
    }

    if trimmed.contains(':') {
        return Err(format!("IPv6 addresses must use brackets in `{input}`"));
    }
    Ok((trimmed.to_owned(), default_port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_accepts_seconds_and_milliseconds() {
        assert_eq!(parse_duration("2").unwrap(), Duration::from_secs(2));
        assert_eq!(parse_duration("2s").unwrap(), Duration::from_secs(2));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("0.25").unwrap(), Duration::from_millis(250));
        assert!(parse_duration("-1").is_err());
        assert!(parse_duration("1e308").is_err());
    }

    #[test]
    fn host_port_accepts_ipv4_ipv6_and_names() {
        assert_eq!(
            parse_host_port("example.com", 3478).unwrap(),
            ("example.com".to_owned(), 3478)
        );
        assert_eq!(
            parse_host_port("example.com:3479", 3478).unwrap(),
            ("example.com".to_owned(), 3479)
        );
        assert_eq!(
            parse_host_port("127.0.0.1:4000", 3478).unwrap(),
            ("127.0.0.1".to_owned(), 4000)
        );
        assert_eq!(
            parse_host_port("[::1]:4000", 3478).unwrap(),
            ("::1".to_owned(), 4000)
        );
        assert_eq!(
            parse_host_port("::1", 3478).unwrap(),
            ("::1".to_owned(), 3478)
        );
    }
}
