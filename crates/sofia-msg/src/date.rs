//! HTTP/SIP date parsing and formatting.
//!
//! The functions in this module reproduce the externally visible behavior of
//! upstream `msg_date.c`. Dates are represented as seconds since Sofia's
//! epoch, 1900-01-01 00:00:00 GMT (the NTP epoch), rather than Unix time.

use sofia_bnf::{is_alpha, is_digit, is_lws, is_token, span_lws, span_token};

use crate::error::{MsgError, Result};

const DAY_SECONDS: u64 = 86_400;
const SATURATED_DATE: u64 = 0xfdee_fb80;

fn c_prefix(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&byte| byte == 0) {
        Some(nul) => &bytes[..nul],
        None => bytes,
    }
}

fn byte_at(bytes: &[u8], index: usize) -> u8 {
    bytes.get(index).copied().unwrap_or(0)
}

fn month_number(token: &[u8]) -> Option<u8> {
    const MONTHS: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    if token.len() < 3 {
        return None;
    }
    MONTHS
        .iter()
        .position(|month| token[..3].eq_ignore_ascii_case(month))
        .map(|index| index as u8 + 1)
}

fn is_leap_year(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn month_len(year: u32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn valid_time(hour: u32, minute: u32, second: u32) -> bool {
    // This condition intentionally mirrors upstream msg_date.c, including
    // the upstream conjunction in the 24-hour special case.
    !(hour > 24 || minute >= 60 || second >= 60 || (hour == 24 && minute > 0 && second > 0))
}

fn days_before_year(year: u32) -> i64 {
    let y = i64::from(year) - 1;
    y * 365 + y / 4 - y / 100 + y / 400
}

fn valid_and_to_ntp(
    year: u32,
    month: u8,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<u64> {
    if day == 0 || month == 0 || !valid_time(hour, minute, second) {
        return None;
    }
    if u32::from(month_len(year, month)) < day {
        return None;
    }

    let mut days = days_before_year(year);
    for m in 1..month {
        days += i64::from(month_len(year, m));
    }
    days += i64::from(day) - 1;

    if year < 1900 {
        return Some(0);
    }
    if year > 1900 + 135 {
        return Some(SATURATED_DATE);
    }

    // Days before 1900-01-01 in the proleptic Gregorian calendar.
    let epoch_days = days_before_year(1900);
    let relative = days - epoch_days;

    Some(
        relative as u64 * DAY_SECONDS
            + u64::from(hour) * 3600
            + u64::from(minute) * 60
            + u64::from(second),
    )
}

fn skip_lws_pos(bytes: &[u8], pos: usize) -> usize {
    pos + span_lws(&bytes[pos.min(bytes.len())..])
}

/// Parses upstream `time_d`: LWS, one-or-two-digit hour, exactly two-digit
/// minute and second, and trailing upstream LWS.
fn parse_time(bytes: &[u8], mut pos: usize) -> Option<(u32, u32, u32, usize)> {
    if !is_lws(byte_at(bytes, pos)) {
        return None;
    }
    pos = skip_lws_pos(bytes, pos);
    if !is_digit(byte_at(bytes, pos)) {
        return None;
    }

    let mut hour = u32::from(bytes[pos] - b'0');
    pos += 1;
    if is_digit(byte_at(bytes, pos)) {
        hour = 10 * hour + u32::from(bytes[pos] - b'0');
        pos += 1;
    }
    if byte_at(bytes, pos) != b':' {
        return None;
    }
    pos += 1;
    if !is_digit(byte_at(bytes, pos)) || !is_digit(byte_at(bytes, pos + 1)) {
        return None;
    }
    let minute = 10 * u32::from(bytes[pos] - b'0') + u32::from(bytes[pos + 1] - b'0');
    pos += 2;
    if byte_at(bytes, pos) != b':' {
        return None;
    }
    pos += 1;
    if !is_digit(byte_at(bytes, pos)) || !is_digit(byte_at(bytes, pos + 1)) {
        return None;
    }
    let second = 10 * u32::from(bytes[pos] - b'0') + u32::from(bytes[pos + 1] - b'0');
    pos += 2;

    if pos < bytes.len() {
        if !is_lws(bytes[pos]) {
            return None;
        }
        pos = skip_lws_pos(bytes, pos);
    }

    Some((hour, minute, second, pos))
}

fn parse_numeric_date_after_weekday(input: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    if !is_digit(byte_at(input, pos)) {
        return None;
    }

    let mut day = u32::from(input[pos] - b'0');
    pos += 1;
    if is_digit(byte_at(input, pos)) {
        day = 10 * day + u32::from(input[pos] - b'0');
        pos += 1;
    }

    let month_zero_based;
    let year;
    if byte_at(input, pos) == b' ' {
        // RFC1123: 2DIGIT SP month SP 4DIGIT. Upstream accepts a one-digit
        // day as a consequence of its manual two-digit scan.
        pos += 1;
        month_zero_based = month_number_zero_based(input.get(pos..pos + 3)?)?;
        pos += span_token(&input[pos..]);
        if !is_lws(byte_at(input, pos)) {
            return None;
        }
        pos += 1;
        if !(is_digit(byte_at(input, pos))
            && is_digit(byte_at(input, pos + 1))
            && is_digit(byte_at(input, pos + 2))
            && is_digit(byte_at(input, pos + 3)))
        {
            return None;
        }
        year = 1000 * u32::from(input[pos] - b'0')
            + 100 * u32::from(input[pos + 1] - b'0')
            + 10 * u32::from(input[pos + 2] - b'0')
            + u32::from(input[pos + 3] - b'0');
        pos += 4;
    } else if byte_at(input, pos) == b'-' {
        // RFC850/RFC2822: 2DIGIT "-" month "-" 2/4DIGIT.
        pos += 1;
        month_zero_based = month_number_zero_based(input.get(pos..pos + 3)?)?;
        if byte_at(input, pos + 3) != b'-'
            || !is_digit(byte_at(input, pos + 4))
            || !is_digit(byte_at(input, pos + 5))
        {
            return None;
        }
        let mut parsed_year =
            10 * u32::from(input[pos + 4] - b'0') + u32::from(input[pos + 5] - b'0');
        if is_digit(byte_at(input, pos + 6)) && is_digit(byte_at(input, pos + 7)) {
            parsed_year = parsed_year * 100
                + 10 * u32::from(input[pos + 6] - b'0')
                + u32::from(input[pos + 7] - b'0');
            year = parsed_year;
            pos += 8;
        } else {
            year = if parsed_year >= 70 {
                1900 + parsed_year
            } else {
                2000 + parsed_year
            };
            pos += 6;
        }
    } else {
        return None;
    }

    let (hour, minute, second, after_time) = parse_time(input, pos)?;
    pos = after_time;

    if pos < input.len() {
        let zone_start = pos;
        pos += span_token(&input[pos..]);
        pos = skip_lws_pos(input, pos);
        let zone = input.get(zone_start..zone_start + 3).unwrap_or(&[]);
        if !zone.eq_ignore_ascii_case(b"GMT") && !zone.eq_ignore_ascii_case(b"UCT") {
            return None;
        }
    }

    let value = valid_and_to_ntp_zero_month(year, month_zero_based, day, hour, minute, second)?;
    Some((value, pos))
}

fn valid_and_to_ntp_zero_month(
    year: u32,
    month_zero_based: u8,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<u64> {
    valid_and_to_ntp(year, month_zero_based + 1, day, hour, minute, second)
}

fn month_number_zero_based(token: &[u8]) -> Option<u8> {
    month_number(token).map(|month| month - 1)
}

fn parse_asctime(input: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    // Entered after the weekday token has already been skipped by the
    // upstream-style dispatcher. Parse `month SP day SP time SP year`.
    let month_zero_based = month_number_zero_based(input.get(pos..pos + 3)?)?;
    pos += span_token(&input[pos..]);
    if !is_lws(byte_at(input, pos)) {
        return None;
    }
    pos += 1;
    while is_lws(byte_at(input, pos)) {
        pos += 1;
    }
    if !is_digit(byte_at(input, pos)) {
        return None;
    }

    let mut day = u32::from(input[pos] - b'0');
    pos += 1;
    if is_digit(byte_at(input, pos)) {
        day = 10 * day + u32::from(input[pos] - b'0');
        pos += 1;
    }

    let (hour, minute, second, after_time) = parse_time(input, pos)?;
    pos = after_time;

    // Unix-date timezone forms are case-sensitive in upstream msg_date.c.
    if input
        .get(pos..pos + 4)
        .is_some_and(|z| z == b"GMT " || z == b"UTC ")
    {
        pos += 4;
    } else if input.get(pos..pos + 3).is_some_and(|z| z == b"UT ") {
        pos += 3;
    }

    if !(is_digit(byte_at(input, pos))
        && is_digit(byte_at(input, pos + 1))
        && is_digit(byte_at(input, pos + 2))
        && is_digit(byte_at(input, pos + 3)))
    {
        return None;
    }
    let year = 1000 * u32::from(input[pos] - b'0')
        + 100 * u32::from(input[pos + 1] - b'0')
        + 10 * u32::from(input[pos + 2] - b'0')
        + u32::from(input[pos + 3] - b'0');
    pos += 4;

    let value = valid_and_to_ntp_zero_month(year, month_zero_based, day, hour, minute, second)?;
    Some((value, pos))
}

/// Returns the current time in seconds since the 1900 Sofia/NTP epoch.
pub fn msg_now() -> u64 {
    sofia_su::time::SuTime::now().tv_sec
}

/// Parses an RFC 1123, RFC 850, RFC 2822-style, or asctime date.
///
/// Returns the date as seconds since 1900-01-01 00:00:00 GMT and the number
/// of bytes consumed. Valid dates before 1900 saturate to zero; years more
/// than 135 years after the epoch saturate to `0xfdeefb80`, matching
/// upstream's `time_t` overflow guard.
pub fn msg_date_d(input: &[u8]) -> Result<(u64, usize)> {
    let input = c_prefix(input);
    if input.is_empty() || !is_token(input[0]) {
        return Err(MsgError::InvalidDate);
    }

    // Upstream unconditionally skips the first token as the weekday token;
    // its content is not otherwise used. A comma after it is optional in the
    // control flow because non-comma input subsequently fails the digit test.
    let mut pos = span_token(input);
    if byte_at(input, pos) == b',' {
        pos += 1;
    }
    while is_lws(byte_at(input, pos)) {
        pos += 1;
    }

    if is_digit(byte_at(input, pos)) {
        if let Some(parsed) = parse_numeric_date_after_weekday(input, pos) {
            return Ok(parsed);
        }
    } else if is_alpha(byte_at(input, pos)) {
        if let Some(parsed) = parse_asctime(input, pos) {
            return Ok(parsed);
        }
    }

    Err(MsgError::InvalidDate)
}

/// Formats seconds since the 1900 epoch as an RFC 1123 GMT date.
pub fn msg_date_e(date: u64) -> Vec<u8> {
    const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    fn year_days(year: u64) -> u64 {
        let y = year - 1;
        y * 365 + y / 4 - y / 100 + y / 400
    }

    let days = date / DAY_SECONDS;
    let seconds_in_day = date % DAY_SECONDS;
    let weekday = WEEKDAYS[(days % 7) as usize];
    let hour = seconds_in_day / 3600;
    let minute = (seconds_in_day % 3600) / 60;
    let second = seconds_in_day % 60;

    // Find the greatest year whose first day is not after absolute_day.
    // Binary search keeps even u64::MAX formatting bounded, unlike the
    // year-at-a-time adjustment loop in upstream C.
    let absolute_day = days + year_days(1900);
    let mut low = 1900u64;
    let mut high = 1900 + days / 365 + 2;
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if year_days(middle) <= absolute_day {
            low = middle;
        } else {
            high = middle;
        }
    }
    let year = low;

    let mut remaining_days = absolute_day - year_days(year);
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let mut month_index = 0usize;
    let mut days_in_month = 31u64;
    while remaining_days >= days_in_month {
        remaining_days -= days_in_month;
        month_index += 1;
        days_in_month = match month_index {
            0 | 2 | 4 | 6 | 7 | 9 | 11 => 31,
            1 if leap => 29,
            1 => 28,
            _ => 30,
        };
    }
    let day = remaining_days + 1;

    format!(
        "{weekday}, {day:02} {} {year:04} {hour:02}:{minute:02}:{second:02} GMT",
        MONTHS[month_index]
    )
    .into_bytes()
}

/// Parses decimal delta-seconds and trailing linear whitespace.
pub fn msg_delta_d(input: &[u8]) -> Result<(u64, usize)> {
    let input = c_prefix(input);
    if !is_digit(byte_at(input, 0)) {
        return Err(MsgError::InvalidDate);
    }
    let mut pos = 0usize;
    let mut value = 0u64;
    while is_digit(byte_at(input, pos)) {
        value = value
            .saturating_mul(10)
            .saturating_add(u64::from(input[pos] - b'0'));
        pos += 1;
    }
    pos = skip_lws_pos(input, pos);
    Ok((value, pos))
}

/// Formats delta-seconds as decimal ASCII.
pub fn msg_delta_e(delta: u64) -> Vec<u8> {
    delta.to_string().into_bytes()
}

/// Parses either a delta-seconds value or a date, preferring delta when the
/// input starts with a digit, like upstream `msg_date_delta_d()`.
pub fn msg_date_delta_d(input: &[u8]) -> Result<(u64, usize)> {
    let input = c_prefix(input);
    if is_digit(byte_at(input, 0)) {
        msg_delta_d(input)
    } else {
        msg_date_d(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(input: &str) -> u64 {
        msg_date_d(input.as_bytes()).unwrap().0
    }

    #[test]
    fn upstream_date_vectors() {
        assert_eq!(date("Mon,  1 Jan 1900 00:00:00 GMT"), 0);
        assert_eq!(date("Mon, 01 Jan 1900 00:00:01 GMT"), 1);
        assert_eq!(msg_date_e(1), b"Mon, 01 Jan 1900 00:00:01 GMT");
        assert_eq!(date("Thursday, 01-Jan-70 00:00:01 GMT"), 2_208_988_801);
        assert_eq!(date("Wednesday, 09-Nov-99 23:12:40 GMT"), 3_151_177_960);
        assert_eq!(date("Wednesday, 01-Sep-04 23:12:40 GMT"), 3_303_069_160);
        assert_eq!(date("Monday, 01-Jan-1900 00:00:01 GMT"), 1);
        assert_eq!(date("Mon Jan  1 00:00:01 1900"), 1);
        assert_eq!(date("Mon,  1 Jan 1899 24:00:00 GMT"), 0);
        assert_eq!(date("Mon, 29 Feb 1896 23:59:59 GMT"), 0);
    }

    #[test]
    fn invalid_upstream_vectors() {
        for input in [
            "Mo",
            "Mon,  1 Jan 19100 00:00:00 GMT",
            "Mon,  1 Jan 1900 00:00:",
            "Mon,  1 Jan 1900 25:00:00 GMT",
            "Mon, 30 Feb 1896 23:59:59 GMT",
            "Mon, 32 Jan 1900 24:00:00 GMT",
            "Mon, 27 Fev 1900 24:00:00 GMT",
        ] {
            assert!(msg_date_d(input.as_bytes()).is_err(), "{input}");
        }
    }

    #[test]
    fn date_encoder_uses_correct_weekdays() {
        assert_eq!(msg_date_e(2_208_988_801), b"Thu, 01 Jan 1970 00:00:01 GMT");
        assert_eq!(msg_date_e(3_151_177_960), b"Tue, 09 Nov 1999 23:12:40 GMT");
    }

    #[test]
    fn delta_parsing_and_formatting() {
        assert_eq!(msg_delta_d(b"3600 \r\n").unwrap(), (3600, 5));
        assert_eq!(msg_delta_e(3600), b"3600");
        assert_eq!(msg_date_delta_d(b"42").unwrap(), (42, 2));
        assert!(msg_delta_d(b"x42").is_err());
    }
    #[test]
    fn formatter_handles_large_values_without_unbounded_iteration() {
        let encoded = msg_date_e(u64::MAX);
        assert!(encoded.windows(4).any(|window| window == b" GMT"));
    }
}
