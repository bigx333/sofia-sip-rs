//! RFC 3840/3841 caller-preference feature-tag parsing and matching.
//!
//! This is a safe port of the useful parts of upstream `sip_pref_util.c`.

use sofia_msg::{mime::msg_q_value, msg_params_find, MsgParam};

use crate::addr::Contact;
use crate::ext::CallerPrefsValue;

/// One parsed caller-preference predicate.
#[derive(Clone, Debug, PartialEq)]
pub enum SipPref {
    /// Case-insensitive literal token. Boolean `TRUE`/`FALSE` are literals.
    Literal(Vec<u8>),
    /// Case-sensitive string written as `<string>`.
    String(Vec<u8>),
    /// Inclusive numeric range.
    Range {
        /// Lower bound.
        lower: f64,
        /// Upper bound.
        upper: f64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrefKind {
    Literal,
    String,
    Range,
}

impl SipPref {
    fn kind(&self) -> PrefKind {
        match self {
            Self::Literal(_) => PrefKind::Literal,
            Self::String(_) => PrefKind::String,
            Self::Range { .. } => PrefKind::Range,
        }
    }

    /// Matches another preference using upstream `sip_prefs_match()` rules.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Literal(a), Self::Literal(b)) => a.eq_ignore_ascii_case(b),
            (Self::String(a), Self::String(b)) => a == b,
            (
                Self::Range {
                    lower: a_lower,
                    upper: a_upper,
                },
                Self::Range {
                    lower: b_lower,
                    upper: b_upper,
                },
            ) => a_lower <= b_upper && a_upper >= b_lower,
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
struct PrefParser<'a> {
    input: &'a [u8],
    pos: usize,
    expected: Option<PrefKind>,
    done: bool,
}

fn skip_ws(input: &[u8], mut pos: usize) -> usize {
    while input
        .get(pos)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    {
        pos += 1;
    }
    pos
}

fn byte_at(input: &[u8], pos: usize) -> u8 {
    input.get(pos).copied().unwrap_or(0)
}

fn parse_number(input: &[u8], start: usize) -> (f64, usize) {
    let mut pos = start;
    let negative = match byte_at(input, pos) {
        b'+' => {
            pos += 1;
            false
        }
        b'-' => {
            pos += 1;
            true
        }
        _ => false,
    };
    if !byte_at(input, pos).is_ascii_digit() {
        return (0.0, start);
    }

    let mut value = 0.0f64;
    while byte_at(input, pos).is_ascii_digit() {
        value = value * 10.0 + f64::from(input[pos] - b'0');
        pos += 1;
        if value.is_infinite() || value > f64::MAX {
            value = f64::MAX;
        }
    }
    if byte_at(input, pos) == b'.' {
        pos += 1;
        let mut decimal = 0.1f64;
        while byte_at(input, pos).is_ascii_digit() {
            value += f64::from(input[pos] - b'0') * decimal;
            decimal *= 0.1;
            pos += 1;
        }
    }
    if value > f64::MAX || value.is_infinite() {
        value = f64::MAX;
    }
    if negative {
        value = -value;
    }
    (value, pos)
}

impl<'a> PrefParser<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            expected: None,
            done: false,
        }
    }

    /// Parses the next predicate. `Ok(None)` means clean end of input;
    /// `Err(())` means malformed or mixed-type input.
    fn next(&mut self) -> Result<Option<(SipPref, bool)>, ()> {
        if self.done {
            return Ok(None);
        }
        let input = self.input;
        if self.expected.is_none() {
            if input.is_empty() {
                self.done = true;
                self.pos = input.len();
                self.expected = Some(PrefKind::Literal);
                return Ok(Some((SipPref::Literal(b"TRUE".to_vec()), false)));
            }
            if input.eq_ignore_ascii_case(b"TRUE") || input.eq_ignore_ascii_case(b"\"TRUE\"") {
                self.done = true;
                self.pos = input.len();
                self.expected = Some(PrefKind::Literal);
                return Ok(Some((SipPref::Literal(b"TRUE".to_vec()), false)));
            }
            if input.eq_ignore_ascii_case(b"FALSE") || input.eq_ignore_ascii_case(b"\"FALSE\"") {
                self.done = true;
                self.pos = input.len();
                self.expected = Some(PrefKind::Literal);
                return Ok(Some((SipPref::Literal(b"FALSE".to_vec()), false)));
            }
        }

        let mut pos = self.pos;
        if pos == 0 && byte_at(input, pos) == b'"' && pos + 1 < input.len() {
            pos += 1;
            pos = skip_ws(input, pos);
        }
        if pos >= input.len() {
            self.done = true;
            return Ok(None);
        }

        let mut negated = false;
        if byte_at(input, pos) == b'!' {
            negated = true;
            pos = skip_ws(input, pos + 1);
        }

        let pref = match byte_at(input, pos) {
            b'#' => {
                pos = skip_ws(input, pos + 1);
                let (lower, upper, end);
                match byte_at(input, pos) {
                    b'=' => {
                        let (number, number_end) = parse_number(input, pos + 1);
                        if number_end == pos + 1 {
                            return Err(());
                        }
                        lower = number;
                        upper = number;
                        end = number_end;
                    }
                    b'<' if byte_at(input, pos + 1) == b'=' => {
                        let (number, number_end) = parse_number(input, pos + 2);
                        if number_end == pos + 2 {
                            return Err(());
                        }
                        lower = -f64::MAX;
                        upper = number;
                        end = number_end;
                    }
                    b'>' if byte_at(input, pos + 1) == b'=' => {
                        let (number, number_end) = parse_number(input, pos + 2);
                        if number_end == pos + 2 {
                            return Err(());
                        }
                        lower = number;
                        upper = f64::MAX;
                        end = number_end;
                    }
                    _ => {
                        let (first, first_end) = parse_number(input, pos);
                        if first_end == pos || byte_at(input, first_end) != b':' {
                            return Err(());
                        }
                        let (second, second_end) = parse_number(input, first_end + 1);
                        if second_end == first_end + 1 {
                            return Err(());
                        }
                        lower = first;
                        upper = second;
                        end = second_end;
                    }
                }
                pos = end;
                SipPref::Range { lower, upper }
            }
            b'<' => {
                pos += 1;
                let start = pos;
                while pos < input.len() && input[pos] != b'>' {
                    pos += 1;
                }
                if pos >= input.len() {
                    return Err(());
                }
                let value = input[start..pos].to_vec();
                pos += 1;
                SipPref::String(value)
            }
            byte if sofia_bnf::is_token(byte) => {
                let len = sofia_bnf::span_token(&input[pos..]);
                let value = input[pos..pos + len].to_vec();
                pos += len;
                SipPref::Literal(value)
            }
            _ => return Err(()),
        };

        pos = skip_ws(input, pos);
        if byte_at(input, pos) == b',' {
            pos = skip_ws(input, pos + 1);
        } else if byte_at(input, pos) == b'"' && pos + 1 == input.len() {
            pos += 1;
        } else if pos != input.len() {
            return Err(());
        }

        let kind = pref.kind();
        if let Some(expected) = self.expected {
            if expected != kind {
                return Err(());
            }
        } else {
            self.expected = Some(kind);
        }
        self.pos = pos;
        if pos >= input.len() {
            self.done = true;
        }
        Ok(Some((pref, negated)))
    }
}

/// Error returned when a caller-preference value is malformed or mixes
/// predicate types in one comma-separated value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("malformed caller-preference value")]
pub struct PrefParseError;

/// Checks whether two RFC 3840 feature-parameter values match.
///
/// Values are the contents after `=` in parameters such as
/// `methods="INVITE,MESSAGE"`. Empty values represent boolean TRUE, following
/// upstream's receiver-lenient behavior. Returns `Err(())` on a parse/type
/// error and `Ok(false)` when there is simply no match.
pub fn sip_prefs_matching(
    contact_value: impl AsRef<[u8]>,
    preference_value: impl AsRef<[u8]>,
) -> Result<bool, PrefParseError> {
    let contact_value = contact_value.as_ref();
    let preference_value = preference_value.as_ref();

    let mut nparser = PrefParser::new(preference_value);
    while let Some((npref, n_negated)) = nparser.next().map_err(|()| PrefParseError)? {
        let mut pparser = PrefParser::new(contact_value);
        let mut stopped_on_candidate = false;
        let mut stopped_pref: Option<(SipPref, bool)> = None;

        while let Some((ppref, p_negated)) = pparser.next().map_err(|()| PrefParseError)? {
            if ppref.kind() != npref.kind() {
                return Ok(false);
            }
            let candidate_matches = if npref.matches(&ppref) {
                !p_negated
            } else {
                p_negated
            };
            if candidate_matches {
                stopped_on_candidate = true;
                stopped_pref = Some((ppref, p_negated));
                break;
            }
        }
        let _ = stopped_pref;

        if stopped_on_candidate {
            if !n_negated {
                return Ok(true);
            }
        } else if n_negated {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Upstream-compatible alias for [`sip_is_caller_preference`].
#[must_use]
pub fn sip_is_callerpref(param: impl AsRef<[u8]>) -> bool {
    let param = param.as_ref();
    if param.is_empty() {
        return false;
    }
    let (param, plus) = if param[0] == b'+' {
        (&param[1..], true)
    } else {
        (param, false)
    };

    fn matches_name(param: &[u8], name: &[u8]) -> bool {
        param.len() >= name.len()
            && param[..name.len()].eq_ignore_ascii_case(name)
            && (param.len() == name.len() || param[name.len()] == b'=')
    }

    let base = match param.first().map(u8::to_ascii_lowercase) {
        Some(b'a') => {
            matches_name(param, b"audio")
                || matches_name(param, b"automata")
                || matches_name(param, b"application")
                || matches_name(param, b"actor")
        }
        Some(b'c') => matches_name(param, b"class") || matches_name(param, b"control"),
        Some(b'd') => {
            matches_name(param, b"duplex")
                || matches_name(param, b"data")
                || matches_name(param, b"description")
        }
        Some(b'e') => matches_name(param, b"events"),
        Some(b'i') => matches_name(param, b"isfocus"),
        Some(b'l') => matches_name(param, b"language"),
        Some(b'm') => matches_name(param, b"mobility") || matches_name(param, b"methods"),
        Some(b'p') => matches_name(param, b"priority"),
        Some(b's') => matches_name(param, b"schemes"),
        Some(b't') => matches_name(param, b"type"),
        Some(b'v') => matches_name(param, b"video"),
        _ => false,
    };

    base != plus
}

/// Alias using the exact spelling requested by the porting contract.
#[must_use]
pub fn sip_is_caller_preference(param: impl AsRef<[u8]>) -> bool {
    sip_is_callerpref(param)
}

/// True when a Contact has no caller-preference feature parameters.
#[must_use]
pub fn sip_contact_is_immune(contact: &Contact) -> bool {
    !contact.params.iter().any(sip_is_callerpref)
}

/// Result of matching one Contact against one Accept-Contact entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContactAcceptMatch {
    /// Whether the contact is acceptable (feature mismatches may still make
    /// the score zero depending on require/explicit).
    pub accepted: bool,
    /// Number of matching feature tags.
    pub matched: usize,
    /// Number of feature tags in the Accept-Contact entry.
    pub total: usize,
    /// Whether malformed mixed preference values were encountered.
    pub parse_error: bool,
}

fn split_param(param: &[u8]) -> (&[u8], &[u8]) {
    if let Some(eq) = param.iter().position(|byte| *byte == b'=') {
        (&param[..eq], &param[eq + 1..])
    } else {
        (param, b"")
    }
}

/// Matches Contact against one Accept-Contact entry, following RFC 3841
/// section 7.2.4 and upstream `sip_contact_accept()`.
#[must_use]
pub fn sip_contact_accept(contact: &Contact, accept: &CallerPrefsValue) -> ContactAcceptMatch {
    let mut matched = 0usize;
    let mut total = 0usize;
    let mut parse_error = false;

    for accepted_param in &accept.params {
        if !sip_is_callerpref(accepted_param) {
            continue;
        }
        total += 1;
        let Some(contact_value) = msg_params_find(&contact.params, accepted_param) else {
            continue;
        };
        let (_, preference_value) = split_param(accepted_param);
        match sip_prefs_matching(contact_value, preference_value) {
            Ok(true) => matched += 1,
            Ok(false) => {
                return ContactAcceptMatch {
                    accepted: false,
                    matched,
                    total,
                    parse_error,
                };
            }
            Err(PrefParseError) => {
                parse_error = true;
                return ContactAcceptMatch {
                    accepted: false,
                    matched,
                    total,
                    parse_error,
                };
            }
        }
    }

    ContactAcceptMatch {
        accepted: true,
        matched,
        total,
        parse_error,
    }
}

/// True when Contact is rejected by one Reject-Contact entry.
#[must_use]
pub fn sip_contact_reject(contact: &Contact, reject: &CallerPrefsValue) -> bool {
    let result = sip_contact_accept(contact, reject);
    result.accepted && result.matched == result.total && result.total > 0
}

/// Returns a copy of Contact with all caller-preference feature parameters removed.
#[must_use]
pub fn sip_contact_immunize(contact: &Contact) -> Contact {
    let mut immunized = contact.clone();
    immunized.params.retain(|param| !sip_is_callerpref(param));
    // Refresh shortcuts after parameter removal.
    immunized.q = msg_params_find(&immunized.params, b"q").map(MsgParam::from_slice);
    immunized.expires = msg_params_find(&immunized.params, b"expires").map(MsgParam::from_slice);
    immunized
}

/// Calculates the RFC 3841 caller-preference score in thousandths.
///
/// Returns `-1` when rejected, `1000` for an immune contact, and otherwise an
/// integer in `0..=1000`, matching upstream `sip_contact_score()`.
#[must_use]
pub fn sip_contact_score(
    contact: &Contact,
    accept: &[CallerPrefsValue],
    reject: &[CallerPrefsValue],
) -> i32 {
    if sip_contact_is_immune(contact) {
        return 1000;
    }
    if reject
        .iter()
        .any(|entry| sip_contact_reject(contact, entry))
    {
        return -1;
    }

    let mut total = 0u64;
    let mut matched_entries = 0u64;
    let scale = 1000u64;

    for entry in accept {
        let result = sip_contact_accept(contact, entry);
        if !result.accepted {
            if entry.require {
                return 0;
            }
            continue;
        }

        matched_entries += 1;
        let mut matched = result.matched as u64;
        if matched < result.total as u64 && entry.explicit {
            matched = 0;
            if entry.require {
                return 0;
            }
        }
        if matched > 0 && result.total > 0 {
            let fraction = scale * matched / result.total as u64
                + u64::from(2 * matched >= result.total as u64);
            let q = entry
                .q
                .as_deref()
                .map_or(1000, |q| u64::from(msg_q_value(Some(q))));
            total += q * fraction;
        }
    }

    if matched_entries == 0 {
        return 0;
    }
    total /= matched_entries;
    if total < scale * 1000 {
        (total / scale) as i32
    } else {
        1000
    }
}

/// Case-insensitive parameter-name lookup used internally by callers needing
/// upstream-compatible convenience behavior.
#[must_use]
pub fn pref_param<'a>(params: &'a [MsgParam], name: &[u8]) -> Option<&'a [u8]> {
    msg_params_find(params, name)
}
