//! Subscription states and `Subscription-State` header helpers.
//!
//! The wire behavior follows RFC 3265 as updated by RFC 6665. `Embryonic` is
//! a local, pre-notification state inherited from Sofia-SIP's NEA state
//! machine and is never a valid wire substate.

use crate::error::{NeaError, Result};

/// Subscription state machine state.
///
/// `Extended` corresponds to an implementation-specific wire token. The token
/// itself is carried by [`SubscriptionState::extension`], mirroring upstream
/// Sofia-SIP's split between `nea_extended` and `s_extended`.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub enum SubState {
    /// Extension substate token.
    Extended,
    /// Locally created subscription before its first NOTIFY.
    #[default]
    Embryonic,
    /// Subscription has been received but authorization is incomplete.
    Pending,
    /// Subscription is authorized and active.
    Active,
    /// Subscription has ended.
    Terminated,
}

impl SubState {
    /// Parses the wire substate token. Unknown tokens are extension states.
    #[must_use]
    pub fn parse_token(token: impl AsRef<[u8]>) -> (Self, Option<String>) {
        let token = token.as_ref();
        if token.eq_ignore_ascii_case(b"pending") {
            (Self::Pending, None)
        } else if token.eq_ignore_ascii_case(b"active") {
            (Self::Active, None)
        } else if token.eq_ignore_ascii_case(b"terminated") {
            (Self::Terminated, None)
        } else {
            (
                Self::Extended,
                Some(String::from_utf8_lossy(token).into_owned()),
            )
        }
    }

    /// Returns whether this state is the terminal state.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Terminated)
    }
}

/// Standard or extension termination reason from RFC 6665 Section 8.4.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum TerminationReason {
    /// The notifier intentionally deactivated the subscription; retrying is
    /// appropriate.
    Deactivated,
    /// The notifier is temporarily unavailable; honor `retry-after` when
    /// present.
    Probation,
    /// The watcher was rejected by authorization policy.
    Rejected,
    /// The subscription expired without a refresh.
    Timeout,
    /// The notifier stopped trying to deliver notifications.
    Giveup,
    /// The notification resource no longer exists.
    NoResource,
    /// The resource state is invariant and further notifications are useless.
    Invariant,
    /// Extension reason token.
    Extension(String),
}

impl TerminationReason {
    /// Parses a reason token. Standard reason matching is ASCII-case-insensitive.
    #[must_use]
    pub fn parse(token: impl AsRef<str>) -> Self {
        let token = token.as_ref();
        if token.eq_ignore_ascii_case("deactivated") {
            Self::Deactivated
        } else if token.eq_ignore_ascii_case("probation") {
            Self::Probation
        } else if token.eq_ignore_ascii_case("rejected") {
            Self::Rejected
        } else if token.eq_ignore_ascii_case("timeout") {
            Self::Timeout
        } else if token.eq_ignore_ascii_case("giveup") {
            Self::Giveup
        } else if token.eq_ignore_ascii_case("noresource") {
            Self::NoResource
        } else if token.eq_ignore_ascii_case("invariant") {
            Self::Invariant
        } else {
            Self::Extension(token.to_owned())
        }
    }

    /// Returns the canonical wire token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Deactivated => "deactivated",
            Self::Probation => "probation",
            Self::Rejected => "rejected",
            Self::Timeout => "timeout",
            Self::Giveup => "giveup",
            Self::NoResource => "noresource",
            Self::Invariant => "invariant",
            Self::Extension(token) => token.as_str(),
        }
    }
}

/// Parsed or constructible `Subscription-State` header value.
///
/// Unknown parameters are retained in [`Self::extension_params`] in their
/// canonical `name[=value]` form, without the leading semicolon.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubscriptionState {
    /// Parsed high-level state.
    pub state: SubState,
    /// Extension substate token. Required when `state` is [`SubState::Extended`].
    pub extension: Option<String>,
    /// Remaining subscription lifetime in seconds.
    pub expires: Option<u32>,
    /// Termination reason.
    pub reason: Option<TerminationReason>,
    /// Retry interval in seconds, meaningful primarily for `probation`.
    pub retry_after: Option<u32>,
    /// Unknown or extension parameters in `name[=value]` form.
    pub extension_params: Vec<Vec<u8>>,
}

impl SubscriptionState {
    /// Creates a pending value with an optional expiry.
    #[must_use]
    pub fn pending(expires: Option<u32>) -> Self {
        Self {
            state: SubState::Pending,
            expires,
            ..Self::default()
        }
    }

    /// Creates an active value with an optional expiry.
    #[must_use]
    pub fn active(expires: Option<u32>) -> Self {
        Self {
            state: SubState::Active,
            expires,
            ..Self::default()
        }
    }

    /// Creates a terminated value with an optional reason and retry interval.
    #[must_use]
    pub fn terminated(reason: Option<TerminationReason>, retry_after: Option<u32>) -> Self {
        Self {
            state: SubState::Terminated,
            reason,
            retry_after,
            ..Self::default()
        }
    }

    /// Parses a complete `Subscription-State` header value.
    pub fn parse(input: impl AsRef<[u8]>) -> Result<Self> {
        let wire = sofia_sip::SubscriptionState::parse(input.as_ref())?;
        Self::from_sip(&wire)
    }

    /// Converts a typed `sofia-sip` header value into NEA's semantic form.
    pub fn from_sip(wire: &sofia_sip::SubscriptionState) -> Result<Self> {
        let (state, extension) = SubState::parse_token(&wire.substate);
        let expires = wire.expires.as_deref().map(parse_u32_token).transpose()?;
        let retry_after = wire
            .retry_after
            .as_deref()
            .map(parse_u32_token)
            .transpose()?;
        let reason = wire
            .reason
            .as_deref()
            .map(|reason| TerminationReason::parse(String::from_utf8_lossy(reason).as_ref()));
        let extension_params = wire
            .params
            .iter()
            .filter(|param| {
                !param_name_matches(param, b"expires")
                    && !param_name_matches(param, b"reason")
                    && !param_name_matches(param, b"retry-after")
            })
            .map(|param| param.to_vec())
            .collect();
        Ok(Self {
            state,
            extension,
            expires,
            reason,
            retry_after,
            extension_params,
        })
    }

    /// Encodes this value in canonical wire form.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.substate_token()?.as_bytes().to_vec();
        if let Some(expires) = self.expires {
            out.extend_from_slice(format!(";expires={expires}").as_bytes());
        }
        if let Some(reason) = &self.reason {
            if !valid_token(reason.as_str()) {
                return Err(NeaError::InvalidMessage(format!(
                    "invalid termination reason token '{}'",
                    reason.as_str()
                )));
            }
            out.extend_from_slice(b";reason=");
            out.extend_from_slice(reason.as_str().as_bytes());
        }
        if let Some(retry_after) = self.retry_after {
            out.extend_from_slice(format!(";retry-after={retry_after}").as_bytes());
        }
        for param in &self.extension_params {
            if !param.is_empty() {
                out.push(b';');
                out.extend_from_slice(param);
            }
        }
        Ok(out)
    }

    /// Encodes this value as a UTF-8 wire string.
    pub fn encode_string(&self) -> Result<String> {
        String::from_utf8(self.encode()?).map_err(|error| {
            NeaError::InvalidMessage(format!("Subscription-State is not UTF-8: {error}"))
        })
    }

    /// Converts this semantic value to the typed representation used by
    /// `sofia-sip` messages.
    pub fn to_sip(&self) -> Result<sofia_sip::SubscriptionState> {
        let substate = self.substate_token()?.as_bytes().to_vec();
        let mut params = Vec::new();
        if let Some(expires) = self.expires {
            params.push(sofia_msg::MsgParam::from_slice(
                format!("expires={expires}").as_bytes(),
            ));
        }
        if let Some(reason) = &self.reason {
            if !valid_token(reason.as_str()) {
                return Err(NeaError::InvalidMessage(format!(
                    "invalid termination reason token '{}'",
                    reason.as_str()
                )));
            }
            params.push(sofia_msg::MsgParam::from_slice(
                format!("reason={}", reason.as_str()).as_bytes(),
            ));
        }
        if let Some(retry_after) = self.retry_after {
            params.push(sofia_msg::MsgParam::from_slice(
                format!("retry-after={retry_after}").as_bytes(),
            ));
        }
        params.extend(
            self.extension_params
                .iter()
                .map(|param| sofia_msg::MsgParam::from_slice(param)),
        );
        Ok(sofia_sip::SubscriptionState {
            reason: self
                .reason
                .as_ref()
                .map(|reason| reason.as_str().as_bytes().to_vec()),
            retry_after: self.retry_after.map(|value| value.to_string().into_bytes()),
            expires: self.expires.map(|value| value.to_string().into_bytes()),
            substate,
            params,
        })
    }

    fn substate_token(&self) -> Result<&str> {
        match self.state {
            SubState::Pending => Ok("pending"),
            SubState::Active => Ok("active"),
            SubState::Terminated => Ok("terminated"),
            SubState::Embryonic => Err(NeaError::InvalidState(
                "embryonic is a local state and cannot be encoded".to_owned(),
            )),
            SubState::Extended => {
                let token = self.extension.as_deref().ok_or_else(|| {
                    NeaError::InvalidState(
                        "extended Subscription-State requires an extension token".to_owned(),
                    )
                })?;
                if valid_token(token) {
                    Ok(token)
                } else {
                    Err(NeaError::InvalidState(format!(
                        "invalid extension Subscription-State token '{token}'"
                    )))
                }
            }
        }
    }
}

fn parse_u32_token(input: &[u8]) -> Result<u32> {
    if input.is_empty() || !input.iter().all(u8::is_ascii_digit) {
        return Err(NeaError::InvalidMessage(
            "Subscription-State numeric parameter is malformed".to_owned(),
        ));
    }
    let text = std::str::from_utf8(input).map_err(|_| {
        NeaError::InvalidMessage("Subscription-State number is not UTF-8".to_owned())
    })?;
    text.parse::<u32>().map_err(|_| {
        NeaError::InvalidMessage("Subscription-State numeric parameter is out of range".to_owned())
    })
}

fn param_name_matches(param: &[u8], name: &[u8]) -> bool {
    let param_name_len = param
        .iter()
        .position(|byte| *byte == b'=')
        .unwrap_or(param.len());
    param_name_len == name.len() && param[..param_name_len].eq_ignore_ascii_case(name)
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.' | b'!' | b'%' | b'*' | b'_' | b'+' | b'`' | b'\'' | b'~'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_active_subscription_state() {
        let state = SubscriptionState::parse("active;expires=3599;vendor=yes").unwrap();
        assert_eq!(state.state, SubState::Active);
        assert_eq!(state.expires, Some(3599));
        assert_eq!(state.extension_params, vec![b"vendor=yes".to_vec()]);
        assert_eq!(
            state.encode_string().unwrap(),
            "active;expires=3599;vendor=yes"
        );
    }

    #[test]
    fn parses_terminated_reason_and_retry_after() {
        let state = SubscriptionState::parse("terminated;reason=probation;retry-after=17").unwrap();
        assert_eq!(state.state, SubState::Terminated);
        assert_eq!(state.reason, Some(TerminationReason::Probation));
        assert_eq!(state.retry_after, Some(17));
    }

    #[test]
    fn unknown_substate_is_extended() {
        let state = SubscriptionState::parse("example-state;expires=9").unwrap();
        assert_eq!(state.state, SubState::Extended);
        assert_eq!(state.extension.as_deref(), Some("example-state"));
        assert_eq!(state.encode_string().unwrap(), "example-state;expires=9");
    }

    #[test]
    fn embryonic_cannot_be_encoded() {
        assert!(SubscriptionState::default().encode().is_err());
    }

    #[test]
    fn extension_reason_round_trips() {
        let state = SubscriptionState::parse("terminated;reason=vendor-reason").unwrap();
        assert_eq!(
            state.reason,
            Some(TerminationReason::Extension("vendor-reason".to_owned()))
        );
        assert_eq!(
            state.encode_string().unwrap(),
            "terminated;reason=vendor-reason"
        );
    }

    #[test]
    fn malformed_numeric_parameter_is_rejected() {
        assert!(SubscriptionState::parse("active;expires=tomorrow").is_err());
    }
}
