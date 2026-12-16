//! User-agent configuration.

use std::net::SocketAddr;
use std::time::Duration;

use sofia_nta::NtaConfig;
use sofia_tport::TransportProtocol;
use sofia_url::Url;

use crate::error::{NuaError, Result};
use crate::outbound::OutboundConfig;

/// Configuration for a high-level SIP user agent.
///
/// Upstream exposes these values through `NUTAG_*` tagged arguments. The Rust
/// port keeps them in one typed structure. Durations in `nta_config` control
/// transaction retransmission; the session and registration values here are
/// protocol intervals in seconds.
#[derive(Clone, Debug)]
pub struct NuaConfig {
    /// Local address on which signaling transports are bound. Port zero is
    /// supported and is the normal choice for loopback tests.
    pub bind_addr: SocketAddr,
    /// Transport protocols to bind. The first protocol is used in the
    /// automatic Contact URI when `contact_uri` is not supplied.
    pub transport_protocols: Vec<TransportProtocol>,
    /// Local address-of-record used in From headers, for example
    /// `sip:alice@example.com`.
    pub from_uri: String,
    /// Contact URI advertised in dialogs and registrations. If absent, one is
    /// derived from `from_uri`, the bound transport address, and the first
    /// transport protocol.
    pub contact_uri: Option<String>,
    /// User-Agent/Server header value.
    pub user_agent: String,
    /// Default registrar URI used by `NuaHandle::register` when the handle
    /// itself has no explicit target.
    pub registrar: Option<String>,
    /// Default outbound proxy URI. It is copied into the transaction layer's
    /// RFC 3263 default-proxy setting.
    pub outbound_proxy: Option<String>,
    /// RFC 5626 outbound behavior. Instance/flow identity is emitted in
    /// REGISTER contacts when configured here; NAT detection through rport is
    /// enabled by default.
    pub outbound: OutboundConfig,
    /// Automatically answer an incoming initial INVITE with 200 OK after the
    /// alerting response.
    pub auto_answer: bool,
    /// Automatically send the end-to-end ACK for a successful outgoing INVITE.
    pub auto_ack: bool,
    /// Automatically send 180 Ringing for an incoming initial INVITE.
    pub auto_alert: bool,
    /// RFC 4028 session-expiration interval in seconds. Zero disables the
    /// Session-Expires offer.
    pub session_timer_secs: u64,
    /// RFC 4028 minimum session-expiration interval in seconds.
    pub min_se: u64,
    /// Tokens sent in Supported headers. `100rel`, `timer`, `replaces`, and
    /// `outbound` are normally included by default.
    pub supported: Vec<String>,
    /// Methods sent in Allow headers and accepted by the user agent.
    pub allow: Vec<String>,
    /// Whether INVITE sessions carry SDP and use the offer/answer engine.
    pub media_enable: bool,
    /// Local SDP template. A minimal audio template is generated when this is
    /// absent and `media_enable` is true.
    pub local_sdp: Option<String>,
    /// Transaction-layer configuration. `user_agent` and `default_proxy` are
    /// synchronized from the high-level configuration when the agent starts.
    pub nta_config: NtaConfig,
    /// Requested registration lifetime in seconds.
    pub register_expires: u32,
}

impl Default for NuaConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:0".parse().expect("valid default address"),
            transport_protocols: vec![TransportProtocol::Udp],
            from_uri: "sip:nua@localhost.invalid".to_owned(),
            contact_uri: None,
            user_agent: "sofia-nua/0.1".to_owned(),
            registrar: None,
            outbound_proxy: None,
            outbound: OutboundConfig::default(),
            auto_answer: false,
            auto_ack: true,
            auto_alert: true,
            session_timer_secs: 1800,
            min_se: 90,
            supported: vec![
                "100rel".to_owned(),
                "timer".to_owned(),
                "replaces".to_owned(),
                "outbound".to_owned(),
            ],
            allow: vec![
                "INVITE".to_owned(),
                "ACK".to_owned(),
                "CANCEL".to_owned(),
                "BYE".to_owned(),
                "OPTIONS".to_owned(),
                "MESSAGE".to_owned(),
                "INFO".to_owned(),
                "UPDATE".to_owned(),
                "PRACK".to_owned(),
                "SUBSCRIBE".to_owned(),
                "NOTIFY".to_owned(),
                "REFER".to_owned(),
                "PUBLISH".to_owned(),
                "REGISTER".to_owned(),
            ],
            media_enable: true,
            local_sdp: None,
            nta_config: NtaConfig::default(),
            register_expires: 3600,
        }
    }
}

fn validate_sip_uri(field: &str, value: &str) -> Result<()> {
    let url = Url::parse(value)
        .map_err(|error| NuaError::InvalidConfiguration(format!("invalid {field}: {error}")))?;
    if !matches!(
        url.scheme,
        sofia_url::UrlScheme::Sip | sofia_url::UrlScheme::Sips
    ) {
        return Err(NuaError::InvalidConfiguration(format!(
            "{field} must use a sip: or sips: URI"
        )));
    }
    Ok(())
}

impl NuaConfig {
    /// Configuration with fast transaction timers suitable for loopback tests.
    #[must_use]
    pub fn fast_test() -> Self {
        let mut nta_config = NtaConfig::fast_test();
        nta_config.timer_overrides.timer_b = Some(Duration::from_millis(160));
        nta_config.timer_overrides.timer_c = Some(Duration::from_millis(500));
        nta_config.timer_overrides.timer_d = Some(Duration::from_millis(80));
        nta_config.timer_overrides.timer_f = Some(Duration::from_millis(160));
        nta_config.timer_overrides.timer_h = Some(Duration::from_millis(200));
        nta_config.timer_overrides.timer_i = Some(Duration::from_millis(50));
        nta_config.timer_overrides.timer_j = Some(Duration::from_millis(80));
        nta_config.timer_overrides.timer_k = Some(Duration::from_millis(80));
        Self {
            nta_config,
            session_timer_secs: 12,
            min_se: 4,
            register_expires: 8,
            ..Self::default()
        }
    }

    /// Validate the high-level configuration and the URIs it embeds.
    pub fn validate(&self) -> Result<()> {
        if self.transport_protocols.is_empty() {
            return Err(NuaError::InvalidConfiguration(
                "at least one transport protocol is required".to_owned(),
            ));
        }
        validate_sip_uri("from_uri", &self.from_uri)?;
        if let Some(contact) = &self.contact_uri {
            validate_sip_uri("contact_uri", contact)?;
        }
        if let Some(registrar) = &self.registrar {
            validate_sip_uri("registrar", registrar)?;
        }
        if let Some(proxy) = &self.outbound_proxy {
            validate_sip_uri("outbound_proxy", proxy)?;
        }
        self.outbound.validate()?;
        for (field, values) in [("allow", &self.allow), ("supported", &self.supported)] {
            for value in values {
                if value.is_empty() || sofia_bnf::span_rfc3261_token(value) != value.len() {
                    return Err(NuaError::InvalidConfiguration(format!(
                        "{field} value {value:?} is not a valid SIP token"
                    )));
                }
            }
        }
        if self.session_timer_secs != 0 && self.session_timer_secs < self.min_se {
            return Err(NuaError::InvalidConfiguration(
                "session_timer_secs must be zero or at least min_se".to_owned(),
            ));
        }
        if self.min_se == 0 && self.session_timer_secs != 0 {
            return Err(NuaError::InvalidConfiguration(
                "min_se must be positive when session timers are enabled".to_owned(),
            ));
        }
        Ok(())
    }

    /// Minimal SDP template used when media is enabled without an explicit
    /// application template. The static SOA engine fills in connection and
    /// origin lines and preserves the media slot across re-offers.
    #[must_use]
    pub fn default_local_sdp(&self) -> String {
        self.local_sdp
            .clone()
            .unwrap_or_else(|| "m=audio 5008 RTP/AVP 0 8\r\n".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::OutboundConfig;

    #[test]
    fn default_configuration_is_valid() {
        NuaConfig::default()
            .validate()
            .expect("default config validates");
    }

    #[test]
    fn validation_rejects_missing_transports_and_bad_uris() {
        let mut config = NuaConfig::default();
        config.transport_protocols.clear();
        assert!(config.validate().is_err());

        let config = NuaConfig {
            from_uri: "not a uri".to_owned(),
            ..NuaConfig::default()
        };
        assert!(config.validate().is_err());

        let config = NuaConfig {
            outbound_proxy: Some("not a uri".to_owned()),
            ..NuaConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn validation_enforces_session_timer_relationship() {
        let mut config = NuaConfig {
            session_timer_secs: 10,
            min_se: 20,
            ..NuaConfig::default()
        };
        assert!(config.validate().is_err());

        config.session_timer_secs = 20;
        assert!(config.validate().is_ok());

        config.min_se = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn validation_rejects_zero_rfc5626_reg_id() {
        let config = NuaConfig {
            outbound: OutboundConfig {
                reg_id: Some(0),
                ..OutboundConfig::default()
            },
            ..NuaConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn validation_rejects_invalid_method_and_option_tokens() {
        let config = NuaConfig {
            allow: vec!["BAD METHOD".to_owned()],
            ..NuaConfig::default()
        };
        assert!(config.validate().is_err());
        let config = NuaConfig {
            supported: vec!["bad token".to_owned()],
            ..NuaConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn generated_sdp_template_is_minimal_audio() {
        let config = NuaConfig::default();
        assert!(config.default_local_sdp().starts_with("m=audio"));
    }
}
