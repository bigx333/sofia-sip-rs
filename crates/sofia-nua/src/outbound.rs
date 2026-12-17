//! RFC 5626 outbound registration support.
//!
//! The full upstream `outbound.c` module also contains UPnP, SOCKS, STUN, and
//! HTTP-connect discovery engines. Those network-discovery engines need direct
//! ownership of transport sockets, which the layered Rust runtime deliberately
//! keeps inside `sofia-tport`. This module implements the protocol-visible
//! outbound user-agent behavior that belongs to NUA: instance/flow registration
//! parameters, outbound-proxy use, GRUU extraction, rport/received NAT binding
//! discovery, and transport keepalive configuration.

use std::time::Duration;

use sofia_msg::MsgParam;
use sofia_sip::{Contact, SipMessage};
use sofia_url::Url;

use crate::error::{NuaError, Result};

/// RFC 5626 outbound behavior configuration.
///
/// Upstream represents these options with the `NUTAG_OUTBOUND` option string
/// and `NUTAG_INSTANCE`. The Rust port uses typed fields. NAT binding detection
/// through `received`/`rport` is enabled by default, mirroring upstream's
/// default `natify` behavior; registration flow parameters are emitted when an
/// instance identifier or nonzero registration flow identifier is configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundConfig {
    /// Enable RFC 5626 outbound registration behavior. Upstream defaults this
    /// to false while still enabling NAT detection.
    pub enabled: bool,
    /// Detect a NAT binding from the top Via `received` and `rport` values in
    /// REGISTER responses and use the observed binding in subsequent contacts.
    pub natify: bool,
    /// Use the observed `received`/`rport` binding as the registration Contact.
    pub use_rport: bool,
    /// Use a registrar-assigned public GRUU when one is returned. The
    /// instance identifier itself is included whenever configured.
    pub gruuize: bool,
    /// Validate registrations with self-directed OPTIONS where possible. The
    /// current layered transport does not expose enough socket ownership for
    /// upstream's complete validation state machine, so this flag is retained
    /// for API compatibility and future transport integration.
    pub validate_registration: bool,
    /// Stable instance identifier, normally an `urn:uuid:...` URN. It is sent
    /// as the `+sip.instance` Contact parameter when `gruuize` is enabled.
    pub instance_id: Option<String>,
    /// Nonzero RFC 5626 flow identifier sent as `reg-id`.
    pub reg_id: Option<u32>,
    /// Stream keepalive interval propagated to `sofia-tport`. TCP/TLS/WS/WSS
    /// transports use RFC 5626 whitespace ping/pong keepalives.
    pub stream_keepalive_interval: Option<Duration>,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            natify: true,
            use_rport: true,
            gruuize: true,
            validate_registration: true,
            instance_id: None,
            reg_id: None,
            stream_keepalive_interval: None,
        }
    }
}

impl OutboundConfig {
    /// Validate outbound-specific values.
    pub fn validate(&self) -> Result<()> {
        if self.reg_id == Some(0) {
            return Err(NuaError::InvalidConfiguration(
                "RFC 5626 reg-id must be nonzero".to_owned(),
            ));
        }
        if let Some(instance) = &self.instance_id {
            if instance.trim().is_empty() || instance.contains(['<', '>', '"']) {
                return Err(NuaError::InvalidConfiguration(
                    "instance_id must be a bare instance URN without angle brackets or quotes"
                        .to_owned(),
                ));
            }
        }
        if self.reg_id.is_some() && self.instance_id.is_none() {
            return Err(NuaError::InvalidConfiguration(
                "RFC 5626 reg-id requires a stable instance_id".to_owned(),
            ));
        }
        Ok(())
    }

    /// Whether REGISTER contacts should carry outbound flow identity.
    #[must_use]
    pub fn identifies_flow(&self) -> bool {
        self.enabled && (self.instance_id.is_some() || self.reg_id.is_some())
    }
}

/// Adds configured `+sip.instance` and `reg-id` parameters to a REGISTER
/// contact. Parameters already present are replaced so repeated registration
/// construction is idempotent.
pub(crate) fn apply_outbound_contact_params(contact: &mut Contact, config: &OutboundConfig) {
    if !config.identifies_flow() {
        return;
    }
    contact
        .params
        .retain(|param| !param.starts_with(b"+sip.instance=") && !param.starts_with(b"reg-id="));
    if config.gruuize {
        if let Some(instance) = &config.instance_id {
            contact.params.push(MsgParam::from_slice(
                format!("+sip.instance=\"<{instance}>\"").as_bytes(),
            ));
        }
    }
    if let Some(reg_id) = config.reg_id {
        contact
            .params
            .push(MsgParam::from_slice(format!("reg-id={reg_id}").as_bytes()));
    }
}

/// Extracts a registrar-assigned public GRUU from a Contact parameter list.
#[must_use]
pub fn contact_pub_gruu(contact: &Contact) -> Option<String> {
    contact.params.iter().find_map(|param| {
        let text = std::str::from_utf8(param).ok()?;
        let value = text.strip_prefix("pub-gruu=")?;
        Some(value.trim_matches('"').to_owned())
    })
}

/// Computes the public registration Contact observed through RFC 3581/5626
/// `received` and `rport` response parameters. Returns `None` when no NAT
/// binding difference is visible or when required values are absent.
pub(crate) fn observed_public_contact(
    request: &SipMessage,
    response: &SipMessage,
    contact_template: &str,
) -> Option<String> {
    let sent = request.vias().first().copied()?;
    let observed = response.vias().first().copied()?;
    let sent_host = String::from_utf8_lossy(&sent.host).into_owned();
    let sent_port = sent
        .port
        .as_deref()
        .and_then(|port| std::str::from_utf8(port).ok())
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(5060);
    let observed_host_text = observed
        .received
        .as_deref()
        .and_then(|host| std::str::from_utf8(host).ok())
        .unwrap_or(&sent_host)
        .trim_matches(['[', ']']);
    let observed_host = if observed_host_text.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{observed_host_text}]")
    } else {
        observed_host_text.to_owned()
    };
    let rport = observed
        .rport
        .as_deref()
        .filter(|port| !port.is_empty())
        .and_then(|port| std::str::from_utf8(port).ok())
        .and_then(|port| port.parse::<u16>().ok());
    let observed_port = rport.unwrap_or(sent_port);
    if observed_host_text == sent_host.trim_matches(['[', ']']) && observed_port == sent_port {
        return None;
    }

    let mut url = Url::parse(contact_template).ok()?;
    url.host = Some(observed_host.into());
    url.port = Some(observed_port.to_string().into());
    Some(url.to_string())
}

/// Extracts the first `pub-gruu` parameter from successful REGISTER response
/// contacts.
pub(crate) fn response_pub_gruu(response: &SipMessage) -> Option<String> {
    response
        .contacts()
        .iter()
        .find_map(|contact| contact_pub_gruu(contact))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sofia_nta::stateless::make_via;
    use sofia_sip::{Contact, SipHeaderValue, SipMethod};
    use sofia_tport::TransportProtocol;

    fn register_with_via() -> SipMessage {
        let mut request = SipMessage::request_str(SipMethod::Register, "sip:example.com").unwrap();
        request.set_typed_header(
            "Via",
            SipHeaderValue::Via(vec![make_via(
                TransportProtocol::Udp,
                "192.0.2.10",
                5060,
                "z9hG4bK-test",
                true,
            )]),
        );
        request
    }

    #[test]
    fn outbound_contact_parameters_are_applied_idempotently() {
        let config = OutboundConfig {
            enabled: true,
            instance_id: Some("urn:uuid:test".to_owned()),
            reg_id: Some(3),
            ..OutboundConfig::default()
        };
        let mut contact = Contact::parse_list(b"<sip:alice@192.0.2.10>")
            .unwrap()
            .remove(0);
        apply_outbound_contact_params(&mut contact, &config);
        apply_outbound_contact_params(&mut contact, &config);
        let encoded = String::from_utf8(contact.encode()).unwrap();
        assert_eq!(encoded.matches("+sip.instance=").count(), 1);
        assert_eq!(encoded.matches("reg-id=3").count(), 1);
    }

    #[test]
    fn public_gruu_is_extracted() {
        let contact = Contact::parse_list(
            b"<sip:alice@example.com>;pub-gruu=\"sip:alice@example.com;gr=abc\"",
        )
        .unwrap()
        .remove(0);
        assert_eq!(
            contact_pub_gruu(&contact).as_deref(),
            Some("sip:alice@example.com;gr=abc")
        );
    }

    #[test]
    fn nat_binding_is_detected_from_received_and_rport() {
        let request = register_with_via();
        let mut response = SipMessage::response(200, Some("OK"));
        let mut via = make_via(
            TransportProtocol::Udp,
            "192.0.2.10",
            5060,
            "z9hG4bK-test",
            true,
        );
        via.received = Some(b"203.0.113.7".to_vec().into());
        via.rport = Some(b"40000".to_vec().into());
        via.params.push(b"received=203.0.113.7".to_vec().into());
        via.params.retain(|param| param != b"rport");
        via.params.push(b"rport=40000".to_vec().into());
        response.set_typed_header("Via", SipHeaderValue::Via(vec![via]));
        let observed = observed_public_contact(
            &request,
            &response,
            "sip:alice@192.0.2.10:5060;transport=udp",
        )
        .expect("NAT contact");
        assert!(observed.contains("203.0.113.7"), "{observed}");
        assert!(observed.contains(":40000"), "{observed}");
    }

    #[test]
    fn unchanged_binding_has_no_observed_contact() {
        let request = register_with_via();
        let response = SipMessage::response(200, Some("OK"));
        assert!(
            observed_public_contact(&request, &response, "sip:alice@192.0.2.10:5060").is_none()
        );
    }

    #[test]
    fn outbound_config_rejects_quoted_instance_input() {
        let config = OutboundConfig {
            instance_id: Some("<urn:uuid:test>".to_owned()),
            ..OutboundConfig::default()
        };
        assert!(config.validate().is_err());
    }
}
