//! Registration client state.

use sofia_sip::{SipHeaderValue, SipMessage};

/// State for one REGISTER usage.
#[derive(Clone, Debug)]
pub struct RegistrationState {
    /// Registrar Request-URI.
    pub registrar: String,
    /// Requested expiration in seconds.
    pub requested_expires: u32,
    /// Expiration most recently granted by the registrar.
    pub granted_expires: Option<u32>,
    /// Next CSeq to use. RFC 3261 requires REGISTER sequence numbers to
    /// increase for a registration usage.
    pub next_cseq: u32,
    /// Whether a successful non-zero registration is active.
    pub active: bool,
    /// Whether an unregistration is outstanding.
    pub unregistering: bool,
    /// Refresh generation incremented whenever a new grant or local request
    /// supersedes older timer tasks.
    pub refresh_generation: u64,
    /// Number of automatic 423 retries already made for the current request.
    pub interval_retries: u8,
    /// Registration Call-ID, stable across refresh and unregistration.
    pub call_id: Option<Vec<u8>>,
    /// Contact URI learned from NAT binding detection, if different from the
    /// configured local contact.
    pub observed_contact_uri: Option<String>,
    /// Public GRUU assigned by the registrar, when one was returned.
    pub pub_gruu: Option<String>,
    /// Whether received/rport indicated a NAT binding different from sent-by.
    pub nat_detected: bool,
}

impl RegistrationState {
    /// Creates a registration usage.
    #[must_use]
    pub fn new(registrar: String, expires: u32) -> Self {
        Self {
            registrar,
            requested_expires: expires,
            granted_expires: None,
            next_cseq: 1,
            active: false,
            unregistering: false,
            refresh_generation: 0,
            interval_retries: 0,
            call_id: None,
            observed_contact_uri: None,
            pub_gruu: None,
            nat_detected: false,
        }
    }

    /// Allocates the next REGISTER CSeq.
    pub fn allocate_cseq(&mut self) -> u32 {
        let sequence = self.next_cseq.max(1);
        self.next_cseq = sequence.wrapping_add(1).max(1);
        sequence
    }

    /// Records a successful registration or unregistration.
    pub fn complete(&mut self, unregister: bool, granted_expires: Option<u32>) {
        self.unregistering = false;
        self.active = !unregister;
        self.granted_expires = granted_expires;
        self.refresh_generation = self.refresh_generation.wrapping_add(1);
    }

    /// Computes the refresh delay in seconds using the usual Sofia rule of
    /// refreshing comfortably before expiry: four-fifths of the lifetime, but
    /// never less than one second in fast tests.
    #[must_use]
    pub fn refresh_delay_secs(&self) -> u64 {
        let expires = u64::from(self.granted_expires.unwrap_or(self.requested_expires));
        if expires <= 2 {
            1
        } else {
            (expires.saturating_mul(4) / 5).max(1)
        }
    }
}

/// Extracts the expiration granted by a REGISTER response. A response-level
/// Expires header wins; otherwise the first Contact expires parameter is
/// used, falling back to the requested value supplied by the caller.
#[must_use]
pub fn granted_register_expires(response: &SipMessage, fallback: u32) -> u32 {
    if let Some(expires) = response.expires() {
        return u32::try_from(expires.delta).unwrap_or(u32::MAX);
    }
    for header in response.headers_named("Contact") {
        if let SipHeaderValue::Contact(contacts) = &header.value {
            for contact in contacts {
                if let Some(value) = &contact.expires {
                    if let Ok(text) = std::str::from_utf8(value) {
                        if let Ok(parsed) = text.parse::<u32>() {
                            return parsed;
                        }
                    }
                }
            }
        }
    }
    fallback
}

/// Extracts RFC 3261 `Min-Expires` from a 423 response.
#[must_use]
pub fn response_min_expires(response: &SipMessage) -> Option<u32> {
    response
        .headers_named("Min-Expires")
        .find_map(|header| match &header.value {
            SipHeaderValue::MinExpires(value) => u32::try_from(value.0).ok(),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sofia_sip::{Contact, Expires, MinExpires, SipHeaderValue, SipMessage};

    #[test]
    fn cseq_allocation_is_monotonic() {
        let mut registration = RegistrationState::new("sip:example.com".to_owned(), 60);
        assert_eq!(registration.allocate_cseq(), 1);
        assert_eq!(registration.allocate_cseq(), 2);
    }

    #[test]
    fn completion_tracks_active_state_and_generation() {
        let mut registration = RegistrationState::new("sip:example.com".to_owned(), 60);
        registration.unregistering = true;
        let generation = registration.refresh_generation;
        registration.complete(false, Some(30));
        assert!(registration.active);
        assert!(!registration.unregistering);
        assert_eq!(registration.granted_expires, Some(30));
        assert_ne!(registration.refresh_generation, generation);
        registration.complete(true, Some(0));
        assert!(!registration.active);
    }

    #[test]
    fn refresh_delay_is_four_fifths_with_fast_minimum() {
        let mut registration = RegistrationState::new("sip:example.com".to_owned(), 100);
        assert_eq!(registration.refresh_delay_secs(), 80);
        registration.granted_expires = Some(1);
        assert_eq!(registration.refresh_delay_secs(), 1);
    }

    #[test]
    fn granted_expires_prefers_response_expires_then_contact() {
        let mut response = SipMessage::response(200, Some("OK"));
        response.set_typed_header(
            "Expires",
            SipHeaderValue::Expires(Expires { date: 0, delta: 44 }),
        );
        assert_eq!(granted_register_expires(&response, 10), 44);

        let mut response = SipMessage::response(200, Some("OK"));
        let mut contact = Contact::parse_list(b"<sip:alice@example.com>;expires=22")
            .expect("contact")
            .remove(0);
        contact.expires = Some(b"22".to_vec().into());
        response.set_typed_header("Contact", SipHeaderValue::Contact(vec![contact]));
        assert_eq!(granted_register_expires(&response, 10), 22);
        assert_eq!(
            granted_register_expires(&SipMessage::response(200, None), 10),
            10
        );
    }

    #[test]
    fn min_expires_is_extracted_for_423_retry() {
        let mut response = SipMessage::response(423, Some("Interval Too Brief"));
        response.set_typed_header("Min-Expires", SipHeaderValue::MinExpires(MinExpires(90)));
        assert_eq!(response_min_expires(&response), Some(90));
        assert_eq!(response_min_expires(&SipMessage::response(423, None)), None);
    }
}
