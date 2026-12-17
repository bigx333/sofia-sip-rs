//! Internal helpers shared by the notifier and subscriber.

use std::net::IpAddr;

use rand::distributions::Alphanumeric;
use rand::Rng;
use sofia_nta::NtaAgent;
use sofia_sip::Contact;
use sofia_url::{Url, UrlScheme};

use crate::error::{NeaError, Result};

pub(crate) fn parse_contact(input: &str) -> Result<Contact> {
    let mut contacts = Contact::parse_list(input.as_bytes())?;
    if contacts.len() != 1 {
        return Err(NeaError::InvalidMessage(
            "contact must contain exactly one address".to_owned(),
        ));
    }
    Ok(contacts.remove(0))
}

pub(crate) async fn automatic_contact(agent: &NtaAgent, user: &str) -> Result<Contact> {
    let handles = agent.transport_handles().await;
    let handle = handles.first().ok_or(NeaError::InvalidMessage(
        "agent has no bound transport for an automatic Contact".to_owned(),
    ))?;
    let local = handle.local_addr();
    let ip = if local.ip().is_unspecified() {
        if local.ip().is_ipv4() {
            IpAddr::from([127, 0, 0, 1])
        } else {
            IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1])
        }
    } else {
        local.ip()
    };
    let mut url = Url::new(UrlScheme::Sip);
    url.user = Some(user.into());
    url.host = Some(if ip.is_ipv6() {
        format!("[{ip}]").into()
    } else {
        ip.to_string().into()
    });
    url.port = Some(local.port().to_string().into());
    url.params = Some(format!("transport={}", handle.protocol().as_str()).into());
    Ok(Contact {
        display: None,
        url: Box::new(url),
        params: Vec::new(),
        comment: None,
        q: None,
        expires: None,
    })
}

pub(crate) fn generate_token(length: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(length)
        .map(char::from)
        .collect()
}

pub(crate) fn strip_tag(mut addr: sofia_sip::Addr) -> sofia_sip::Addr {
    addr.tag = None;
    addr.params.retain(|param| {
        !param
            .split(|byte| *byte == b'=')
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case(b"tag"))
    });
    addr
}
