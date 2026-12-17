//! Dialog state and dialog usages.

use std::collections::BTreeSet;

use sofia_msg::MsgParam;
use sofia_nta::{IncomingHandle, Leg, NtaError, OutgoingHandle};
use sofia_sip::{Contact, SipMessage};

use crate::error::{NuaError, Result};

/// Dialog usages tracked for RFC 5057 termination decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DialogUsage {
    /// INVITE session usage.
    Invite,
    /// Event subscription usage created by SUBSCRIBE.
    Subscribe,
    /// Implicit subscription usage created by REFER.
    Refer,
    /// Notifier usage created by an accepted incoming SUBSCRIBE.
    Notify,
    /// RFC 3903 publication usage. Publications do not create dialogs in the
    /// base specification, but tracking them here lets shutdown treat them as
    /// dialog-associated state when a peer uses a dialog-aware extension.
    Publish,
    /// Registration usage. Registrations are not dialogs, but they are usages
    /// owned by the same handle.
    Register,
    /// Any extension usage.
    Other,
}

/// State for one SIP dialog.
///
/// Sequence-number, route-set, remote-target, and tag mechanics are delegated
/// to `sofia_nta::Leg`. This wrapper records which protocol usages keep the
/// dialog alive and applies RFC 5057-style termination when the last usage is
/// gone.
#[derive(Clone, Debug)]
pub struct DialogState {
    /// Underlying transaction-layer dialog leg.
    pub leg: Leg,
    active_usages: BTreeSet<DialogUsage>,
    /// Whether the dialog has been explicitly terminated.
    pub terminated: bool,
}

impl DialogState {
    /// Creates dialog state with one initial usage.
    #[must_use]
    pub fn new(leg: Leg, usage: DialogUsage) -> Self {
        let mut active_usages = BTreeSet::new();
        active_usages.insert(usage);
        Self {
            leg,
            active_usages,
            terminated: false,
        }
    }

    /// Marks a usage active.
    pub fn add_usage(&mut self, usage: DialogUsage) {
        if !self.terminated {
            self.active_usages.insert(usage);
        }
    }

    /// Removes a usage and returns whether the dialog should now terminate.
    /// This is the RFC 5057 rule in its practical form: a dialog persists
    /// while at least one usage exists and terminates when the final usage
    /// ends.
    pub fn remove_usage(&mut self, usage: DialogUsage) -> bool {
        self.active_usages.remove(&usage);
        if self.active_usages.is_empty() {
            self.terminated = true;
        }
        self.terminated
    }

    /// Whether any usage is still active.
    #[must_use]
    pub fn has_active_usage(&self) -> bool {
        !self.terminated && !self.active_usages.is_empty()
    }

    /// Whether a usage is active.
    #[must_use]
    pub fn has_usage(&self, usage: DialogUsage) -> bool {
        !self.terminated && self.active_usages.contains(&usage)
    }

    /// Active usages in stable order.
    #[must_use]
    pub fn usages(&self) -> Vec<DialogUsage> {
        self.active_usages.iter().copied().collect()
    }

    /// Records a fresh incoming in-dialog CSeq. Returns false for replays or
    /// out-of-order requests, which the caller should normally reject with
    /// 500/491/481 depending on method and dialog state.
    #[must_use]
    pub fn observe_remote_cseq(&self, cseq: u32) -> bool {
        let fresh = self.leg.is_fresh_remote_cseq(cseq);
        if fresh {
            self.leg.observe_remote_cseq(cseq);
        }
        fresh
    }

    /// Applies a target refresh from a 2xx response or target-refresh
    /// request Contact.
    pub fn refresh_remote_target(&self, contact: &Contact) {
        self.leg.set_remote_target(contact);
    }
}

/// Creates a client-side dialog leg from a dialog-creating request/response
/// pair for methods other than INVITE. `sofia-nta` has a specialized INVITE
/// helper because PRACK and early-session behavior need additional rules;
/// SUBSCRIBE and REFER share the generic RFC 3261 dialog construction here.
pub fn client_dialog_leg(transaction: &OutgoingHandle, response: &SipMessage) -> Result<Leg> {
    let request = transaction.request();
    if !response.is_response() {
        return Err(NuaError::InvalidOperation(
            "client dialog leg requires a response".to_owned(),
        ));
    }
    let status = response
        .status_line()
        .ok_or_else(|| NuaError::InvalidOperation("missing response status line".to_owned()))?
        .status;
    if !(101..300).contains(&status) {
        return Err(NuaError::InvalidOperation(
            "dialog-establishing response must be provisional or 2xx".to_owned(),
        ));
    }
    let local = request
        .from()
        .ok_or(NuaError::Nta(NtaError::MissingHeader("From")))?
        .clone();
    let remote = response
        .to()
        .ok_or(NuaError::Nta(NtaError::MissingHeader("To")))?
        .clone();
    if remote.tag.is_none() {
        return Err(NuaError::InvalidOperation(
            "dialog-establishing response has no To tag".to_owned(),
        ));
    }
    let call_id = request
        .call_id()
        .ok_or(NuaError::Nta(NtaError::MissingHeader("Call-ID")))?
        .id
        .clone();
    let leg = Leg::new_dialog(local, remote, call_id);
    if let Some(cseq) = request.cseq() {
        leg.set_local_cseq(cseq.sequence);
    }
    let record_routes: Vec<_> = response.record_routes().into_iter().cloned().collect();
    let target = response
        .contacts()
        .first()
        .map(|contact| (*contact.url).clone());
    if !record_routes.is_empty() || target.is_some() {
        leg.client_route(&record_routes, target);
    }
    Ok(leg)
}

/// Creates a server-side dialog leg for any dialog-creating incoming
/// transaction. The transaction's stable To tag is reused as the local tag.
pub fn server_dialog_leg(transaction: &IncomingHandle) -> Result<Leg> {
    let request = transaction.request();
    let mut local = request
        .to()
        .ok_or(NuaError::Nta(NtaError::MissingHeader("To")))?
        .clone();
    let remote = request
        .from()
        .ok_or(NuaError::Nta(NtaError::MissingHeader("From")))?
        .clone();
    let call_id = request
        .call_id()
        .ok_or(NuaError::Nta(NtaError::MissingHeader("Call-ID")))?
        .id
        .clone();
    if local.tag.is_none() {
        let tag = transaction.to_tag().into_bytes();
        local.params.push({
            let mut param = MsgParam::from_slice(b"tag=");
            param.extend_from_slice(&tag);
            param
        });
        local.tag = Some(MsgParam::from_slice(&tag));
    }
    let leg = Leg::new_dialog(local, remote, call_id);
    if let Some(cseq) = request.cseq() {
        leg.observe_remote_cseq(cseq.sequence);
    }
    let record_routes: Vec<_> = request.record_routes().into_iter().cloned().collect();
    let target = request
        .contacts()
        .first()
        .map(|contact| (*contact.url).clone());
    if !record_routes.is_empty() || target.is_some() {
        leg.server_route(&record_routes, target);
    }
    Ok(leg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sofia_sip::SipMethod;

    fn test_leg() -> Leg {
        let local = sofia_sip::NameAddr::parse(b"Alice <sip:alice@example.com>;tag=local").unwrap();
        let remote = sofia_sip::NameAddr::parse(b"Bob <sip:bob@example.com>;tag=remote").unwrap();
        Leg::new_dialog(local.into(), remote.into(), b"call-id".to_vec())
    }

    #[test]
    fn rfc5057_last_usage_terminates_dialog() {
        let mut dialog = DialogState::new(test_leg(), DialogUsage::Invite);
        dialog.add_usage(DialogUsage::Subscribe);
        assert!(dialog.has_active_usage());
        assert!(!dialog.remove_usage(DialogUsage::Invite));
        assert!(dialog.has_usage(DialogUsage::Subscribe));
        assert!(dialog.remove_usage(DialogUsage::Subscribe));
        assert!(!dialog.has_active_usage());
        assert!(dialog.terminated);
    }

    #[test]
    fn terminated_dialog_does_not_accept_new_usage() {
        let mut dialog = DialogState::new(test_leg(), DialogUsage::Invite);
        assert!(dialog.remove_usage(DialogUsage::Invite));
        dialog.add_usage(DialogUsage::Other);
        assert!(!dialog.has_usage(DialogUsage::Other));
    }

    #[test]
    fn leg_allocates_increasing_dialog_cseq() {
        let leg = test_leg();
        let config = sofia_nta::NtaConfig::default();
        let first = leg.build_request(SipMethod::Bye, &config).unwrap();
        let second = leg.build_request(SipMethod::Info, &config).unwrap();
        assert!(second.cseq().unwrap().sequence > first.cseq().unwrap().sequence);
    }
}
