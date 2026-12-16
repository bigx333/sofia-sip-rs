//! Two-user-agent loopback integration tests.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use sofia_iptsec::AuthModule;
use sofia_nua::{AuthCredentials, CallState, Nua, NuaConfig, NuaEvent, RequestOptions};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::timeout;

fn test_config(user: &str) -> NuaConfig {
    let mut config = NuaConfig::fast_test();
    config.from_uri = format!("sip:{user}@example.com");
    config.user_agent = format!("sofia-nua-test-{user}");
    config
}

fn target(user: &str, addr: std::net::SocketAddr) -> String {
    format!("sip:{user}@{addr};transport=udp")
}

struct Events {
    events: Arc<Mutex<Vec<NuaEvent>>>,
    notify: Arc<Notify>,
    task: JoinHandle<()>,
}

impl Events {
    fn start(mut receiver: tokio::sync::mpsc::UnboundedReceiver<NuaEvent>) -> Self {
        let events = Arc::new(Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        let task = {
            let events = events.clone();
            let notify = notify.clone();
            tokio::spawn(async move {
                while let Some(event) = receiver.recv().await {
                    events.lock().expect("event buffer poisoned").push(event);
                    notify.notify_one();
                }
            })
        };
        Self {
            events,
            notify,
            task,
        }
    }

    async fn wait_for(
        &self,
        description: &str,
        mut matches: impl FnMut(&NuaEvent) -> bool,
    ) -> NuaEvent {
        timeout(Duration::from_secs(4), async {
            loop {
                let found = {
                    let events = self.events.lock().expect("event buffer poisoned");
                    events.iter().position(&mut matches)
                };
                if let Some(index) = found {
                    return self
                        .events
                        .lock()
                        .expect("event buffer poisoned")
                        .remove(index);
                }
                self.notify.notified().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            let events = self.events.lock().expect("event buffer poisoned");
            panic!("timed out waiting for {description}; buffered events: {events:#?}")
        })
    }

    fn close(&self) {
        self.task.abort();
    }

    fn buffered(&self) -> Vec<NuaEvent> {
        self.events.lock().expect("event buffer poisoned").clone()
    }
}

fn is_state(event: &NuaEvent, state: CallState) -> bool {
    matches!(event, NuaEvent::IState(change) if change.state == state)
}

fn response_is(event: &NuaEvent, variant: &str, status: u16) -> bool {
    let name_matches = match event {
        NuaEvent::RInvite(_) => variant == "invite",
        NuaEvent::RBye(_) => variant == "bye",
        NuaEvent::ROptions(_) => variant == "options",
        NuaEvent::RMessage(_) => variant == "message",
        NuaEvent::RInfo(_) => variant == "info",
        NuaEvent::RRegister(_) => variant == "register",
        NuaEvent::RUnregister(_) => variant == "unregister",
        NuaEvent::RSubscribe(_) => variant == "subscribe",
        NuaEvent::RNotify(_) => variant == "notify",
        NuaEvent::RRefer(_) => variant == "refer",
        NuaEvent::RPublish(_) => variant == "publish",
        NuaEvent::RPrack(_) => variant == "prack",
        NuaEvent::RUpdate(_) => variant == "update",
        _ => false,
    };
    name_matches && event.status() == Some(status)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_reinvite_and_bye_lifecycle() {
    let mut callee_config = test_config("bob");
    callee_config.auto_answer = true;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    caller_events
        .wait_for("INVITE 200", |event| response_is(event, "invite", 200))
        .await;
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;
    callee_events
        .wait_for("callee ready", |event| is_state(event, CallState::Ready))
        .await;

    call.invite(RequestOptions::default().with_hold(true))
        .await
        .unwrap();
    let hold_response = caller_events
        .wait_for("hold re-INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;
    let hold_answer =
        String::from_utf8_lossy(&hold_response.message().expect("re-INVITE response").body)
            .into_owned();
    assert!(
        hold_answer.contains("a=recvonly"),
        "hold answer was {hold_answer}"
    );

    call.invite(RequestOptions::default().with_hold(false))
        .await
        .unwrap();
    let resume_response = caller_events
        .wait_for("resume re-INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;
    let resume_answer =
        String::from_utf8_lossy(&resume_response.message().expect("re-INVITE response").body)
            .into_owned();
    assert!(
        !resume_answer.contains("a=recvonly"),
        "resume answer was {resume_answer}"
    );

    call.bye().await.unwrap();
    caller_events
        .wait_for("BYE 200", |event| response_is(event, "bye", 200))
        .await;
    callee_events
        .wait_for("incoming BYE", |event| matches!(event, NuaEvent::IBye(_)))
        .await;
    caller_events
        .wait_for("caller terminated", |event| {
            is_state(event, CallState::Terminated)
        })
        .await;
    callee_events
        .wait_for("callee terminated", |event| {
            is_state(event, CallState::Terminated)
        })
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_ack_completes_outgoing_invite() {
    let mut alice_config = test_config("alice");
    alice_config.auto_ack = false;
    let (alice, alice_rx) = Nua::start(alice_config).await.unwrap();
    let (bob, bob_rx) = Nua::start(test_config("bob")).await.unwrap();
    let alice_events = Events::start(alice_rx);
    let bob_events = Events::start(bob_rx);

    let alice_call = alice.handle(target("bob", bob.local_addrs()[0]));
    alice_call
        .invite(RequestOptions::default().with_expires(20))
        .await
        .unwrap();
    let incoming = bob_events
        .wait_for("manual-ACK INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    incoming
        .handle()
        .respond(200, Some("OK"), RequestOptions::default())
        .await
        .unwrap();

    alice_events
        .wait_for("manual-ACK 200", |event| response_is(event, "invite", 200))
        .await;
    // Sending ACK manually must activate media and transition the call to
    // Ready even though automatic ACK generation is disabled.
    alice_call.ack().await.unwrap();
    alice_events
        .wait_for("manual-ACK Ready", |event| {
            is_state(event, CallState::Ready)
        })
        .await;
    bob_events
        .wait_for("manual ACK arrives", |event| {
            matches!(event, NuaEvent::IAck(_))
        })
        .await;

    alice_call.bye().await.unwrap();
    bob_events
        .wait_for("manual-ACK BYE", |event| matches!(event, NuaEvent::IBye(_)))
        .await;
    alice_events
        .wait_for("manual-ACK BYE response", |event| {
            response_is(event, "bye", 200)
        })
        .await;

    alice.shutdown().await.unwrap();
    bob.shutdown().await.unwrap();
    alice_events.close();
    bob_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unanswered_invite_timeout_terminates_call() {
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let caller_events = Events::start(caller_rx);

    let call = caller.handle("sip:bob@127.0.0.1:9;transport=udp");
    call.invite(RequestOptions::default()).await.unwrap();
    caller_events
        .wait_for("INVITE timeout 408", |event| {
            response_is(event, "invite", 408)
        })
        .await;
    caller_events
        .wait_for("INVITE timeout terminated", |event| {
            is_state(event, CallState::Terminated)
        })
        .await;
    assert!(
        call.invite(RequestOptions::default()).await.is_ok(),
        "state must allow a fresh attempt after timeout"
    );

    caller.shutdown().await.unwrap();
    caller_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_rejection_486_terminates_initial_call() {
    let callee_config = test_config("bob");
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    let incoming = callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    incoming
        .handle()
        .respond(486, Some("Busy Here"), RequestOptions::default())
        .await
        .unwrap();
    caller_events
        .wait_for("INVITE 486", |event| response_is(event, "invite", 486))
        .await;
    caller_events
        .wait_for("caller terminated", |event| {
            is_state(event, CallState::Terminated)
        })
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_cancel_produces_487_and_terminates_both_sides() {
    let callee_config = test_config("bob");
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    let incoming = callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    incoming
        .handle()
        .respond(180, Some("Ringing"), RequestOptions::default())
        .await
        .unwrap();
    caller_events
        .wait_for("INVITE 180", |event| response_is(event, "invite", 180))
        .await;
    call.cancel().await.unwrap();
    caller_events
        .wait_for("INVITE 487", |event| response_is(event, "invite", 487))
        .await;
    callee_events
        .wait_for("incoming CANCEL", |event| {
            matches!(event, NuaEvent::ICancel(_))
        })
        .await;
    caller_events
        .wait_for("caller terminated", |event| {
            is_state(event, CallState::Terminated)
        })
        .await;
    callee_events
        .wait_for("callee terminated", |event| {
            is_state(event, CallState::Terminated)
        })
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_reinvites_return_491_glare() {
    let mut callee_config = test_config("bob");
    callee_config.auto_answer = true;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let caller_call = caller.handle(target("bob", callee.local_addrs()[0]));
    caller_call.invite(RequestOptions::default()).await.unwrap();
    let incoming = callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    let callee_call = incoming.handle();
    caller_events
        .wait_for("initial INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;
    callee_events
        .wait_for("callee ready", |event| is_state(event, CallState::Ready))
        .await;

    caller_call.invite(RequestOptions::default()).await.unwrap();
    callee_call.invite(RequestOptions::default()).await.unwrap();
    caller_events
        .wait_for("caller glare 491", |event| {
            response_is(event, "invite", 491)
        })
        .await;
    callee_events
        .wait_for("callee glare 491", |event| {
            response_is(event, "invite", 491)
        })
        .await;

    // Glare rejections must not tear the established dialog down: a fresh
    // re-INVITE after the collision is answered with 200 and media continues.
    caller_call.invite(RequestOptions::default()).await.unwrap();
    caller_events
        .wait_for("post-glare re-INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_reinvite_is_rejected_while_transaction_in_progress() {
    let mut callee_config = test_config("bob");
    callee_config.auto_answer = true;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    caller_events
        .wait_for("INVITE 200", |event| response_is(event, "invite", 200))
        .await;
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;
    callee_events
        .wait_for("callee ready", |event| is_state(event, CallState::Ready))
        .await;

    // RFC 3261 Section 14.1 forbids a second INVITE while one is in
    // progress; without the guard the second request overwrites the stored
    // transaction and misdirects the first final response's end-to-end ACK.
    call.invite(RequestOptions::default()).await.unwrap();
    let overlap = call.invite(RequestOptions::default()).await;
    assert!(
        overlap.is_err(),
        "overlapping re-INVITE must be rejected, got {overlap:?}"
    );

    caller_events
        .wait_for("re-INVITE 200", |event| response_is(event, "invite", 200))
        .await;
    // Once the first transaction completes a new re-INVITE is fine again.
    call.invite(RequestOptions::default()).await.unwrap();
    caller_events
        .wait_for("second re-INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reused_handle_second_call_is_acknowledged() {
    let mut callee_config = test_config("bob");
    callee_config.auto_answer = true;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    callee_events
        .wait_for("first incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    caller_events
        .wait_for("first caller ready", |event| {
            is_state(event, CallState::Ready)
        })
        .await;
    callee_events
        .wait_for("first callee ready", |event| {
            is_state(event, CallState::Ready)
        })
        .await;
    call.bye().await.unwrap();
    caller_events
        .wait_for("first BYE 200", |event| response_is(event, "bye", 200))
        .await;
    caller_events
        .wait_for("first caller terminated", |event| {
            is_state(event, CallState::Terminated)
        })
        .await;

    // A second initial INVITE on the same handle uses a fresh Call-ID, so the
    // callee only reaches Ready when the end-to-end ACK carries the new
    // dialog's identifiers rather than the terminated dialog's.
    call.invite(RequestOptions::default()).await.unwrap();
    callee_events
        .wait_for("second incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    caller_events
        .wait_for("second caller ready", |event| {
            is_state(event, CallState::Ready)
        })
        .await;
    callee_events
        .wait_for("second callee ready", |event| {
            is_state(event, CallState::Ready)
        })
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_digest_authentication_retries_without_losing_offer() {
    let mut callee_config = test_config("bob");
    callee_config.auto_alert = false;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);
    let mut auth_module =
        AuthModule::digest("example.com").with_user("alice", "example.com", "secret");

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    let first = callee_events
        .wait_for("initial INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    let first_message = first.message().expect("INVITE event carries request");
    assert!(first_message.header("Authorization").is_none());
    let first_cseq = first_message.cseq().map(|cseq| cseq.sequence).unwrap();
    let status = auth_module.check_sip(first_message, false);
    assert_eq!(status.status, 401);
    let challenge = status.challenge.expect("401 carries Digest challenge");
    let challenge_text = String::from_utf8(challenge.encode()).unwrap();
    first
        .handle()
        .respond(
            401,
            Some("Unauthorized"),
            RequestOptions::default().with_header(format!("WWW-Authenticate: {challenge_text}")),
        )
        .await
        .unwrap();

    caller_events
        .wait_for("INVITE authentication event", |event| {
            matches!(event, NuaEvent::IAuthenticate(_))
        })
        .await;
    call.authenticate(AuthCredentials::new(
        "Digest",
        "example.com",
        "alice",
        "secret",
    ))
    .await
    .unwrap();

    let second = callee_events
        .wait_for("authenticated INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
                && event
                    .message()
                    .is_some_and(|message| message.header("Authorization").is_some())
        })
        .await;
    let second_message = second.message().expect("INVITE event carries request");
    let second_cseq = second_message.cseq().map(|cseq| cseq.sequence).unwrap();
    assert!(second_cseq > first_cseq);
    assert!(
        second_message.vias().len() == 1,
        "retry must not stack Via headers"
    );
    let status = auth_module.check_sip(second_message, false);
    assert!(
        status.is_success(),
        "digest verification failed: {status:?}"
    );
    second
        .handle()
        .respond(200, Some("OK"), RequestOptions::default())
        .await
        .unwrap();
    let final_response = caller_events
        .wait_for("authenticated INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;
    assert!(!final_response
        .message()
        .expect("200 response")
        .body
        .is_empty());
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_digest_authentication_refresh_and_unregister() {
    let (registrar, registrar_rx) = Nua::start(test_config("registrar")).await.unwrap();
    let mut client_config = test_config("alice");
    client_config.registrar = Some(target("registrar", registrar.local_addrs()[0]));
    client_config.register_expires = 30;
    let (client, client_rx) = Nua::start(client_config).await.unwrap();
    let registrar_events = Events::start(registrar_rx);
    let client_events = Events::start(client_rx);
    let mut auth_module =
        AuthModule::digest("example.com").with_user("alice", "example.com", "secret");

    let registration = client.handle(target("registrar", registrar.local_addrs()[0]));
    registration
        .register(RequestOptions::default())
        .await
        .unwrap();

    let first = registrar_events
        .wait_for("initial REGISTER", |event| {
            matches!(event, NuaEvent::IRegister(_))
        })
        .await;
    let first_message = first.message().expect("REGISTER event carries request");
    let status = auth_module.check_sip(first_message, false);
    assert_eq!(status.status, 401);
    let challenge = status.challenge.expect("401 carries Digest challenge");
    let challenge_text = String::from_utf8(challenge.encode()).unwrap();
    first
        .handle()
        .respond(
            401,
            Some("Unauthorized"),
            RequestOptions::default().with_header(format!("WWW-Authenticate: {challenge_text}")),
        )
        .await
        .unwrap();

    client_events
        .wait_for("authentication event", |event| {
            matches!(event, NuaEvent::IAuthenticate(_))
        })
        .await;
    registration
        .authenticate(AuthCredentials::new(
            "Digest",
            "example.com",
            "alice",
            "secret",
        ))
        .await
        .unwrap();

    let second = registrar_events
        .wait_for("authenticated REGISTER", |event| {
            matches!(event, NuaEvent::IRegister(_))
        })
        .await;
    let second_message = second.message().expect("REGISTER event carries request");
    let status = auth_module.check_sip(second_message, false);
    assert!(
        status.is_success(),
        "digest verification failed: {status:?}"
    );
    assert_eq!(status.user.as_deref(), Some("alice"));
    second
        .handle()
        .respond(200, Some("OK"), RequestOptions::default().with_expires(30))
        .await
        .unwrap();
    let register_ok = client_events
        .wait_for("REGISTER 200", |event| response_is(event, "register", 200))
        .await;
    assert_eq!(
        register_ok
            .message()
            .and_then(|message| message.expires())
            .map(|expires| expires.delta),
        Some(30)
    );

    registration.unregister().await.unwrap();
    let removal = registrar_events
        .wait_for("UNREGISTER", |event| {
            matches!(event, NuaEvent::IUnregister(_))
        })
        .await;
    let removal_message = removal.message().expect("UNREGISTER event carries request");
    assert_eq!(
        removal_message.expires().map(|expires| expires.delta),
        Some(0)
    );
    removal
        .handle()
        .respond(200, Some("OK"), RequestOptions::default().with_expires(0))
        .await
        .unwrap();
    client_events
        .wait_for("UNREGISTER 200", |event| {
            response_is(event, "unregister", 200)
        })
        .await;

    client.shutdown().await.unwrap();
    registrar.shutdown().await.unwrap();
    client_events.close();
    registrar_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_refreshes_before_expiry_and_retries_after_423() {
    let (registrar, registrar_rx) = Nua::start(test_config("registrar")).await.unwrap();
    let mut client_config = test_config("alice");
    client_config.registrar = Some(target("registrar", registrar.local_addrs()[0]));
    client_config.register_expires = 1;
    let (client, client_rx) = Nua::start(client_config).await.unwrap();
    let registrar_events = Events::start(registrar_rx);
    let client_events = Events::start(client_rx);

    let registration = client.handle(target("registrar", registrar.local_addrs()[0]));
    registration
        .register(RequestOptions::default())
        .await
        .unwrap();

    let first = registrar_events
        .wait_for("initial REGISTER", |event| {
            matches!(event, NuaEvent::IRegister(_))
        })
        .await;
    first
        .handle()
        .respond(
            423,
            Some("Interval Too Brief"),
            RequestOptions::default().with_header("Min-Expires: 2"),
        )
        .await
        .unwrap();

    let retry = registrar_events
        .wait_for("423 REGISTER retry", |event| {
            matches!(event, NuaEvent::IRegister(_))
        })
        .await;
    let retry_message = retry.message().expect("REGISTER event carries request");
    assert_eq!(
        retry_message.expires().map(|expires| expires.delta),
        Some(2)
    );
    retry
        .handle()
        .respond(200, Some("OK"), RequestOptions::default().with_expires(1))
        .await
        .unwrap();
    client_events
        .wait_for("REGISTER 200", |event| response_is(event, "register", 200))
        .await;

    let refresh = registrar_events
        .wait_for("automatic REGISTER refresh", |event| {
            matches!(event, NuaEvent::IRegister(_))
        })
        .await;
    let first_cseq = retry_message.cseq().map(|cseq| cseq.sequence).unwrap();
    let refresh_cseq = refresh
        .message()
        .and_then(|message| message.cseq())
        .map(|cseq| cseq.sequence)
        .unwrap();
    assert!(refresh_cseq > first_cseq);
    refresh
        .handle()
        .respond(200, Some("OK"), RequestOptions::default().with_expires(1))
        .await
        .unwrap();

    client.shutdown().await.unwrap();
    registrar.shutdown().await.unwrap();
    client_events.close();
    registrar_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_includes_rfc5626_instance_and_flow_parameters() {
    let (registrar, registrar_rx) = Nua::start(test_config("registrar")).await.unwrap();
    let mut client_config = test_config("alice");
    client_config.registrar = Some(target("registrar", registrar.local_addrs()[0]));
    client_config.outbound.enabled = true;
    client_config.outbound.instance_id =
        Some("urn:uuid:00000000-0000-1000-8000-000000000001".to_owned());
    client_config.outbound.reg_id = Some(7);
    let (client, client_rx) = Nua::start(client_config).await.unwrap();
    let registrar_events = Events::start(registrar_rx);
    let client_events = Events::start(client_rx);

    let registration = client.handle(target("registrar", registrar.local_addrs()[0]));
    registration
        .register(RequestOptions::default())
        .await
        .unwrap();
    let register = registrar_events
        .wait_for("outbound REGISTER", |event| {
            matches!(event, NuaEvent::IRegister(_))
        })
        .await;
    let contact = register
        .message()
        .and_then(|message| message.header("Contact"))
        .map(|header| String::from_utf8_lossy(&header.value.encode()).into_owned())
        .expect("REGISTER contact");
    assert!(
        contact.contains("+sip.instance=\"<urn:uuid:00000000-0000-1000-8000-000000000001>\""),
        "contact was {contact}"
    );
    assert!(contact.contains("reg-id=7"), "contact was {contact}");
    register
        .handle()
        .respond(200, Some("OK"), RequestOptions::default().with_expires(30))
        .await
        .unwrap();
    client_events
        .wait_for("REGISTER 200", |event| response_is(event, "register", 200))
        .await;

    let call = client.handle(target("registrar", registrar.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    let invite = registrar_events
        .wait_for("INVITE using GRUU contact", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    let invite_contact = invite
        .message()
        .and_then(|message| message.header("Contact"))
        .map(|header| String::from_utf8_lossy(&header.value.encode()).into_owned())
        .expect("INVITE contact");
    assert!(
        invite_contact.contains("sip:alice@example.com;gr"),
        "INVITE contact was {invite_contact}"
    );

    client.shutdown().await.unwrap();
    registrar.shutdown().await.unwrap();
    client_events.close();
    registrar_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn options_and_message_round_trip() {
    let (server, server_rx) = Nua::start(test_config("bob")).await.unwrap();
    let (client, client_rx) = Nua::start(test_config("alice")).await.unwrap();
    let server_events = Events::start(server_rx);
    let client_events = Events::start(client_rx);

    let peer = client.handle(target("bob", server.local_addrs()[0]));
    peer.options(RequestOptions::default()).await.unwrap();
    server_events
        .wait_for("incoming OPTIONS", |event| {
            matches!(event, NuaEvent::IOptions(_))
        })
        .await;
    client_events
        .wait_for("OPTIONS 200", |event| response_is(event, "options", 200))
        .await;

    peer.message("text/plain", "hello bob").await.unwrap();
    let incoming_message = server_events
        .wait_for("incoming MESSAGE", |event| {
            matches!(event, NuaEvent::IMessage(_))
        })
        .await;
    let body = incoming_message
        .message()
        .map(|message| message.body.clone())
        .unwrap();
    assert_eq!(body.as_ref(), b"hello bob");
    client_events
        .wait_for("MESSAGE 200", |event| response_is(event, "message", 200))
        .await;

    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
    client_events.close();
    server_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn info_within_established_invite_dialog() {
    let mut callee_config = test_config("bob");
    callee_config.auto_answer = true;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    caller_events
        .wait_for("INVITE 200", |event| response_is(event, "invite", 200))
        .await;
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;

    call.info("application/dtmf-relay", "Signal=1")
        .await
        .unwrap();
    let info = callee_events
        .wait_for("incoming INFO", |event| matches!(event, NuaEvent::IInfo(_)))
        .await;
    assert_eq!(
        info.message().map(|message| message.body.as_ref()),
        Some(b"Signal=1".as_ref())
    );
    caller_events
        .wait_for("INFO 200", |event| response_is(event, "info", 200))
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribe_and_notify_round_trip() {
    let (notifier, notifier_rx) = Nua::start(test_config("bob")).await.unwrap();
    let (subscriber, subscriber_rx) = Nua::start(test_config("alice")).await.unwrap();
    let notifier_events = Events::start(notifier_rx);
    let subscriber_events = Events::start(subscriber_rx);

    let subscription = subscriber.handle(target("bob", notifier.local_addrs()[0]));
    subscription.subscribe("presence", 60).await.unwrap();
    let incoming_subscribe = notifier_events
        .wait_for("incoming SUBSCRIBE", |event| {
            matches!(event, NuaEvent::ISubscribe(_))
        })
        .await;
    subscriber_events
        .wait_for("SUBSCRIBE 200", |event| {
            response_is(event, "subscribe", 200)
        })
        .await;
    let initial_notify = subscriber_events
        .wait_for("initial NOTIFY", |event| {
            matches!(event, NuaEvent::INotify(_))
        })
        .await;
    let content_type = initial_notify
        .message()
        .and_then(|message| message.headers_named("Content-Type").next())
        .and_then(|header| match &header.value {
            sofia_sip::SipHeaderValue::ContentType(value) => Some(value.media_type.clone()),
            _ => None,
        })
        .expect("NOTIFY carries Content-Type");
    assert_eq!(content_type, b"application/pidf+xml");

    incoming_subscribe
        .handle()
        .notify("active", "application/pidf+xml", "<presence/>")
        .await
        .unwrap();
    let notify = subscriber_events
        .wait_for("application NOTIFY", |event| {
            matches!(event, NuaEvent::INotify(_)
                if event.message().is_some_and(|message| message.body.as_ref() == b"<presence/>"))
        })
        .await;
    assert_eq!(notify.handle().id(), subscription.id());
    notifier_events
        .wait_for("NOTIFY 200", |event| response_is(event, "notify", 200))
        .await;

    subscriber.shutdown().await.unwrap();
    notifier.shutdown().await.unwrap();
    subscriber_events.close();
    notifier_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refer_accepts_and_generates_implicit_sipfrag_notifies() {
    let (referee, referee_rx) = Nua::start(test_config("bob")).await.unwrap();
    let (referrer, referrer_rx) = Nua::start(test_config("alice")).await.unwrap();
    let referee_events = Events::start(referee_rx);
    let referrer_events = Events::start(referrer_rx);

    let peer = referrer.handle(target("bob", referee.local_addrs()[0]));
    peer.refer("sip:carol@example.com").await.unwrap();
    referee_events
        .wait_for("incoming REFER", |event| {
            matches!(event, NuaEvent::IRefer(_))
        })
        .await;
    referrer_events
        .wait_for("REFER 202", |event| response_is(event, "refer", 202))
        .await;

    let trying = referrer_events
        .wait_for("100 sipfrag NOTIFY", |event| {
            matches!(event, NuaEvent::INotify(_)
                if event.message().is_some_and(|message| message.body.windows(b"SIP/2.0 100".len()).any(|window| window == b"SIP/2.0 100")))
        })
        .await;
    assert_eq!(trying.handle().id(), peer.id());
    let ok = referrer_events
        .wait_for("200 sipfrag NOTIFY", |event| {
            matches!(event, NuaEvent::INotify(_)
                if event.message().is_some_and(|message| message.body.windows(b"SIP/2.0 200".len()).any(|window| window == b"SIP/2.0 200")))
        })
        .await;
    assert_eq!(ok.handle().id(), peer.id());
    referee_events
        .wait_for("final NOTIFY 200", |event| {
            response_is(event, "notify", 200)
        })
        .await;

    referrer.shutdown().await.unwrap();
    referee.shutdown().await.unwrap();
    referrer_events.close();
    referee_events.close();
}

fn header_text(event: &NuaEvent, name: &str) -> Option<String> {
    event.message().and_then(|message| {
        message
            .headers_named(name)
            .next()
            .map(|header| String::from_utf8_lossy(&header.value.encode()).into_owned())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_refresh_and_remove_use_sip_etags() {
    let (server, server_rx) = Nua::start(test_config("bob")).await.unwrap();
    let (client, client_rx) = Nua::start(test_config("alice")).await.unwrap();
    let server_events = Events::start(server_rx);
    let client_events = Events::start(client_rx);

    let peer = client.handle(target("bob", server.local_addrs()[0]));
    peer.publish("presence", "<presence/>").await.unwrap();
    server_events
        .wait_for("initial PUBLISH", |event| {
            matches!(event, NuaEvent::IPublish(_))
        })
        .await;
    let initial_response = client_events
        .wait_for("initial PUBLISH 200", |event| {
            response_is(event, "publish", 200)
        })
        .await;
    let etag = header_text(&initial_response, "SIP-ETag").expect("200 carries SIP-ETag");
    assert!(!etag.is_empty());

    peer.publish("presence", "<presence><tuple/></presence>")
        .await
        .unwrap();
    let refresh = server_events
        .wait_for("refresh PUBLISH", |event| {
            matches!(event, NuaEvent::IPublish(_))
        })
        .await;
    assert_eq!(
        header_text(&refresh, "SIP-If-Match").as_deref(),
        Some(etag.as_str())
    );
    let refresh_response = client_events
        .wait_for("refresh PUBLISH 200", |event| {
            response_is(event, "publish", 200)
        })
        .await;
    let refreshed_etag =
        header_text(&refresh_response, "SIP-ETag").expect("refresh 200 carries SIP-ETag");
    assert_ne!(refreshed_etag, etag);

    peer.publish("presence", bytes::Bytes::new()).await.unwrap();
    let removal = server_events
        .wait_for("removal PUBLISH", |event| {
            matches!(event, NuaEvent::IPublish(_))
        })
        .await;
    assert_eq!(
        header_text(&removal, "SIP-If-Match").as_deref(),
        Some(refreshed_etag.as_str())
    );
    assert_eq!(
        removal
            .message()
            .and_then(|message| message.expires())
            .map(|expires| expires.delta),
        Some(0)
    );
    client_events
        .wait_for("removal PUBLISH 200", |event| {
            response_is(event, "publish", 200)
        })
        .await;

    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
    client_events.close();
    server_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_automatically_refreshes_before_expiry() {
    let (server, server_rx) = Nua::start(test_config("bob")).await.unwrap();
    let mut client_config = test_config("alice");
    client_config.register_expires = 1;
    let (client, client_rx) = Nua::start(client_config).await.unwrap();
    let server_events = Events::start(server_rx);
    let client_events = Events::start(client_rx);

    let publication = client.handle(target("bob", server.local_addrs()[0]));
    publication
        .publish("presence", "<presence/>")
        .await
        .unwrap();
    let initial_response = client_events
        .wait_for("initial PUBLISH 200", |event| {
            response_is(event, "publish", 200)
        })
        .await;
    assert_eq!(
        initial_response
            .message()
            .and_then(|message| message.expires())
            .map(|expires| expires.delta),
        Some(1)
    );

    let refresh = server_events
        .wait_for("automatic PUBLISH refresh", |event| {
            matches!(event, NuaEvent::IPublish(_))
                && event
                    .message()
                    .is_some_and(|message| message.header("SIP-If-Match").is_some())
        })
        .await;
    assert_eq!(
        refresh.message().map(|message| message.body.as_ref()),
        Some(b"<presence/>".as_ref())
    );
    client_events
        .wait_for("refresh PUBLISH 200", |event| {
            response_is(event, "publish", 200)
        })
        .await;

    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
    client_events.close();
    server_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reliable_183_is_pracked_before_final_answer() {
    let callee_config = test_config("bob");
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    let incoming = callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    incoming
        .handle()
        .respond(
            183,
            Some("Session Progress"),
            RequestOptions::default().reliable(),
        )
        .await
        .unwrap();
    caller_events
        .wait_for("183 response", |event| response_is(event, "invite", 183))
        .await;
    callee_events
        .wait_for("incoming PRACK", |event| {
            matches!(event, NuaEvent::IPrack(_))
        })
        .await;
    caller_events
        .wait_for("PRACK 200", |event| response_is(event, "prack", 200))
        .await;

    incoming
        .handle()
        .respond(200, Some("OK"), RequestOptions::default())
        .await
        .unwrap();
    caller_events
        .wait_for("INVITE 200", |event| response_is(event, "invite", 200))
        .await;
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_renegotiates_sdp_within_established_call() {
    let mut callee_config = test_config("bob");
    callee_config.auto_answer = true;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    caller_events
        .wait_for("INVITE 200", |event| response_is(event, "invite", 200))
        .await;
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;

    call.update(RequestOptions::default().with_hold(true))
        .await
        .unwrap();
    callee_events
        .wait_for("incoming UPDATE", |event| {
            matches!(event, NuaEvent::IUpdate(_))
        })
        .await;
    caller_events
        .wait_for("UPDATE 200", |event| response_is(event, "update", 200))
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_422_retries_with_larger_session_expires() {
    let mut callee_config = test_config("bob");
    callee_config.auto_alert = false;
    callee_config.session_timer_secs = 4;
    callee_config.min_se = 4;
    let mut caller_config = test_config("alice");
    caller_config.session_timer_secs = 1;
    caller_config.min_se = 1;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(caller_config).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    let first = callee_events
        .wait_for("initial INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    assert_eq!(
        header_text(&first, "Session-Expires").as_deref(),
        Some("1;refresher=uac")
    );
    first
        .handle()
        .respond(
            422,
            Some("Session Interval Too Small"),
            RequestOptions::default().with_header("Min-SE: 4"),
        )
        .await
        .unwrap();

    let retry = callee_events
        .wait_for("422 INVITE retry", |event| {
            matches!(event, NuaEvent::IInvite(_))
                && header_text(event, "Session-Expires").is_some_and(|value| value.starts_with('4'))
        })
        .await;
    let first_cseq = first
        .message()
        .and_then(|message| message.cseq())
        .map(|cseq| cseq.sequence)
        .unwrap();
    let retry_cseq = retry
        .message()
        .and_then(|message| message.cseq())
        .map(|cseq| cseq.sequence)
        .unwrap();
    assert!(retry_cseq > first_cseq);
    retry
        .handle()
        .respond(200, Some("OK"), RequestOptions::default())
        .await
        .unwrap();
    caller_events
        .wait_for("retried INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_timer_refreshes_established_call_with_update() {
    let mut callee_config = test_config("bob");
    callee_config.auto_answer = true;
    callee_config.session_timer_secs = 1;
    callee_config.min_se = 1;
    let mut caller_config = test_config("alice");
    caller_config.session_timer_secs = 1;
    caller_config.min_se = 1;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(caller_config).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    let ok = caller_events
        .wait_for("INVITE 200", |event| response_is(event, "invite", 200))
        .await;
    assert!(header_text(&ok, "Session-Expires").is_some_and(|value| value.starts_with('1')));
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;

    callee_events
        .wait_for("session refresh UPDATE", |event| {
            matches!(event, NuaEvent::IUpdate(_))
        })
        .await;
    let update_ok = caller_events
        .wait_for("session refresh UPDATE 200", |event| {
            response_is(event, "update", 200)
        })
        .await;
    assert!(
        header_text(&update_ok, "Session-Expires").is_some(),
        "UPDATE 200 lacked Session-Expires"
    );
    callee_events
        .wait_for("second session refresh UPDATE", |event| {
            matches!(event, NuaEvent::IUpdate(_))
        })
        .await;
    caller_events
        .wait_for("second session refresh UPDATE 200", |event| {
            response_is(event, "update", 200)
        })
        .await;

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_timer_refresh_falls_back_to_reinvite_without_update_support() {
    let mut callee_config = test_config("bob");
    callee_config.auto_answer = true;
    callee_config.session_timer_secs = 1;
    callee_config.min_se = 1;
    // The callee does not implement UPDATE, so its Allow header cannot
    // advertise it. RFC 4028 Section 7.4 then requires session refreshes to
    // use re-INVITE instead.
    callee_config.allow.retain(|method| method != "UPDATE");
    let mut caller_config = test_config("alice");
    caller_config.session_timer_secs = 1;
    caller_config.min_se = 1;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(caller_config).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default().with_header("Session-Expires: 1;refresher=uac"))
        .await
        .unwrap();
    callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    caller_events
        .wait_for("INVITE 200", |event| response_is(event, "invite", 200))
        .await;
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;
    callee_events
        .wait_for("callee ready", |event| is_state(event, CallState::Ready))
        .await;

    // The caller refreshes with a re-INVITE because the callee never
    // advertised UPDATE. The re-INVITE carries a fresh SDP offer that the
    // callee answers, so both sides observe the full re-INVITE exchange.
    callee_events
        .wait_for("refresh re-INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    caller_events
        .wait_for("refresh re-INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;
    assert!(
        !callee_events
            .buffered()
            .iter()
            .any(|event| matches!(event, NuaEvent::IUpdate(_))),
        "refresh must not use UPDATE against a peer that never advertised it"
    );

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_timer_callee_refreshes_when_uas_negotiated() {
    let mut callee_config = test_config("bob");
    callee_config.auto_answer = true;
    callee_config.session_timer_secs = 1;
    callee_config.min_se = 1;
    let mut caller_config = test_config("alice");
    caller_config.session_timer_secs = 1;
    caller_config.min_se = 1;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(caller_config).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    // The caller defers the refresher role to the callee. RFC 4028 orients
    // uac/uas along the transaction carrying the header, so once the callee
    // starts refreshing with its own UPDATEs both sides must keep agreeing
    // that the callee - and only the callee - refreshes.
    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default().with_header("Session-Expires: 1;refresher=uas"))
        .await
        .unwrap();
    callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    let ok = caller_events
        .wait_for("INVITE 200", |event| response_is(event, "invite", 200))
        .await;
    assert!(
        header_text(&ok, "Session-Expires").is_some_and(|value| value.contains("refresher=uas")),
        "200 OK Session-Expires was {:?}",
        header_text(&ok, "Session-Expires")
    );
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;
    callee_events
        .wait_for("callee ready", |event| is_state(event, CallState::Ready))
        .await;

    // The callee refreshes twice. If role conversion were wrong the caller
    // would also believe it is the refresher and emit its own UPDATEs.
    caller_events
        .wait_for("first callee refresh UPDATE", |event| {
            matches!(event, NuaEvent::IUpdate(_))
        })
        .await;
    callee_events
        .wait_for("first refresh UPDATE 200", |event| {
            response_is(event, "update", 200)
        })
        .await;
    caller_events
        .wait_for("second callee refresh UPDATE", |event| {
            matches!(event, NuaEvent::IUpdate(_))
        })
        .await;
    callee_events
        .wait_for("second refresh UPDATE 200", |event| {
            response_is(event, "update", 200)
        })
        .await;
    assert!(
        !caller_events
            .buffered()
            .iter()
            .any(|event| matches!(event, NuaEvent::RUpdate(_))),
        "caller emitted its own session refresh UPDATE despite uas negotiation"
    );

    caller.shutdown().await.unwrap();
    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_byes_active_call() {
    let mut callee_config = test_config("bob");
    callee_config.auto_answer = true;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(test_config("alice")).await.unwrap();
    let callee_events = Events::start(callee_rx);
    let caller_events = Events::start(caller_rx);

    let call = caller.handle(target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    callee_events
        .wait_for("incoming INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    caller_events
        .wait_for("INVITE 200", |event| response_is(event, "invite", 200))
        .await;
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;

    caller.shutdown().await.unwrap();
    caller_events
        .wait_for("shutdown initiation", |event| {
            matches!(event, NuaEvent::IShutdown(_))
        })
        .await;
    caller_events
        .wait_for("shutdown completion", |event| {
            matches!(event, NuaEvent::RShutdown(_))
        })
        .await;
    callee_events
        .wait_for("shutdown BYE", |event| matches!(event, NuaEvent::IBye(_)))
        .await;
    callee_events
        .wait_for("callee terminated", |event| {
            is_state(event, CallState::Terminated)
        })
        .await;

    callee.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_shutdown_unsubscribes_and_removes_publication() {
    let (server, server_rx) = Nua::start(test_config("server")).await.unwrap();
    let (client, client_rx) = Nua::start(test_config("alice")).await.unwrap();
    let server_events = Events::start(server_rx);
    let client_events = Events::start(client_rx);
    let peer = client.handle(target("server", server.local_addrs()[0]));

    peer.subscribe("presence", 30).await.unwrap();
    client_events
        .wait_for("subscription established", |event| {
            response_is(event, "subscribe", 200)
        })
        .await;
    client_events
        .wait_for("initial presence NOTIFY", |event| {
            matches!(event, NuaEvent::INotify(_))
        })
        .await;
    peer.publish("presence", br#"<presence/>"#.as_slice())
        .await
        .unwrap();
    client_events
        .wait_for("publication established", |event| {
            response_is(event, "publish", 200)
        })
        .await;

    client.shutdown().await.unwrap();
    let unsubscribe = server_events
        .wait_for("shutdown unsubscribe", |event| {
            matches!(event, NuaEvent::ISubscribe(_))
                && event
                    .message()
                    .and_then(|message| message.expires())
                    .is_some_and(|expires| expires.delta == 0)
        })
        .await;
    assert_eq!(
        unsubscribe
            .message()
            .and_then(|message| message.expires())
            .map(|expires| expires.delta),
        Some(0)
    );
    let removal = server_events
        .wait_for("shutdown publication removal", |event| {
            matches!(event, NuaEvent::IPublish(_))
                && event
                    .message()
                    .and_then(|message| message.expires())
                    .is_some_and(|expires| expires.delta == 0)
        })
        .await;
    assert!(removal
        .message()
        .is_some_and(|message| message.header("SIP-If-Match").is_some()));
    server.shutdown().await.unwrap();
    client_events.close();
    server_events.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscription_refreshes_in_dialog_and_unsubscribes() {
    let (notifier, notifier_rx) = Nua::start(test_config("bob")).await.unwrap();
    let (subscriber, subscriber_rx) = Nua::start(test_config("alice")).await.unwrap();
    let notifier_events = Events::start(notifier_rx);
    let subscriber_events = Events::start(subscriber_rx);

    let subscription = subscriber.handle(target("bob", notifier.local_addrs()[0]));
    subscription.subscribe("presence", 2).await.unwrap();
    let initial = notifier_events
        .wait_for("initial SUBSCRIBE", |event| {
            matches!(event, NuaEvent::ISubscribe(_))
        })
        .await;
    subscriber_events
        .wait_for("SUBSCRIBE 200", |event| {
            response_is(event, "subscribe", 200)
        })
        .await;
    subscriber_events
        .wait_for("initial NOTIFY", |event| {
            matches!(event, NuaEvent::INotify(_))
        })
        .await;

    let refresh = notifier_events
        .wait_for("automatic SUBSCRIBE refresh", |event| {
            matches!(event, NuaEvent::ISubscribe(_))
        })
        .await;
    let initial_cseq = initial
        .message()
        .and_then(|message| message.cseq())
        .map(|cseq| cseq.sequence)
        .unwrap();
    let refresh_message = refresh.message().expect("refresh carries request");
    let refresh_cseq = refresh_message.cseq().map(|cseq| cseq.sequence).unwrap();
    assert!(refresh_cseq > initial_cseq);
    assert_eq!(
        initial
            .message()
            .and_then(|message| message.call_id())
            .map(|id| &id.id),
        refresh_message.call_id().map(|id| &id.id)
    );
    subscriber_events
        .wait_for("refresh SUBSCRIBE 200", |event| {
            response_is(event, "subscribe", 200)
        })
        .await;

    subscription.subscribe("presence", 0).await.unwrap();
    let unsubscribe = notifier_events
        .wait_for("unsubscribe SUBSCRIBE", |event| {
            matches!(event, NuaEvent::ISubscribe(_))
        })
        .await;
    assert_eq!(
        unsubscribe
            .message()
            .and_then(|message| message.expires())
            .map(|expires| expires.delta),
        Some(0)
    );
    subscriber_events
        .wait_for("unsubscribe 200", |event| {
            response_is(event, "subscribe", 200)
        })
        .await;
    subscriber_events
        .wait_for("terminated NOTIFY", |event| {
            matches!(event, NuaEvent::INotify(_)
            if event.message().is_some_and(|message| {
                message.headers_named("Subscription-State").next().is_some_and(|header| {
                    String::from_utf8_lossy(&header.value.encode()).starts_with("terminated")
                })
            }))
        })
        .await;

    subscriber.shutdown().await.unwrap();
    notifier.shutdown().await.unwrap();
    subscriber_events.close();
    notifier_events.close();
}
