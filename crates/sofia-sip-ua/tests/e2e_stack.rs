//! End-to-end tests that exercise the umbrella crate across protocol layers.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sofia_sip_ua::prelude::*;
use sofia_sip_ua::sresolv::{SipResolutionSource, SipTransport};
use sofia_sip_ua::{
    http::{HttpHeader, HttpMethod},
    iptsec::Qop,
    nth::{NthRequest, NthResponse},
    sdp::{parse_sdp, SdpMediaType, SdpParseFlags, SdpProto},
    sresolv::wire::{Header, Packet, RData, ResourceRecord},
};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const REALM: &str = "example.com";
const USERNAME: &str = "alice";
const PASSWORD: &str = "secret";

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

fn nua_test_config(user: &str) -> NuaConfig {
    let mut config = NuaConfig::fast_test();
    config.from_uri = format!("sip:{user}@example.com");
    config.user_agent = format!("sofia-sip-ua-e2e-{user}");
    config.register_expires = 30;
    config
}

fn sip_target(user: &str, addr: SocketAddr) -> String {
    format!("sip:{user}@{addr};transport=udp")
}

fn credentials() -> AuthCredentials {
    AuthCredentials::new("Digest", REALM, USERNAME, PASSWORD)
}

fn digest_auth_module() -> AuthModule {
    AuthModule::digest(REALM)
        .with_user(USERNAME, REALM, PASSWORD)
        .with_qop(Qop::Auth)
}

struct NuaEvents {
    events: Arc<Mutex<Vec<NuaEvent>>>,
    notify: Arc<Notify>,
    task: JoinHandle<()>,
}

impl NuaEvents {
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
        timeout(Duration::from_secs(5), async {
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

fn challenge_header(auth_module: &mut AuthModule, message: &SipMessage) -> String {
    let status = auth_module.check_sip(message, false);
    assert_eq!(status.status, 401, "unexpected auth status: {status:?}");
    let challenge = status.challenge.expect("401 carries a Digest challenge");
    format!(
        "WWW-Authenticate: {}",
        String::from_utf8(challenge.encode()).expect("challenge is UTF-8")
    )
}

fn parse_message_sdp(message: &SipMessage) -> SessionDescription {
    parse_sdp(&message.body, SdpParseFlags::empty()).expect("SIP body is valid SDP")
}

fn assert_audio_session(description: &SessionDescription) {
    assert_eq!(description.media.len(), 1, "expected one audio media block");
    let media = &description.media[0];
    assert_eq!(media.media_type, SdpMediaType::Audio);
    assert_eq!(media.proto, SdpProto::Rtp);
    assert!(!media.rejected);
}

fn assert_answer_matches_offer(offer: &SessionDescription, answer: &SessionDescription) {
    assert_audio_session(offer);
    assert_audio_session(answer);
    let offer_payloads = offer.media[0]
        .rtpmaps
        .iter()
        .map(|rtpmap| rtpmap.pt)
        .collect::<Vec<_>>();
    let answer_payloads = answer.media[0]
        .rtpmaps
        .iter()
        .map(|rtpmap| rtpmap.pt)
        .collect::<Vec<_>>();
    assert!(
        !answer_payloads.is_empty(),
        "answer must carry negotiated RTP payload types"
    );
    assert!(
        answer_payloads
            .iter()
            .all(|payload| offer_payloads.contains(payload)),
        "answer payloads {answer_payloads:?} are not a subset of offer {offer_payloads:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_registration_invite_info_reinvite_and_bye_full_stack() {
    let (registrar, registrar_rx) = Nua::start(nua_test_config("registrar")).await.unwrap();
    let mut callee_config = nua_test_config("bob");
    callee_config.auto_alert = false;
    let (callee, callee_rx) = Nua::start(callee_config).await.unwrap();
    let (caller, caller_rx) = Nua::start(nua_test_config("alice")).await.unwrap();
    let registrar_events = NuaEvents::start(registrar_rx);
    let callee_events = NuaEvents::start(callee_rx);
    let caller_events = NuaEvents::start(caller_rx);
    let mut auth_module = digest_auth_module();

    // REGISTER initially receives a Digest challenge, then succeeds after the
    // high-level user agent retries with credentials supplied by the application.
    let registration = caller.handle(sip_target("registrar", registrar.local_addrs()[0]));
    registration
        .register(RequestOptions::default())
        .await
        .unwrap();
    let initial_register = registrar_events
        .wait_for("initial REGISTER", |event| {
            matches!(event, NuaEvent::IRegister(_))
        })
        .await;
    let initial_register_message = initial_register.message().expect("REGISTER request");
    assert!(initial_register_message.header("Authorization").is_none());
    let challenge = challenge_header(&mut auth_module, initial_register_message);
    initial_register
        .handle()
        .respond(
            401,
            Some("Unauthorized"),
            RequestOptions::default().with_header(challenge),
        )
        .await
        .unwrap();

    let register_auth = caller_events
        .wait_for("REGISTER authentication event", |event| {
            matches!(event, NuaEvent::IAuthenticate(_)) && event.handle() == &registration
        })
        .await;
    match register_auth {
        NuaEvent::IAuthenticate(event) => {
            assert!(event.realms.iter().any(|realm| realm == REALM));
            assert!(!event.proxy);
        }
        _ => unreachable!(),
    }
    registration.authenticate(credentials()).await.unwrap();

    let authenticated_register = registrar_events
        .wait_for("authenticated REGISTER", |event| {
            matches!(event, NuaEvent::IRegister(_)
                if event.message().is_some_and(|message| message.header("Authorization").is_some()))
        })
        .await;
    let register_status = auth_module.check_sip(
        authenticated_register.message().expect("REGISTER request"),
        false,
    );
    assert!(
        register_status.is_success(),
        "REGISTER digest verification failed: {register_status:?}"
    );
    assert_eq!(register_status.user.as_deref(), Some(USERNAME));
    authenticated_register
        .handle()
        .respond(200, Some("OK"), RequestOptions::default().with_expires(30))
        .await
        .unwrap();
    let register_ok = caller_events
        .wait_for("REGISTER 200", |event| response_is(event, "register", 200))
        .await;
    assert_eq!(
        register_ok
            .message()
            .and_then(|message| message.expires())
            .map(|expires| expires.delta),
        Some(30)
    );

    // The authenticated user agent places an INVITE. The callee also protects
    // INVITEs with Digest, so the first offer is challenged and the retried
    // offer is authenticated before the callee answers it.
    let call = caller.handle(sip_target("bob", callee.local_addrs()[0]));
    call.invite(RequestOptions::default()).await.unwrap();
    let initial_invite = callee_events
        .wait_for("initial INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_))
        })
        .await;
    let initial_invite_message = initial_invite.message().expect("INVITE request");
    assert!(initial_invite_message.header("Authorization").is_none());
    let initial_offer = parse_message_sdp(initial_invite_message);
    assert_audio_session(&initial_offer);
    let challenge = challenge_header(&mut auth_module, initial_invite_message);
    initial_invite
        .handle()
        .respond(
            401,
            Some("Unauthorized"),
            RequestOptions::default().with_header(challenge),
        )
        .await
        .unwrap();

    caller_events
        .wait_for("INVITE authentication event", |event| {
            matches!(event, NuaEvent::IAuthenticate(_)) && event.handle() == &call
        })
        .await;
    call.authenticate(credentials()).await.unwrap();

    let authenticated_invite = callee_events
        .wait_for("authenticated INVITE", |event| {
            matches!(event, NuaEvent::IInvite(_)
                if event.message().is_some_and(|message| message.header("Authorization").is_some()))
        })
        .await;
    let authenticated_message = authenticated_invite.message().expect("INVITE request");
    let invite_status = auth_module.check_sip(authenticated_message, false);
    assert!(
        invite_status.is_success(),
        "INVITE digest verification failed: {invite_status:?}"
    );
    assert_eq!(invite_status.user.as_deref(), Some(USERNAME));
    let offer = parse_message_sdp(authenticated_message);
    authenticated_invite
        .handle()
        .respond(200, Some("OK"), RequestOptions::default())
        .await
        .unwrap();

    let final_response = caller_events
        .wait_for("authenticated INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;
    let answer = parse_message_sdp(final_response.message().expect("INVITE 200 response"));
    assert_answer_matches_offer(&offer, &answer);
    caller_events
        .wait_for("caller ready", |event| is_state(event, CallState::Ready))
        .await;
    callee_events
        .wait_for("callee ready", |event| is_state(event, CallState::Ready))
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

    call.invite(RequestOptions::default().with_hold(true))
        .await
        .unwrap();
    let hold_response = caller_events
        .wait_for("hold re-INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;
    let hold_answer = parse_message_sdp(hold_response.message().expect("re-INVITE 200"));
    assert_audio_session(&hold_answer);
    assert!(
        String::from_utf8_lossy(&hold_response.message().expect("re-INVITE 200").body)
            .contains("a=recvonly"),
        "hold answer did not contain a=recvonly"
    );

    call.invite(RequestOptions::default().with_hold(false))
        .await
        .unwrap();
    let resume_response = caller_events
        .wait_for("resume re-INVITE 200", |event| {
            response_is(event, "invite", 200)
        })
        .await;
    let resume_answer = parse_message_sdp(resume_response.message().expect("re-INVITE 200"));
    assert_answer_matches_offer(&offer, &resume_answer);
    assert!(
        !String::from_utf8_lossy(&resume_response.message().expect("re-INVITE 200").body)
            .contains("a=recvonly"),
        "resume answer still contained a=recvonly"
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
    registrar.shutdown().await.unwrap();
    caller_events.close();
    callee_events.close();
    registrar_events.close();
}

struct NeaClientEvents {
    events: Arc<Mutex<Vec<SubscriberEvent>>>,
    notify: Arc<Notify>,
    task: JoinHandle<()>,
}

impl NeaClientEvents {
    fn start(client: Arc<NeaClient>) -> Self {
        let events = Arc::new(Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        let task = {
            let events = events.clone();
            let notify = notify.clone();
            tokio::spawn(async move {
                while let Some(event) = client.next_event().await {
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
        mut matches: impl FnMut(&SubscriberEvent) -> bool,
    ) -> SubscriberEvent {
        timeout(Duration::from_secs(5), async {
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
        .unwrap_or_else(|_| panic!("timed out waiting for {description}"))
    }

    fn close(&self) {
        self.task.abort();
    }
}

fn nea_nta_config() -> NtaConfig {
    let mut config = NtaConfig::fast_test();
    config.timer_overrides.timer_b = Some(Duration::from_millis(160));
    config.timer_overrides.timer_c = Some(Duration::from_millis(500));
    config.timer_overrides.timer_d = Some(Duration::from_millis(80));
    config.timer_overrides.timer_f = Some(Duration::from_millis(160));
    config.timer_overrides.timer_h = Some(Duration::from_millis(200));
    config.timer_overrides.timer_i = Some(Duration::from_millis(50));
    config.timer_overrides.timer_j = Some(Duration::from_millis(80));
    config.timer_overrides.timer_k = Some(Duration::from_millis(80));
    config.user_agent = Some("sofia-sip-ua-nea-e2e".to_owned());
    config
}

async fn udp_agent() -> (NtaAgent, SocketAddr) {
    let agent = NtaAgent::new(nea_nta_config()).unwrap();
    let handle = agent
        .bind_tport(&TpName::new(TransportProtocol::Udp, "127.0.0.1", Some(0)))
        .await
        .unwrap();
    (agent, handle.local_addr())
}

async fn wait_subscribe_response(
    events: &NeaClientEvents,
    kind: SubscribeKind,
) -> (u16, Option<u32>) {
    let event = events
        .wait_for("SUBSCRIBE response", |event| {
            matches!(
                event,
                SubscriberEvent::SubscribeResponse { kind: actual, .. } if *actual == kind
            )
        })
        .await;
    match event {
        SubscriberEvent::SubscribeResponse {
            status, expires, ..
        } => (status, expires),
        _ => unreachable!(),
    }
}

async fn wait_notify(
    events: &NeaClientEvents,
    state: SubState,
) -> sofia_sip_ua::nea::SubscriberNotification {
    let event = events
        .wait_for("NOTIFY", |event| {
            matches!(
                event,
                SubscriberEvent::Notify(notification) if notification.state.state == state
            )
        })
        .await;
    match event {
        SubscriberEvent::Notify(notification) => notification,
        _ => unreachable!(),
    }
}

async fn wait_authorization_required(server: &NeaServer) -> sofia_sip_ua::nea::NeaSubNode {
    timeout(Duration::from_secs(3), async {
        loop {
            if let ServerEvent::AuthorizationRequired { subscription, .. } = server
                .next_event()
                .await
                .expect("server event channel closed")
            {
                return subscription;
            }
        }
    })
    .await
    .expect("timed out waiting for authorization request")
}

async fn wait_server_termination(server: &NeaServer) {
    timeout(Duration::from_secs(3), async {
        loop {
            if let ServerEvent::SubscriptionTerminated { .. } = server
                .next_event()
                .await
                .expect("server event channel closed")
            {
                return;
            }
        }
    })
    .await
    .expect("timed out waiting for server termination");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn presence_subscribe_notify_payload_update_and_unsubscribe() {
    let (server_agent, server_addr) = udp_agent().await;
    let server = NeaServer::new(
        server_agent,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Manual),
    )
    .unwrap();
    let package = EventPackage::fast_test("presence", "application/pidf+xml")
        .with_payload("authorized-1")
        .with_pending_payload("pending-1")
        .with_version(1)
        .with_etag("v1");
    let event_package = server.create_event(package).unwrap();

    let (client_agent, _) = udp_agent().await;
    let client = Arc::new(
        NeaClient::new(
            client_agent,
            NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
        )
        .unwrap(),
    );
    let client_events = NeaClientEvents::start(client.clone());

    let target = format!("sip:resource@{server_addr};transport=udp");
    let request = SubscribeRequest::new(target, "presence")
        .with_accept("application/pidf+xml")
        .with_expires(2)
        .with_local("sip:watcher@localhost.invalid")
        .with_event_id("presence-1");
    let subscription = client.subscribe(request).await.unwrap();

    assert_eq!(
        wait_subscribe_response(&client_events, SubscribeKind::Initial).await,
        (202, Some(2))
    );
    let pending = wait_notify(&client_events, SubState::Pending).await;
    assert_eq!(pending.payload.as_ref(), b"pending-1");
    assert_eq!(pending.event_id.as_deref(), Some("presence-1"));
    assert_eq!(
        pending.content_type.as_deref(),
        Some("application/pidf+xml")
    );

    let node = wait_authorization_required(&server).await;
    node.authorize(Authorization::Active).await.unwrap();
    let active = wait_notify(&client_events, SubState::Active).await;
    assert_eq!(active.payload.as_ref(), b"authorized-1");
    assert_eq!(active.etag.as_deref(), Some("v1"));

    assert!(server
        .update_event(
            &event_package,
            EventUpdate::payload("application/pidf+xml", "authorized-2").with_etag("v2"),
        )
        .await
        .unwrap());
    let updated = timeout(Duration::from_secs(5), async {
        loop {
            let notification = wait_notify(&client_events, SubState::Active).await;
            if notification.etag.as_deref() == Some("v2") {
                break notification;
            }
        }
    })
    .await
    .expect("timed out waiting for the v2 payload notification");
    assert_eq!(updated.payload.as_ref(), b"authorized-2");
    assert_eq!(updated.etag.as_deref(), Some("v2"));

    subscription.unsubscribe().await.unwrap();
    assert_eq!(
        wait_subscribe_response(&client_events, SubscribeKind::Unsubscribe).await,
        (200, Some(0))
    );
    let terminated = wait_notify(&client_events, SubState::Terminated).await;
    assert_eq!(terminated.state.reason, None);
    wait_server_termination(&server).await;
    assert_eq!(subscription.state(), SubState::Terminated);

    subscription.close();
    client_events.close();
    client.close().await;
    server.close().await;
}

#[tokio::test]
async fn http_client_server_digest_authentication_round_trip() {
    let auth_module = Arc::new(Mutex::new(
        AuthModule::digest("http-example")
            .with_user(USERNAME, "http-example", PASSWORD)
            .with_qop(Qop::Auth),
    ));
    let server = NthServer::bind(
        NthServerConfig::default()
            .with_bind_address(loopback(0))
            .with_request_timeout(Duration::from_secs(2)),
    )
    .await
    .unwrap();
    let handler_auth = auth_module.clone();
    server
        .route("/protected", move |request: NthRequest| {
            let handler_auth = handler_auth.clone();
            async move {
                let status = handler_auth
                    .lock()
                    .expect("auth module mutex poisoned")
                    .check_http(&request.message, false);
                if !status.is_success() {
                    let mut response = NthResponse::new(status.status)?;
                    if let Some(challenge) = status.challenge {
                        response
                            .message
                            .push_header(HttpHeader::WwwAuthenticate(challenge));
                    }
                    return Ok(response);
                }
                NthResponse::text(200, format!("protected-ok:{}", status.user.unwrap()))
            }
        })
        .unwrap();

    let client =
        NthClient::new(NthClientConfig::default().with_request_timeout(Duration::from_secs(2)));
    let url = format!("http://{}/protected", server.local_addr());
    let first = client.get(&url).await.unwrap();
    assert_eq!(first.status(), Some(401));
    assert!(first.header(b"WWW-Authenticate").is_some());

    let mut auth_client = AuthClient::new();
    assert_eq!(auth_client.add_http_challenges(&first.message).unwrap(), 1);
    auth_client.add_credentials(AuthCredentials::new(
        "Digest",
        "http-example",
        USERNAME,
        PASSWORD,
    ));
    let mut signing_probe = HttpMessage::request(HttpMethod::Get, "/protected").unwrap();
    assert!(auth_client.authenticate_http(&mut signing_probe).unwrap());
    let authorization = signing_probe
        .headers
        .iter()
        .find_map(|header| match header {
            HttpHeader::Authorization(auth) => Some(auth.clone()),
            _ => None,
        })
        .expect("signed request carries Authorization");

    let second = client
        .request(HttpMethod::Get, &url)
        .unwrap()
        .header(HttpHeader::Authorization(authorization))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), Some(200));
    assert_eq!(second.body().as_ref(), b"protected-ok:alice");

    client.shutdown().await;
    server.shutdown().await;
}

fn canonical_dns_name(name: &str) -> String {
    let mut canonical = name.trim_end_matches('.').to_ascii_lowercase();
    canonical.push('.');
    canonical
}

fn a_record(owner: &str, address: Ipv4Addr) -> ResourceRecord {
    ResourceRecord::new(canonical_dns_name(owner), 60, RData::A(address))
}

fn srv_record(owner: &str, priority: u16, weight: u16, port: u16, target: &str) -> ResourceRecord {
    ResourceRecord::new(
        canonical_dns_name(owner),
        60,
        RData::Srv {
            priority,
            weight,
            port,
            target: canonical_dns_name(target),
        },
    )
}

fn naptr_record(
    owner: &str,
    order: u16,
    preference: u16,
    flags: &str,
    services: &str,
    replacement: &str,
) -> ResourceRecord {
    ResourceRecord::new(
        canonical_dns_name(owner),
        60,
        RData::Naptr {
            order,
            preference,
            flags: flags.to_owned(),
            services: services.to_owned(),
            regexp: String::new(),
            replacement: canonical_dns_name(replacement),
        },
    )
}

struct MiniDnsServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl MiniDnsServer {
    async fn start(records: Vec<ResourceRecord>) -> Self {
        let socket = tokio::net::UdpSocket::bind(loopback(0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let mut zone = HashMap::new();
        for record in records {
            zone.entry((
                canonical_dns_name(&record.name),
                record.record_type().code(),
            ))
            .or_insert_with(Vec::new)
            .push(record);
        }
        let zone = Arc::new(zone);
        let task = tokio::spawn(async move {
            let mut buffer = vec![0_u8; 2048];
            loop {
                let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                    continue;
                };
                let Ok(query) = Packet::decode(&buffer[..size]) else {
                    continue;
                };
                let mut response = Packet {
                    header: Header::response_for(&query.header),
                    questions: query.questions.clone(),
                    answers: Vec::new(),
                    authorities: Vec::new(),
                    additionals: Vec::new(),
                };
                if let Some(question) = query.questions.first() {
                    response.answers = zone
                        .get(&(canonical_dns_name(&question.name), question.qtype.code()))
                        .cloned()
                        .unwrap_or_default();
                }
                let encoded = response.encode().unwrap();
                let _ = socket.send_to(&encoded, peer).await;
            }
        });
        Self { addr, task }
    }
}

impl Drop for MiniDnsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn stun_binding_discovery_and_sip_dns_resolution() {
    let stun_server = StunMiniServer::bind(loopback(0)).await.unwrap();
    let stun_client = StunClient::bind(loopback(0)).await.unwrap();
    let discovery = stun_client
        .binding_request(stun_server.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(
        discovery.mapped_address,
        Some(stun_client.local_addr().unwrap())
    );
    assert_eq!(stun_server.requests_received(), 1);
    assert_eq!(stun_server.responses_sent(), 1);
    stun_server.shutdown();

    let zone = vec![
        naptr_record("example.com", 1, 1, "s", "SIP+D2U", "_sip._udp.example.com"),
        srv_record("_sip._udp.example.com", 1, 0, 5060, "sipserver.example.com"),
        a_record("sipserver.example.com", Ipv4Addr::LOCALHOST),
    ];
    let dns_server = MiniDnsServer::start(zone).await;
    let resolver_config = SresConfig::builder()
        .nameserver(dns_server.addr)
        .timeout(Duration::from_millis(100))
        .attempts(2)
        .build();
    let resolver = SresResolver::new(resolver_config).unwrap();
    let sip_resolver = SipResolver::new(resolver);
    let results = sip_resolver.resolve_uri("sip:example.com").await.unwrap();

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].transport, SipTransport::Udp);
    assert_eq!(results[0].source, SipResolutionSource::Naptr);
    assert_eq!(
        results[0].address,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5060)
    );
    assert_eq!(
        results[0].canonical_name.as_deref(),
        Some("sipserver.example.com")
    );
}
