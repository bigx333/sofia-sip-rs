use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sofia_nea::{
    Authorization, AuthorizationPolicy, EventPackage, EventUpdate, NeaClient, NeaClientConfig,
    NeaEvent, NeaServer, NeaServerConfig, NeaSubNode, ServerEvent, SubState, SubscribeKind,
    SubscribeRequest, SubscriberEvent, SubscriberNotification, TerminationReason,
};
use sofia_nta::{NtaAgent, NtaConfig};
use sofia_sip::Contact;
use sofia_tport::{TpName, TransportProtocol};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

fn nta_config() -> NtaConfig {
    let mut config = NtaConfig::fast_test();
    config.timer_overrides.timer_b = Some(Duration::from_millis(160));
    config.timer_overrides.timer_c = Some(Duration::from_millis(500));
    config.timer_overrides.timer_d = Some(Duration::from_millis(80));
    config.timer_overrides.timer_f = Some(Duration::from_millis(160));
    config.timer_overrides.timer_h = Some(Duration::from_millis(200));
    config.timer_overrides.timer_i = Some(Duration::from_millis(50));
    config.timer_overrides.timer_j = Some(Duration::from_millis(80));
    config.timer_overrides.timer_k = Some(Duration::from_millis(80));
    config.user_agent = Some("sofia-nea-test".to_owned());
    config
}

async fn udp_agent() -> (NtaAgent, SocketAddr) {
    let agent = NtaAgent::new(nta_config()).unwrap();
    let handle = agent
        .bind_tport(&TpName::new(TransportProtocol::Udp, "127.0.0.1", Some(0)))
        .await
        .unwrap();
    (agent, handle.local_addr())
}

struct Peers {
    server: NeaServer,
    client: Arc<NeaClient>,
    client_events: ClientEvents,
    event: NeaEvent,
    server_addr: SocketAddr,
}

async fn peers(
    package: EventPackage,
    server_config: NeaServerConfig,
    client_config: NeaClientConfig,
) -> Peers {
    let (server_agent, server_addr) = udp_agent().await;
    let server = NeaServer::new(server_agent, server_config).unwrap();
    let event = server.create_event(package).unwrap();
    let (client_agent, _) = udp_agent().await;
    let client = Arc::new(NeaClient::new(client_agent, client_config).unwrap());
    let client_events = ClientEvents::start(client.clone());
    Peers {
        server,
        client,
        client_events,
        event,
        server_addr,
    }
}

/// Ordered client-event buffer used by these tests. NEA responses and NOTIFYs
/// are independent transactions, so their application events can legitimately
/// arrive in either order; a waiter must not discard an event needed later.
struct ClientEvents {
    events: Arc<Mutex<Vec<SubscriberEvent>>>,
    notify: Arc<Notify>,
    task: JoinHandle<()>,
}

impl ClientEvents {
    fn start(client: Arc<NeaClient>) -> Self {
        let events = Arc::new(Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        let task = {
            let events = events.clone();
            let notify = notify.clone();
            tokio::spawn(async move {
                while let Some(event) = client.next_event().await {
                    if std::env::var("NEA_TEST_DEBUG").is_ok() {
                        eprintln!("client event: {}", describe_client_event(&event));
                    }
                    events
                        .lock()
                        .expect("client event buffer poisoned")
                        .push(event);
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
                    let events = self.events.lock().expect("client event buffer poisoned");
                    events.iter().position(&mut matches)
                };
                if let Some(index) = found {
                    return self
                        .events
                        .lock()
                        .expect("client event buffer poisoned")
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

fn describe_client_event(event: &SubscriberEvent) -> String {
    match event {
        SubscriberEvent::Notify(notification) => format!(
            "notify {:?} payload={:?} expires={:?} reason={:?}",
            notification.state.state,
            notification.payload,
            notification.state.expires,
            notification.state.reason
        ),
        SubscriberEvent::SubscribeResponse {
            kind,
            status,
            expires,
            ..
        } => format!("subscribe response {kind:?} status={status} expires={expires:?}"),
        SubscriberEvent::StateChanged { state, .. } => format!("local state {state:?}"),
        SubscriberEvent::Terminated {
            reason, will_retry, ..
        } => format!("local terminated reason={reason:?} retry={will_retry}"),
        SubscriberEvent::Error { message, .. } => format!("client error {message}"),
    }
}

fn presence_package() -> EventPackage {
    EventPackage::fast_test("presence", "application/pidf+xml")
        .with_payload("authorized-1")
        .with_pending_payload("pending-1")
        .with_version(1)
        .with_etag("v1")
}

fn target(addr: SocketAddr) -> String {
    format!("sip:resource@{addr};transport=udp")
}

fn subscribe_request(addr: SocketAddr, event: &str, expires: u32) -> SubscribeRequest {
    SubscribeRequest::new(target(addr), event)
        .with_accept("application/pidf+xml")
        .with_expires(expires)
        .with_local("sip:watcher@localhost.invalid")
}

async fn wait_subscribe_response(events: &ClientEvents, kind: SubscribeKind) -> (u16, Option<u32>) {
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

async fn wait_notify(events: &ClientEvents, state: SubState) -> SubscriberNotification {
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

async fn wait_client_termination(
    events: &ClientEvents,
) -> (Option<TerminationReason>, Option<u32>, bool) {
    let event = events
        .wait_for("client termination", |event| {
            matches!(event, SubscriberEvent::Terminated { .. })
        })
        .await;
    match event {
        SubscriberEvent::Terminated {
            reason,
            retry_after,
            will_retry,
            ..
        } => (reason, retry_after, will_retry),
        _ => unreachable!(),
    }
}

async fn wait_authorization_required(server: &NeaServer) -> NeaSubNode {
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

async fn wait_server_termination(server: &NeaServer) -> Option<TerminationReason> {
    timeout(Duration::from_secs(3), async {
        loop {
            if let ServerEvent::SubscriptionTerminated { reason, .. } = server
                .next_event()
                .await
                .expect("server event channel closed")
            {
                return reason;
            }
        }
    })
    .await
    .expect("timed out waiting for server termination")
}

async fn wait_server_refresh(server: &NeaServer) -> u32 {
    timeout(Duration::from_secs(3), async {
        loop {
            if let ServerEvent::SubscriptionRefreshed { expires, .. } = server
                .next_event()
                .await
                .expect("server event channel closed")
            {
                return expires;
            }
        }
    })
    .await
    .expect("timed out waiting for subscription refresh")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_subscribe_notify_update_and_unsubscribe_flow() {
    let peers = peers(
        presence_package(),
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Manual),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    let subscription = peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2).with_event_id("presence-1"))
        .await
        .unwrap();

    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial).await,
        (202, Some(2))
    );
    let pending = wait_notify(&peers.client_events, SubState::Pending).await;
    assert_eq!(pending.payload.as_ref(), b"pending-1");
    assert_eq!(pending.event_id.as_deref(), Some("presence-1"));
    assert_eq!(
        pending.content_type.as_deref(),
        Some("application/pidf+xml")
    );

    let node = wait_authorization_required(&peers.server).await;
    node.authorize(Authorization::Active).await.unwrap();
    let active = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(active.payload.as_ref(), b"authorized-1");
    assert_eq!(active.etag.as_deref(), Some("v1"));
    assert!(matches!(active.state.expires, Some(1 | 2)));

    assert!(peers
        .server
        .update_event(
            &peers.event,
            EventUpdate::payload("application/pidf+xml", "authorized-2").with_etag("v2"),
        )
        .await
        .unwrap());
    let updated = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(updated.payload.as_ref(), b"authorized-2");
    assert_eq!(updated.etag.as_deref(), Some("v2"));

    subscription.unsubscribe().await.unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Unsubscribe).await,
        (200, Some(0))
    );
    let terminated = wait_notify(&peers.client_events, SubState::Terminated).await;
    assert_eq!(terminated.state.reason, None);
    assert_eq!(wait_server_termination(&peers.server).await, None);
    assert_eq!(subscription.state(), SubState::Terminated);

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_event_returns_489() {
    let peers = peers(
        presence_package(),
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "unknown-package", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        489
    );
    let (reason, _, will_retry) = wait_client_termination(&peers.client_events).await;
    assert_eq!(reason, None);
    assert!(!will_retry);

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unacceptable_accept_returns_406() {
    let peers = peers(
        presence_package(),
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    let request = SubscribeRequest::new(target(peers.server_addr), "presence")
        .with_accept("text/plain")
        .with_expires(2)
        .with_local("sip:watcher@localhost.invalid");
    peers.client.subscribe(request).await.unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        406
    );

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_short_expires_returns_423() {
    let package = presence_package().with_expires(2, 3, 4);
    let mut client_config =
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid");
    client_config.auto_retry_min_expires = false;
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        client_config,
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 1))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        423
    );

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_extends_subscription_expiry() {
    let package = presence_package().with_expires(2, 4, 6);
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    let subscription = peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 4))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;
    let node = peers.server.subscribers(Some(&peers.event))[0].clone();

    sleep(Duration::from_millis(300)).await;
    subscription.refresh().await.unwrap();
    assert_eq!(wait_server_refresh(&peers.server).await, 4);
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Refresh)
            .await
            .0,
        200
    );
    assert!(node.expires_in() > Duration::from_millis(2500));

    subscription.close();
    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expiration_sends_terminated_timeout() {
    let package = presence_package().with_expires(1, 1, 1);
    let mut client_config =
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid");
    client_config.auto_refresh = false;
    client_config.auto_resubscribe = false;
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        client_config,
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 1))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;

    let terminated = wait_notify(&peers.client_events, SubState::Terminated).await;
    assert_eq!(terminated.state.reason, Some(TerminationReason::Timeout));
    assert_eq!(
        wait_server_termination(&peers.server).await,
        Some(TerminationReason::Timeout)
    );

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watcher_rejection_sends_terminated_rejected() {
    let peers = peers(
        presence_package(),
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Manual),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        202
    );
    let _ = wait_notify(&peers.client_events, SubState::Pending).await;
    let node = wait_authorization_required(&peers.server).await;
    node.authorize(Authorization::rejected()).await.unwrap();

    let terminated = wait_notify(&peers.client_events, SubState::Terminated).await;
    assert_eq!(terminated.state.reason, Some(TerminationReason::Rejected));
    assert_eq!(
        wait_server_termination(&peers.server).await,
        Some(TerminationReason::Rejected)
    );

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_flushes_active_subscribers_with_deactivated() {
    let mut client_config =
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid");
    client_config.auto_resubscribe = false;
    let peers = peers(
        presence_package(),
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        client_config,
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;

    assert_eq!(peers.server.shutdown(None).await.unwrap(), 1);
    let terminated = wait_notify(&peers.client_events, SubState::Terminated).await;
    assert_eq!(
        terminated.state.reason,
        Some(TerminationReason::Deactivated)
    );
    assert_eq!(
        wait_server_termination(&peers.server).await,
        Some(TerminationReason::Deactivated)
    );

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn min_expires_response_is_retried_automatically() {
    let package = presence_package().with_expires(2, 3, 4);
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 1))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial).await,
        (423, None)
    );
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Resubscribe)
            .await
            .0,
        200
    );
    let active = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(active.payload.as_ref(), b"authorized-1");

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_refresh_extends_expiry_and_receives_current_state() {
    let package = presence_package().with_expires(1, 2, 4);
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    let subscription = peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;

    assert_eq!(wait_server_refresh(&peers.server).await, 2);
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Refresh)
            .await
            .0,
        200
    );
    let refreshed = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(refreshed.payload.as_ref(), b"authorized-1");
    assert!(subscription.expires_in().unwrap() > Duration::from_millis(500));

    subscription.close();
    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn throttled_nonreliable_updates_are_collapsed() {
    let package = presence_package().with_throttle(Duration::from_millis(300), Duration::ZERO);
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    let subscription = peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;

    peers
        .server
        .update_event(
            &peers.event,
            EventUpdate::payload("application/pidf+xml", "intermediate"),
        )
        .await
        .unwrap();
    peers
        .server
        .update_event(
            &peers.event,
            EventUpdate::payload("application/pidf+xml", "latest"),
        )
        .await
        .unwrap();
    let updated = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(updated.payload.as_ref(), b"latest");

    subscription.close();
    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reliable_updates_are_not_collapsed() {
    let package = presence_package()
        .reliable(true)
        .with_throttle(Duration::from_millis(200), Duration::ZERO);
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    let subscription = peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;

    peers
        .server
        .update_event(
            &peers.event,
            EventUpdate::payload("application/pidf+xml", "revision-2"),
        )
        .await
        .unwrap();
    peers
        .server
        .update_event(
            &peers.event,
            EventUpdate::payload("application/pidf+xml", "revision-3"),
        )
        .await
        .unwrap();
    let first = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(first.payload.as_ref(), b"revision-2");
    let second = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(second.payload.as_ref(), b"revision-3");

    subscription.close();
    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deactivated_subscription_is_resubscribed_on_a_new_dialog() {
    let peers = peers(
        presence_package(),
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;
    let node = peers.server.subscribers(Some(&peers.event))[0].clone();
    node.authorize(Authorization::Terminated {
        reason: Some(TerminationReason::Deactivated),
        retry_after: None,
    })
    .await
    .unwrap();

    let terminated = wait_notify(&peers.client_events, SubState::Terminated).await;
    assert_eq!(
        terminated.state.reason,
        Some(TerminationReason::Deactivated)
    );
    let (_, _, will_retry) = wait_client_termination(&peers.client_events).await;
    assert!(will_retry);
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Resubscribe)
            .await
            .0,
        200
    );
    let active = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(active.payload.as_ref(), b"authorized-1");
    assert_eq!(peers.server.active_count(Some(&peers.event)), 1);

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_long_expires_is_clamped_to_event_maximum() {
    let package = presence_package().with_expires(1, 2, 4);
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 60))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial).await,
        (200, Some(4))
    );

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_q_values_select_the_preferred_payload_view() {
    let package = presence_package().with_accept("application/x-test+xml");
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    let request = SubscribeRequest::new(target(peers.server_addr), "presence")
        .with_accept("application/pidf+xml;q=0.1")
        .with_accept("application/x-test+xml;q=0.9")
        .with_expires(2)
        .with_local("sip:watcher@localhost.invalid");
    let subscription = peers.client.subscribe(request).await.unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let active = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(
        active.content_type.as_deref(),
        Some("application/x-test+xml")
    );
    assert!(active.payload.is_empty());

    peers
        .server
        .update_event(
            &peers.event,
            EventUpdate::payload("application/x-test+xml", "xml-state"),
        )
        .await
        .unwrap();
    let updated = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(
        updated.content_type.as_deref(),
        Some("application/x-test+xml")
    );
    assert_eq!(updated.payload.as_ref(), b"xml-state");

    subscription.close();
    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reliable_subscription_starts_at_current_revision_not_event_history() {
    let peers = peers(
        presence_package().reliable(true),
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;
    peers
        .server
        .update_event(
            &peers.event,
            EventUpdate::payload("application/pidf+xml", "old-state"),
        )
        .await
        .unwrap();
    peers
        .server
        .update_event(
            &peers.event,
            EventUpdate::payload("application/pidf+xml", "current-state"),
        )
        .await
        .unwrap();

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let active = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(active.payload.as_ref(), b"current-state");
    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn synchronously_rejected_watcher_receives_403_without_a_dialog() {
    let peers = peers(
        presence_package(),
        NeaServerConfig::fast_test().with_authorizer(|_| Some(Authorization::rejected())),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial).await,
        (403, None)
    );
    let (reason, _, will_retry) = wait_client_termination(&peers.client_events).await;
    assert_eq!(reason, None);
    assert!(!will_retry);
    assert_eq!(peers.server.active_count(Some(&peers.event)), 0);

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probation_termination_carries_retry_after_and_schedules_resubscribe() {
    let peers = peers(
        presence_package(),
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;

    peers.server.shutdown(Some(5)).await.unwrap();
    let terminated = wait_notify(&peers.client_events, SubState::Terminated).await;
    assert_eq!(terminated.state.reason, Some(TerminationReason::Probation));
    assert_eq!(terminated.state.retry_after, Some(5));
    let (reason, retry_after, will_retry) = wait_client_termination(&peers.client_events).await;
    assert_eq!(reason, Some(TerminationReason::Probation));
    assert_eq!(retry_after, Some(5));
    assert!(will_retry);

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_an_event_terminates_its_subscribers_with_deactivated() {
    let mut client_config =
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid");
    client_config.auto_resubscribe = false;
    let peers = peers(
        presence_package(),
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        client_config,
    )
    .await;

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;

    let removed = peers.server.remove_event("presence").await.unwrap();
    assert!(removed.is_some());
    assert!(peers.server.get_event("presence").is_none());
    let terminated = wait_notify(&peers.client_events, SubState::Terminated).await;
    assert_eq!(
        terminated.state.reason,
        Some(TerminationReason::Deactivated)
    );

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reliable_queues_are_pruned_independently_for_multiple_payload_views() {
    let package = presence_package()
        .reliable(true)
        .with_accept("application/x-test+xml")
        .with_throttle(Duration::from_millis(300), Duration::ZERO);
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;
    let (second_agent, _) = udp_agent().await;
    let second_client = Arc::new(
        NeaClient::new(
            second_agent,
            NeaClientConfig::fast_test().with_local_uri("sip:watcher2@localhost.invalid"),
        )
        .unwrap(),
    );
    let second_events = ClientEvents::start(second_client.clone());

    peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    let second_request = SubscribeRequest::new(target(peers.server_addr), "presence")
        .with_accept("application/x-test+xml")
        .with_expires(2)
        .with_local("sip:watcher2@localhost.invalid");
    second_client.subscribe(second_request).await.unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    assert_eq!(
        wait_subscribe_response(&second_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;
    let _ = wait_notify(&second_events, SubState::Active).await;

    for (content_type, payload) in [
        ("application/x-test+xml", "xml-revision-2"),
        ("application/pidf+xml", "pidf-revision-2"),
        ("application/x-test+xml", "xml-revision-3"),
        ("application/pidf+xml", "pidf-revision-3"),
    ] {
        peers
            .server
            .update_event(&peers.event, EventUpdate::payload(content_type, payload))
            .await
            .unwrap();
    }

    let first_xml = wait_notify(&second_events, SubState::Active).await;
    assert_eq!(first_xml.payload.as_ref(), b"xml-revision-2");
    let second_xml = wait_notify(&second_events, SubState::Active).await;
    assert_eq!(second_xml.payload.as_ref(), b"xml-revision-3");
    let first_pidf = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(first_pidf.payload.as_ref(), b"pidf-revision-2");
    let second_pidf = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(second_pidf.payload.as_ref(), b"pidf-revision-3");

    second_events.close();
    second_client.close().await;
    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_second_subscription_reports_nonzero_expiry_and_refreshes_early() {
    let package = presence_package().with_expires(1, 1, 4);
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    let subscription = peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 1))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let active = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(active.state.expires, Some(1));
    assert_eq!(wait_server_refresh(&peers.server).await, 1);
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Refresh)
            .await
            .0,
        200
    );

    subscription.close();
    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_refresh_target_lookup_does_not_disable_auto_renewal() {
    let package = presence_package().with_expires(2, 2, 6);
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;

    let subscription = peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 2))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;

    // IPv6 loopback is unresolvable for this IPv4-only UDP client. The first
    // automatic refresh therefore fails before a transaction reaches the wire.
    let unreachable = Contact::parse_list(b"<sip:resource@[::1]:1;transport=udp>")
        .unwrap()
        .remove(0);
    subscription.leg().set_remote_target(&unreachable);
    peers
        .client_events
        .wait_for("refresh resolution error", |event| {
            matches!(event, SubscriberEvent::Error { .. })
        })
        .await;

    let restored = Contact::parse_list(format!("<{}>", target(peers.server_addr)).as_bytes())
        .unwrap()
        .remove(0);
    subscription.leg().set_remote_target(&restored);

    assert_eq!(wait_server_refresh(&peers.server).await, 2);
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Refresh)
            .await
            .0,
        200
    );

    subscription.close();
    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscription_expires_locally_when_notifier_vanishes() {
    let package = presence_package().with_expires(1, 1, 1);
    let mut client_config =
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid");
    client_config.auto_refresh = false;
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        client_config,
    )
    .await;

    let subscription = peers
        .client
        .subscribe(subscribe_request(peers.server_addr, "presence", 1))
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let _ = wait_notify(&peers.client_events, SubState::Active).await;
    peers.server.close().await;

    let (reason, _, will_retry) = wait_client_termination(&peers.client_events).await;
    assert_eq!(reason, Some(TerminationReason::Timeout));
    assert!(!will_retry);
    assert_eq!(subscription.state(), SubState::Terminated);

    peers.client_events.close();
    peers.client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_idle_endpoints_releases_their_transports() {
    let (server_agent, server_addr) = udp_agent().await;
    let server = NeaServer::new(server_agent, NeaServerConfig::fast_test()).unwrap();
    let (client_agent, client_addr) = udp_agent().await;
    let client = NeaClient::new(client_agent, NeaClientConfig::fast_test()).unwrap();
    drop(server);
    drop(client);

    for addr in [server_addr, client_addr] {
        timeout(Duration::from_secs(2), async {
            loop {
                if std::net::UdpSocket::bind(addr).is_ok() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("transport {addr} remained bound after endpoint drop"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reliable_revisions_survive_a_fallback_view_switch() {
    let package = presence_package()
        .reliable(true)
        .with_throttle(Duration::from_millis(300), Duration::ZERO);
    let peers = peers(
        package,
        NeaServerConfig::fast_test().with_authorization_policy(AuthorizationPolicy::Automatic),
        NeaClientConfig::fast_test().with_local_uri("sip:watcher@localhost.invalid"),
    )
    .await;
    assert!(peers
        .server
        .update_event(
            &peers.event,
            EventUpdate::pending_payload("application/x-test+xml", "pending-initial"),
        )
        .await
        .unwrap());

    peers
        .client
        .subscribe(
            SubscribeRequest::new(target(peers.server_addr), "presence")
                .with_accept("application/x-test+xml")
                .with_expires(2)
                .with_local("sip:watcher@localhost.invalid"),
        )
        .await
        .unwrap();
    assert_eq!(
        wait_subscribe_response(&peers.client_events, SubscribeKind::Initial)
            .await
            .0,
        200
    );
    let initial = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(initial.payload.as_ref(), b"pending-initial");

    for payload in ["authorized-revision-1", "authorized-revision-2"] {
        peers
            .server
            .update_event(
                &peers.event,
                EventUpdate::payload("application/x-test+xml", payload),
            )
            .await
            .unwrap();
    }

    let first = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(first.payload.as_ref(), b"authorized-revision-1");
    let second = wait_notify(&peers.client_events, SubState::Active).await;
    assert_eq!(second.payload.as_ref(), b"authorized-revision-2");

    peers.client_events.close();
    peers.client.close().await;
    peers.server.close().await;
}
