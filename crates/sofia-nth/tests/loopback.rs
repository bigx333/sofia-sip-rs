//! Loopback integration tests ported from upstream `test_nth.c` scenarios.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sofia_http::{Connection, Host, HttpHeader, HttpMethod, Location, TransferEncoding};
use sofia_msg::BodyFraming;
use sofia_nth::{
    NthClient, NthClientConfig, NthEngine, NthError, NthRequest, NthResponse, NthServer,
    NthServerConfig, NthSite, Result,
};
use sofia_tport::SelfSignedTlsIdentity;
use sofia_url::Url;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};

fn loopback_config() -> NthServerConfig {
    NthServerConfig::default()
        .with_bind_address(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .with_request_timeout(Duration::from_secs(2))
}

fn client_config() -> NthClientConfig {
    NthClientConfig::default().with_request_timeout(Duration::from_secs(2))
}

fn text_response(status: u16, body: &'static str) -> Result<NthResponse> {
    NthResponse::text(status, body)
}

fn register_core_routes(server: &NthServer) -> Result<()> {
    server.route("/echo", |request: NthRequest| async move {
        let body = format!(
            "{}:{}",
            request.method.as_str(),
            String::from_utf8_lossy(request.body())
        );
        NthResponse::text(200, body)
    })?;
    server.route("/head", |_request: NthRequest| async move {
        text_response(200, "head-body")
    })?;
    server.route("/status/204", |_request: NthRequest| async move {
        NthResponse::with_body(204, "this body must not be emitted")
    })?;
    server.route("/chunked", |_request: NthRequest| async move {
        let mut response = NthResponse::with_body(200, "chunked-response")?;
        response
            .message
            .push_header(HttpHeader::TransferEncoding(TransferEncoding::new(vec![
                b"chunked".to_vec(),
            ])));
        Ok(response)
    })?;
    server.route("/close", |_request: NthRequest| async move {
        let mut response = NthResponse::text(200, "closing")?;
        response
            .message
            .push_header(HttpHeader::Connection(Connection::new(vec![
                b"close".to_vec()
            ])));
        Ok(response)
    })?;
    server.route("/slow", |_request: NthRequest| async move {
        tokio::time::sleep(Duration::from_millis(350)).await;
        text_response(200, "slow")
    })?;
    Ok(())
}

async fn start_core_server() -> Result<NthServer> {
    let server = NthServer::bind(loopback_config()).await?;
    register_core_routes(&server)?;
    Ok(server)
}

fn content_length(response: &NthResponse) -> Option<u32> {
    response.message.content_length().map(|length| length.0)
}

fn response_close(response: &NthResponse) -> bool {
    response
        .message
        .headers
        .iter()
        .filter_map(|header| match header {
            HttpHeader::Connection(connection) => Some(connection),
            _ => None,
        })
        .any(|connection| connection.contains_token(b"close"))
}

async fn read_raw_request_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let read = stream.read(&mut buffer).await.unwrap();
        assert_ne!(read, 0, "peer closed before completing the request head");
        request.extend_from_slice(&buffer[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            return request;
        }
        assert!(
            request.len() < 16 * 1024,
            "request head is unreasonably large"
        );
    }
}

async fn exercise_methods_bodies_and_chunking(client: &NthClient, base: &str) {
    let response = client.get(format!("{base}/echo")).await.unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"GET:");
    assert!(response.header(b"Date").is_some());
    assert!(response.header(b"Server").is_some());

    let response = client
        .post(format!("{base}/echo"))
        .unwrap()
        .body("post-body")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"POST:post-body");

    let response = client
        .put(format!("{base}/echo"))
        .unwrap()
        .body("put-body")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"PUT:put-body");

    let response = client.delete(format!("{base}/echo")).await.unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"DELETE:");

    let response = client.options(format!("{base}/echo")).await.unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"OPTIONS:");

    let response = client
        .patch(format!("{base}/echo"))
        .unwrap()
        .body("patch-body")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"PATCH:patch-body");

    let response = client.head(format!("{base}/head")).await.unwrap();
    assert_eq!(response.status(), Some(200));
    assert!(response.body().is_empty());
    assert_eq!(content_length(&response), Some(9));

    let response = client.get(format!("{base}/status/204")).await.unwrap();
    assert_eq!(response.status(), Some(204));
    assert!(response.body().is_empty());
    assert!(response.header(b"Content-Length").is_none());
    assert!(response.header(b"Transfer-Encoding").is_none());

    let response = client.get(format!("{base}/missing")).await.unwrap();
    assert_eq!(response.status(), Some(404));
    assert!(!response.body().is_empty());

    let response = client
        .post(format!("{base}/echo"))
        .unwrap()
        .chunked_body("chunked-request")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"POST:chunked-request");

    let response = client.get(format!("{base}/chunked")).await.unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"chunked-response");
    assert_eq!(response.message.framing, BodyFraming::Chunked);
}

#[tokio::test]
async fn tcp_methods_bodies_statuses_and_chunking() {
    let server = start_core_server().await.unwrap();
    let client = NthClient::new(client_config());
    let base = format!("http://{}", server.local_addr());

    exercise_methods_bodies_and_chunking(&client, &base).await;

    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn tls_methods_bodies_statuses_and_chunking() {
    let identity = SelfSignedTlsIdentity::loopback().unwrap();
    let (server_tls, client_tls) = identity.configs().unwrap();
    let mut server_config = loopback_config();
    server_config.tls_server_config = Some(server_tls);
    let server = NthServer::bind(server_config).await.unwrap();
    register_core_routes(&server).unwrap();

    let mut config = client_config();
    config.tls_client_config = Some(client_tls);
    let client = NthClient::new(config);
    let base = format!("https://localhost:{}", server.local_addr().port());

    exercise_methods_bodies_and_chunking(&client, &base).await;

    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn tls_connection_close_includes_close_notify() {
    let identity = SelfSignedTlsIdentity::loopback().unwrap();
    let (server_tls, client_tls) = identity.configs().unwrap();
    let mut server_config = loopback_config();
    server_config.tls_server_config = Some(server_tls);
    let server = NthServer::bind(server_config).await.unwrap();
    register_core_routes(&server).unwrap();

    let connector = tokio_rustls::TlsConnector::from(client_tls);
    let tcp = TcpStream::connect(server.local_addr()).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap()
        .to_owned();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    tls.write_all(b"GET /close HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tls.flush().await.unwrap();

    let mut response = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut response))
        .await
        .unwrap();
    assert!(read.is_ok(), "TLS close was truncated: {read:?}");
    assert!(response.starts_with(b"HTTP/1.1 200"));

    server.shutdown().await;
}

#[tokio::test]
async fn persistent_connection_is_reused_and_close_tears_it_down() {
    let server = NthServer::bind(loopback_config()).await.unwrap();
    let peers = Arc::new(Mutex::new(Vec::new()));
    let handler_peers = peers.clone();
    server
        .route("/", move |request: NthRequest| {
            let peers = handler_peers.clone();
            async move {
                peers.lock().unwrap().push(request.peer_addr);
                text_response(200, "ok")
            }
        })
        .unwrap();

    let engine = NthEngine::new(client_config());
    let client = engine.client();
    let url = format!("http://{}/", server.local_addr());
    for _ in 0..3 {
        let response = client.get(&url).await.unwrap();
        assert_eq!(response.status(), Some(200));
    }
    assert_eq!(engine.idle_connection_count().await, 1);
    {
        let peers = peers.lock().unwrap();
        assert_eq!(peers.len(), 3);
        assert!(peers.iter().all(|peer| *peer == peers[0]));
    }

    let response = client
        .request(HttpMethod::Get, &url)
        .unwrap()
        .connection_close(true)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(200));
    assert!(response_close(&response));
    assert_eq!(engine.idle_connection_count().await, 0);

    engine.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn idempotent_request_is_retried_when_idle_keepalive_connection_closed() {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let server_accepted = accepted.clone();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            server_accepted.fetch_add(1, Ordering::SeqCst);
            read_raw_request_head(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            // The first response intentionally omits Connection: close but
            // the peer still closes the idle connection, as servers may do.
        }
    });

    let client = NthClient::new(client_config());
    let url = format!("http://{address}/");
    assert_eq!(client.get(&url).await.unwrap().body().as_ref(), b"ok");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(client.get(&url).await.unwrap().body().as_ref(), b"ok");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    client.shutdown().await;
    server.await.unwrap();
}

#[tokio::test]
async fn server_close_header_tears_down_persistent_connection() {
    let server = start_core_server().await.unwrap();
    let engine = NthEngine::new(client_config());
    let client = engine.client();
    let url = format!("http://{}/close", server.local_addr());

    let response = client.get(url).await.unwrap();
    assert_eq!(response.status(), Some(200));
    assert!(response_close(&response));
    assert_eq!(engine.idle_connection_count().await, 0);

    engine.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn longest_prefix_nested_exact_virtual_host_and_redirect_routes() {
    let server = NthServer::bind(loopback_config()).await.unwrap();
    server
        .route("/api/", |_request: NthRequest| async move {
            text_response(200, "api")
        })
        .unwrap();
    server
        .route("/api/deep/", |_request: NthRequest| async move {
            text_response(200, "deep")
        })
        .unwrap();
    server
        .route("/exact", |_request: NthRequest| async move {
            text_response(200, "exact")
        })
        .unwrap();
    server
        .route("/slash/", |_request: NthRequest| async move {
            text_response(200, "slash")
        })
        .unwrap();
    server
        .add_site(
            NthSite::virtual_host("example.com", "/vhost", |_request: NthRequest| async move {
                text_response(200, "virtual")
            })
            .unwrap(),
        )
        .unwrap();

    let mut config = client_config();
    config.max_redirects = 1;
    let client = NthClient::new(config);
    let base = format!("http://{}", server.local_addr());

    let response = client.get(format!("{base}/api/deep/file")).await.unwrap();
    assert_eq!(response.body().as_ref(), b"deep");
    let response = client.get(format!("{base}/api/other")).await.unwrap();
    assert_eq!(response.body().as_ref(), b"api");
    let response = client.get(format!("{base}/exact")).await.unwrap();
    assert_eq!(response.body().as_ref(), b"exact");
    let response = client.get(format!("{base}/exact/child")).await.unwrap();
    assert_eq!(response.status(), Some(404));

    let response = client.get(format!("{base}/slash")).await.unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"slash");

    let response = client.get(format!("{base}/vhost")).await.unwrap();
    assert_eq!(response.status(), Some(404));
    let response = client
        .request(HttpMethod::Get, format!("{base}/vhost"))
        .unwrap()
        .header(HttpHeader::Host(Host::new(
            b"example.com".to_vec(),
            None::<Vec<u8>>,
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"virtual");

    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn method_restricted_route_returns_405_with_allow() {
    let server = NthServer::bind(loopback_config()).await.unwrap();
    server
        .add_site(
            NthSite::new("/methods", |_request: NthRequest| async move {
                text_response(200, "method-ok")
            })
            .unwrap()
            .methods([HttpMethod::Get]),
        )
        .unwrap();
    server
        .add_site(
            NthSite::new("/nested/", |_request: NthRequest| async move {
                text_response(200, "nested-prefix")
            })
            .unwrap()
            .methods([HttpMethod::Get]),
        )
        .unwrap();
    server
        .add_site(
            NthSite::new("/nested/leaf", |_request: NthRequest| async move {
                text_response(200, "nested-leaf")
            })
            .unwrap()
            .methods([HttpMethod::Post]),
        )
        .unwrap();
    let client = NthClient::new(client_config());
    let base = format!("http://{}", server.local_addr());

    let response = client.get(format!("{base}/methods")).await.unwrap();
    assert_eq!(response.status(), Some(200));
    let response = client
        .post(format!("{base}/methods"))
        .unwrap()
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(405));
    assert!(response.header(b"Allow").is_some());

    let response = client.delete(format!("{base}/nested/leaf")).await.unwrap();
    assert_eq!(response.status(), Some(405));
    let allow = response.header(b"Allow").unwrap().encode();
    let allow = String::from_utf8_lossy(&allow);
    assert!(allow.contains("POST"), "Allow header was {allow:?}");
    assert!(!allow.contains("GET"), "Allow header was {allow:?}");

    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn configured_header_values_cannot_split_wire_messages() {
    let server_config = loopback_config().with_server_header("nth/1.0\r\nInjected: yes");
    assert!(matches!(
        NthServer::bind(server_config).await,
        Err(NthError::InvalidHeaderValue(_))
    ));

    let client_config = client_config().with_user_agent("agent\r\nInjected: yes");
    let client = NthClient::new(client_config);
    assert!(matches!(
        client.get("http://127.0.0.1:9/").await,
        Err(NthError::InvalidHeaderValue(_))
    ));
    client.shutdown().await;
}

#[tokio::test]
async fn post_redirect_is_rewritten_to_get_without_entity_framing() {
    let server = NthServer::bind(loopback_config()).await.unwrap();
    server
        .route("/redirect", |_request: NthRequest| async {
            let mut response = NthResponse::new(303)?;
            response
                .message
                .push_header(HttpHeader::Location(Location::new(
                    Url::parse("/target").unwrap(),
                )));
            Ok(response)
        })
        .unwrap();
    server
        .route("/target", |request: NthRequest| async move {
            NthResponse::text(
                200,
                format!(
                    "{}:{}:{}",
                    request.method.as_str(),
                    request.body().len(),
                    request.header(b"Content-Length").is_some()
                        || request.header(b"Transfer-Encoding").is_some()
                ),
            )
        })
        .unwrap();

    let config = client_config().with_max_redirects(1);
    let client = NthClient::new(config);
    let url = format!("http://{}/redirect", server.local_addr());
    let response = client
        .post(&url)
        .unwrap()
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"GET:0:false");

    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn max_connections_per_host_limits_concurrent_transactions() {
    let server = NthServer::bind(loopback_config()).await.unwrap();
    let active = Arc::new(AtomicUsize::new(0));
    let maximum = Arc::new(AtomicUsize::new(0));
    let handler_active = active.clone();
    let handler_maximum = maximum.clone();
    server
        .route("/limited", move |_request: NthRequest| {
            let active = handler_active.clone();
            let maximum = handler_maximum.clone();
            async move {
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                maximum.fetch_max(current, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                text_response(200, "limited")
            }
        })
        .unwrap();

    let config = client_config().with_max_connections_per_host(1);
    let client = NthClient::new(config);
    let url = format!("http://{}/limited", server.local_addr());
    let (first, second, third) =
        tokio::join!(client.get(&url), client.get(&url), client.get(&url),);
    first.unwrap();
    second.unwrap();
    third.unwrap();
    assert_eq!(maximum.load(Ordering::SeqCst), 1);

    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn client_request_times_out_and_cancels_transaction() {
    let server = start_core_server().await.unwrap();
    let mut config = client_config();
    config.request_timeout = Duration::from_millis(50);
    let client = NthClient::new(config);

    let started = std::time::Instant::now();
    let error = client
        .get(format!("http://{}/slow", server.local_addr()))
        .await
        .unwrap_err();
    assert!(matches!(error, NthError::RequestTimeout(_)));
    assert!(started.elapsed() < Duration::from_millis(300));

    client.shutdown().await;
    server.shutdown().await;
}

#[tokio::test]
async fn graceful_shutdown_waits_for_running_handler() {
    let server = NthServer::bind(loopback_config()).await.unwrap();
    let started = Arc::new(Notify::new());
    let handler_started = started.clone();
    server
        .route("/hold", move |_request: NthRequest| {
            let started = handler_started.clone();
            async move {
                started.notify_one();
                tokio::time::sleep(Duration::from_millis(150)).await;
                text_response(200, "held")
            }
        })
        .unwrap();

    let client = NthClient::new(client_config());
    let url = format!("http://{}/hold", server.local_addr());
    let request = tokio::spawn(async move { client.get(url).await });
    started.notified().await;

    server.shutdown().await;
    let response = request.await.unwrap().unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"held");
    assert!(server.is_closed());
}

#[tokio::test]
async fn shutdown_does_not_start_pipelined_requests_after_current_handler() {
    let server = NthServer::bind(loopback_config()).await.unwrap();
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let handler_count = Arc::new(AtomicUsize::new(0));
    let handler_started = started.clone();
    let handler_release = release.clone();
    let counting = handler_count.clone();
    server
        .route("/hold", move |_request: NthRequest| {
            let started = handler_started.clone();
            let release = handler_release.clone();
            let counting = counting.clone();
            async move {
                counting.fetch_add(1, Ordering::SeqCst);
                started.notify_one();
                release.notified().await;
                text_response(200, "held")
            }
        })
        .unwrap();

    let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();
    stream
        .write_all(
            b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n\
              GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), started.notified())
        .await
        .unwrap();

    let shutting_down = tokio::spawn({
        let server = server.clone();
        async move { server.shutdown().await }
    });
    while !server.is_closed() {
        tokio::task::yield_now().await;
    }
    release.notify_waiters();

    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    shutting_down.await.unwrap();

    let response_count = response
        .windows(b"HTTP/1.1".len())
        .filter(|window| *window == b"HTTP/1.1")
        .count();
    assert_eq!(response_count, 1);
    assert_eq!(handler_count.load(Ordering::SeqCst), 1);
    assert!(response.ends_with(b"held"));
}

async fn raw_exchange(address: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

fn split_wire_response(response: &[u8]) -> (&[u8], &[u8]) {
    let separator = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response contains a header terminator");
    (&response[..separator], &response[separator + 4..])
}

#[tokio::test]
async fn head_and_no_content_responses_have_no_wire_body() {
    let server = start_core_server().await.unwrap();

    let head = raw_exchange(
        server.local_addr(),
        b"HEAD /head HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head_headers, head_body) = split_wire_response(&head);
    assert!(head_headers.starts_with(b"HTTP/1.1 200"));
    assert!(head_headers
        .windows(b"Content-Length: 9".len())
        .any(|window| window == b"Content-Length: 9"));
    assert!(head_body.is_empty());

    let no_content = raw_exchange(
        server.local_addr(),
        b"GET /status/204 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (_, no_content_body) = split_wire_response(&no_content);
    assert!(no_content.starts_with(b"HTTP/1.1 204"));
    assert!(no_content_body.is_empty());

    server.shutdown().await;
}

#[tokio::test]
async fn expect_continue_receives_interim_response_before_upload() {
    let server = start_core_server().await.unwrap();
    let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();
    stream
        .write_all(
            b"POST /echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 9\r\nExpect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();

    let interim = read_raw_request_head(&mut stream).await;
    assert!(interim.starts_with(b"HTTP/1.1 100 Continue\r\n\r\n"));

    stream.write_all(b"post-body").await.unwrap();
    stream.flush().await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(response.ends_with(b"POST:post-body"));

    server.shutdown().await;
}

#[tokio::test]
async fn http10_replies_do_not_use_chunked_encoding() {
    let server = start_core_server().await.unwrap();

    let response = raw_exchange(
        server.local_addr(),
        b"GET /chunked HTTP/1.0\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let (headers, body) = split_wire_response(&response);
    assert!(headers.starts_with(b"HTTP/1.1 200"));
    assert!(!headers
        .windows(b"Transfer-Encoding:".len())
        .any(|window| window.eq_ignore_ascii_case(b"Transfer-Encoding:")));
    assert!(headers
        .windows(b"Content-Length: 16".len())
        .any(|window| window.eq_ignore_ascii_case(b"Content-Length: 16")));
    assert_eq!(body, b"chunked-response");

    server.shutdown().await;
}

#[tokio::test]
async fn malformed_and_unsupported_requests_get_automatic_errors() {
    let server = NthServer::bind(loopback_config()).await.unwrap();
    server
        .route("/", |_request: NthRequest| async move {
            text_response(200, "ok")
        })
        .unwrap();

    let malformed = raw_exchange(server.local_addr(), b"kuik\r\n\r\n").await;
    assert!(malformed.starts_with(b"HTTP/1.1 400"));

    let unsupported = raw_exchange(
        server.local_addr(),
        b"GET / HTTP/10.10\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(unsupported.starts_with(b"HTTP/1.1 505"));

    server.shutdown().await;
}

#[tokio::test]
async fn plain_http_proxy_receives_absolute_form_and_forwards() {
    let origin = NthServer::bind(loopback_config()).await.unwrap();
    origin
        .route("/proxied", |_request: NthRequest| async move {
            text_response(200, "origin")
        })
        .unwrap();

    let proxy = NthServer::bind(loopback_config()).await.unwrap();
    let forward = NthClient::new(client_config());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let handler_seen = seen.clone();
    proxy
        .route("/", move |request: NthRequest| {
            let forward = forward.clone();
            let seen = handler_seen.clone();
            async move {
                let target = request.url.to_string();
                seen.lock().unwrap().push(target.clone());
                forward.get(target).await
            }
        })
        .unwrap();

    let proxy_url = Url::parse(&format!("http://{}", proxy.local_addr())).unwrap();
    let config = client_config().with_proxy(proxy_url);
    let client = NthClient::new(config);
    let origin_url = format!("http://{}/proxied", origin.local_addr());
    let response = client.get(&origin_url).await.unwrap();

    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"origin");
    assert_eq!(seen.lock().unwrap().as_slice(), &[origin_url]);

    client.shutdown().await;
    proxy.shutdown().await;
    origin.shutdown().await;
}

async fn start_connect_proxy() -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    oneshot::Receiver<String>,
) {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let (target_tx, target_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (mut client_stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut buffer = [0_u8; 1024];
        let authority = loop {
            let read = client_stream.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0, "CONNECT client closed before sending a head");
            head.extend_from_slice(&buffer[..read]);
            if let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
                let text = std::str::from_utf8(&head[..end]).unwrap();
                break text.split_whitespace().nth(1).unwrap().to_owned();
            }
        };
        target_tx.send(authority.clone()).unwrap();

        let connect_address = authority
            .strip_prefix("localhost:")
            .map(|port| format!("127.0.0.1:{port}"))
            .unwrap_or(authority);
        let mut origin_stream = TcpStream::connect(connect_address).await.unwrap();
        client_stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        client_stream.flush().await.unwrap();
        let _ = copy_bidirectional(&mut client_stream, &mut origin_stream).await;
    });
    (address, task, target_rx)
}

#[tokio::test]
async fn https_proxy_uses_connect_tunnel() {
    let identity = SelfSignedTlsIdentity::loopback().unwrap();
    let (server_tls, client_tls) = identity.configs().unwrap();
    let mut server_config = loopback_config();
    server_config.tls_server_config = Some(server_tls);
    let server = NthServer::bind(server_config).await.unwrap();
    register_core_routes(&server).unwrap();

    let (proxy_addr, proxy_task, target_rx) = start_connect_proxy().await;
    let proxy_url = Url::parse(&format!("http://{proxy_addr}")).unwrap();
    let mut config = client_config().with_proxy(proxy_url);
    config.tls_client_config = Some(client_tls);
    let client = NthClient::new(config);
    let url = format!("https://localhost:{}/echo", server.local_addr().port());

    let response = client.get(&url).await.unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"GET:");
    assert_eq!(
        target_rx.await.unwrap(),
        format!("localhost:{}", server.local_addr().port())
    );

    client.shutdown().await;
    proxy_task.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn server_enforces_configured_max_body_size() {
    let config = loopback_config().with_max_body_size(4);
    let server = NthServer::bind(config).await.unwrap();
    server
        .route("/echo", |request: NthRequest| async move {
            NthResponse::with_body(200, request.body().clone())
        })
        .unwrap();
    let client = NthClient::new(client_config());
    let url = format!("http://{}/echo", server.local_addr());

    let response = client
        .post(&url)
        .unwrap()
        .body("12345")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(413));

    let response = client
        .post(&url)
        .unwrap()
        .chunked_body("12345")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(413));

    let response = client
        .post(&url)
        .unwrap()
        .body("1234")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Some(200));
    assert_eq!(response.body().as_ref(), b"1234");

    client.shutdown().await;
    server.shutdown().await;
}
