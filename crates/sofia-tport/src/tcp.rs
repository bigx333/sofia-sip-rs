//! Asynchronous TCP transport with streaming SIP/HTTP framing.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::config::TportConfig;
use crate::error::{Result, TportError};
use crate::stream::{
    close_all_connections, register_stream_connection, spawn_connection_maintenance,
    write_stream_message, BoxRead, BoxWrite, Connections, StreamConnection, StreamReaderContext,
};
use crate::types::{StatsInner, TransportMessage, TransportStats};
use crate::TransportProtocol;

struct TcpTransportInner {
    local_addr: SocketAddr,
    config: TportConfig,
    connections: Connections,
    /// Sender template cloned per connection. Shutdown takes it so the event
    /// channel closes once every connection reader task has stopped, which
    /// terminates pending `recv()` calls with `None`.
    event_tx: Mutex<Option<mpsc::Sender<TransportMessage>>>,
    event_rx: Mutex<mpsc::Receiver<TransportMessage>>,
    stats: Arc<StatsInner>,
    closed: AtomicBool,
    accept_task: Mutex<Option<JoinHandle<()>>>,
    maintenance_task: Mutex<Option<JoinHandle<()>>>,
}

/// Async TCP transport.
///
/// Instances created with [`TcpTransport::bind`] own a listener and also
/// maintain a pool of accepted and outbound connections keyed by peer
/// [`SocketAddr`]. Instances created with [`TcpTransport::connect`] are
/// client-only transports. All byte streams are framed incrementally with
/// `sofia_msg::MessageParser`, preserving fragmented and pipelined SIP/HTTP
/// message behavior.
#[derive(Clone)]
pub struct TcpTransport {
    inner: Arc<TcpTransportInner>,
}

impl std::fmt::Debug for TcpTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TcpTransport")
            .field("local_addr", &self.inner.local_addr)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl TcpTransport {
    /// Binds a TCP listener and starts accepting connections.
    pub async fn bind(local_addr: SocketAddr, config: TportConfig) -> Result<Self> {
        let listener = TcpListener::bind(local_addr).await?;
        let local_addr = listener.local_addr()?;
        let inner = new_inner(local_addr, config);
        // The accept task owns the listener outright: aborting it during
        // shutdown or transport drop releases the port instead of leaking a
        // listener nobody can close.
        let accept_task = spawn_accept_loop(listener, &inner);
        *inner.accept_task.lock().await = Some(accept_task);
        start_maintenance(&inner).await;
        Ok(Self { inner })
    }

    /// Creates a client-only transport with one established connection.
    pub async fn connect(target: SocketAddr, config: TportConfig) -> Result<Self> {
        let stream = TcpStream::connect(target).await?;
        let local_addr = stream.local_addr()?;
        let inner = new_inner(local_addr, config);
        register_tcp_connection(&inner, stream, target).await?;
        start_maintenance(&inner).await;
        Ok(Self { inner })
    }

    /// Returns the listener or initial client socket's local address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Sends bytes to `target`, reusing an existing pooled connection when
    /// one is present or establishing a new outbound connection otherwise.
    pub async fn send_to(&self, target: SocketAddr, bytes: impl AsRef<[u8]>) -> Result<()> {
        if self.inner.closed.load(Ordering::SeqCst) {
            self.inner.stats.record_send_error();
            return Err(TportError::Closed);
        }
        let bytes = bytes.as_ref();

        let connection = self.get_or_connect(target).await?;
        match write_stream_message(&connection, bytes, &self.inner.stats).await {
            Ok(()) => {
                trace!(%target, bytes = bytes.len(), "sent TCP stream message");
                Ok(())
            }
            Err(error) => {
                self.inner.stats.record_send_error();
                close_connection(&self.inner, target, &connection).await;
                Err(error.into())
            }
        }
    }

    /// Receives the next complete SIP/HTTP message from any connection.
    pub async fn recv(&self) -> Option<TransportMessage> {
        self.inner.event_rx.lock().await.recv().await
    }

    /// Returns a snapshot of transport statistics.
    #[must_use]
    pub fn stats(&self) -> TransportStats {
        self.inner.stats.snapshot()
    }

    /// Number of currently pooled connections.
    pub async fn connection_count(&self) -> usize {
        self.inner.connections.lock().await.len()
    }

    /// Returns true if a connection is currently pooled for `target`.
    pub async fn has_connection(&self, target: SocketAddr) -> bool {
        self.inner.connections.lock().await.contains_key(&target)
    }

    /// Closes the listener and all pooled connections. The listening port is
    /// released before this call returns.
    pub async fn shutdown(&self) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        for task in [
            self.inner.accept_task.lock().await.take(),
            self.inner.maintenance_task.lock().await.take(),
        ]
        .into_iter()
        .flatten()
        {
            task.abort();
            // Awaiting the aborted accept task makes teardown deterministic:
            // its listener is dropped before shutdown returns.
            let _ = task.await;
        }
        self.inner.event_tx.lock().await.take();
        close_all_connections(&self.inner.connections).await;
        debug!(local = %self.inner.local_addr, "TCP transport shut down");
    }

    /// Returns true after shutdown.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    async fn get_or_connect(&self, target: SocketAddr) -> Result<Arc<StreamConnection>> {
        if let Some(connection) = self.inner.connections.lock().await.get(&target).cloned() {
            return Ok(connection);
        }

        let stream = TcpStream::connect(target).await?;
        let guard = self.inner.connections.lock().await;
        if let Some(connection) = guard.get(&target).cloned() {
            drop(guard);
            return Ok(connection);
        }
        drop(guard);
        register_tcp_connection(&self.inner, stream, target).await
    }
}

impl Drop for TcpTransportInner {
    fn drop(&mut self) {
        // The accept and maintenance tasks hold only weak references to this
        // struct, so the last transport clone dropping reaches here: cancel
        // the tasks instead of leaking a bound listener.
        if let Some(task) = self.accept_task.get_mut().as_ref() {
            task.abort();
        }
        if let Some(task) = self.maintenance_task.get_mut().as_ref() {
            task.abort();
        }
    }
}

fn new_inner(local_addr: SocketAddr, config: TportConfig) -> Arc<TcpTransportInner> {
    let (event_tx, event_rx) = mpsc::channel(config.channel_capacity.max(1));
    Arc::new(TcpTransportInner {
        local_addr,
        connections: Arc::new(Mutex::new(Default::default())),
        event_tx: Mutex::new(Some(event_tx)),
        event_rx: Mutex::new(event_rx),
        stats: Arc::new(StatsInner::default()),
        closed: AtomicBool::new(false),
        accept_task: Mutex::new(None),
        maintenance_task: Mutex::new(None),
        config,
    })
}

async fn start_maintenance(inner: &Arc<TcpTransportInner>) {
    if let Some(task) = spawn_connection_maintenance(
        &inner.connections,
        inner.config.clone(),
        inner.stats.clone(),
    ) {
        *inner.maintenance_task.lock().await = Some(task);
    }
}

async fn register_tcp_connection(
    inner: &Arc<TcpTransportInner>,
    stream: TcpStream,
    remote_addr: SocketAddr,
) -> Result<Arc<StreamConnection>> {
    if inner.closed.load(Ordering::SeqCst) {
        return Err(TportError::Closed);
    }
    stream.set_nodelay(true)?;
    let local_addr = stream.local_addr()?;
    let events = inner
        .event_tx
        .lock()
        .await
        .clone()
        .ok_or(TportError::Closed)?;
    let (reader, writer) = tokio::io::split(stream);
    let reader: BoxRead = Box::pin(reader);
    let writer: BoxWrite = Box::pin(writer);
    let context = StreamReaderContext::new(
        TransportProtocol::Tcp,
        local_addr,
        remote_addr,
        &inner.config,
        events,
        inner.stats.clone(),
        &inner.connections,
    );
    let connection = register_stream_connection(&inner.connections, context, reader, writer).await;
    // A shutdown that interleaved with registration must not leak the
    // connection: close it explicitly if the transport is now closed.
    if inner.closed.load(Ordering::SeqCst) {
        crate::stream::close_connection_entry(&inner.connections, remote_addr, &connection).await;
        return Err(TportError::Closed);
    }
    Ok(connection)
}

async fn close_connection(
    inner: &Arc<TcpTransportInner>,
    target: SocketAddr,
    connection: &Arc<StreamConnection>,
) {
    crate::stream::close_connection_entry(&inner.connections, target, connection).await;
}

fn spawn_accept_loop(listener: TcpListener, inner: &Arc<TcpTransportInner>) -> JoinHandle<()> {
    let weak: Weak<TcpTransportInner> = Arc::downgrade(inner);
    tokio::spawn(async move {
        loop {
            // `accept` is awaited without holding a strong `inner` reference;
            // otherwise the task itself would keep the transport alive.
            let accepted = listener.accept().await;
            let Some(inner) = weak.upgrade() else {
                break;
            };
            if inner.closed.load(Ordering::SeqCst) {
                break;
            }
            match accepted {
                Ok((stream, remote_addr)) => {
                    trace!(%remote_addr, "accepted TCP connection");
                    if let Err(error) = register_tcp_connection(&inner, stream, remote_addr).await {
                        warn!(%remote_addr, %error, "failed to initialize accepted TCP connection");
                    }
                }
                Err(error) => {
                    if !inner.closed.load(Ordering::SeqCst) {
                        warn!(%error, "TCP listener accept failed");
                    }
                    break;
                }
            }
        }
    })
}
