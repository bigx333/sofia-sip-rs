//! Shared byte-stream connection machinery for TCP and TLS.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use sofia_msg::{MessageParser, RawMessage, StartLine};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::config::{MessageFraming, TportConfig};
use crate::types::{StatsInner, TransportMessage};
use crate::TransportProtocol;

pub(crate) type BoxRead = Pin<Box<dyn AsyncRead + Send + 'static>>;
pub(crate) type BoxWrite = Pin<Box<dyn AsyncWrite + Send + 'static>>;
pub(crate) type ConnectionMap = HashMap<SocketAddr, Arc<StreamConnection>>;
pub(crate) type Connections = Arc<Mutex<ConnectionMap>>;

static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

/// Shared state for one accepted or outgoing stream connection.
pub(crate) struct StreamConnection {
    pub(crate) id: u64,
    pub(crate) writer: Arc<Mutex<BoxWrite>>,
    pub(crate) reader_task: Mutex<Option<JoinHandle<()>>>,
    pub(crate) last_activity: Arc<Mutex<Instant>>,
}

impl std::fmt::Debug for StreamConnection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamConnection")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Drop for StreamConnection {
    fn drop(&mut self) {
        // Dropping a pooled connection (transport shutdown, connection-map
        // teardown, or transport drop) must not detach the reader task with
        // the socket still open: abort it so the stream is closed promptly.
        if let Some(task) = self.reader_task.get_mut().as_ref() {
            task.abort();
        }
    }
}

#[derive(Clone)]
pub(crate) struct StreamReaderContext {
    pub(crate) protocol: TransportProtocol,
    pub(crate) local_addr: SocketAddr,
    pub(crate) remote_addr: SocketAddr,
    pub(crate) framing: MessageFraming,
    pub(crate) max_message_size: usize,
    pub(crate) respond_to_keepalive: bool,
    pub(crate) events: mpsc::Sender<TransportMessage>,
    pub(crate) stats: Arc<StatsInner>,
    pub(crate) connections: Weak<Mutex<ConnectionMap>>,
    pub(crate) connection_id: u64,
}

impl StreamReaderContext {
    pub(crate) fn new(
        protocol: TransportProtocol,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        config: &TportConfig,
        events: mpsc::Sender<TransportMessage>,
        stats: Arc<StatsInner>,
        connections: &Connections,
    ) -> Self {
        Self {
            protocol,
            local_addr,
            remote_addr,
            framing: config.framing,
            max_message_size: config.max_message_size,
            respond_to_keepalive: config.respond_to_keepalive,
            events,
            stats,
            connections: Arc::downgrade(connections),
            connection_id: NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed),
        }
    }
}

/// Registers a stream connection and starts its read task.
///
/// Insertion is atomic with the existing-connection check: if a concurrent
/// outbound connection to the same peer won the race, that connection is
/// returned instead and the redundant stream is dropped without spawning a
/// reader.
pub(crate) async fn register_stream_connection(
    connections: &Connections,
    context: StreamReaderContext,
    reader: BoxRead,
    writer: BoxWrite,
) -> Arc<StreamConnection> {
    let writer = Arc::new(Mutex::new(writer));
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let connection = Arc::new(StreamConnection {
        id: context.connection_id,
        writer: writer.clone(),
        reader_task: Mutex::new(None),
        last_activity: last_activity.clone(),
    });

    {
        let mut guard = connections.lock().await;
        if let Some(existing) = guard.get(&context.remote_addr) {
            return existing.clone();
        }
        guard.insert(context.remote_addr, connection.clone());
    }

    let task = tokio::spawn(stream_read_loop(reader, writer, last_activity, context));
    *connection.reader_task.lock().await = Some(task);
    connection
}

fn is_keepalive_whitespace(byte: u8) -> bool {
    matches!(byte, b'\r' | b'\n' | b' ' | b'\t')
}

/// Approximate wire size of a parsed message. Header values are stored
/// unfolded by the parser, so the exact consumed byte count is not
/// recoverable; the dominant attacker-controlled terms (body and header
/// content) are preserved, which is what a size guardrail needs.
fn approx_wire_size(message: &RawMessage) -> usize {
    let start_line = match &message.start_line {
        StartLine::Request {
            method,
            target,
            version,
        } => method.len() + target.len() + version.len() + 4,
        StartLine::Status {
            version, reason, ..
        } => version.len() + reason.len() + 9,
    };
    let headers: usize = message
        .headers
        .iter()
        .chain(message.trailers.iter())
        .map(|header| header.name.len() + header.value.len() + 4)
        .sum();
    start_line + headers + message.body.len() + 2
}

/// Emits messages one at a time, enforcing the configured maximum message
/// size on complete messages. Returns `false` when the connection must be
/// dropped: either the event receiver is gone or a complete message exceeded
/// the size limit (the parser's own limit only covers incomplete buffered
/// messages).
async fn emit_messages(messages: Vec<RawMessage>, context: &StreamReaderContext) -> bool {
    for message in messages {
        if approx_wire_size(&message) > context.max_message_size {
            context.stats.record_recv_error();
            warn!(
                protocol = %context.protocol,
                remote = %context.remote_addr,
                max = context.max_message_size,
                "dropping connection after oversized complete message"
            );
            return false;
        }
        context.stats.record_recv_message();
        let event = TransportMessage {
            protocol: context.protocol,
            local_addr: context.local_addr,
            remote_addr: context.remote_addr,
            message,
        };
        trace!(
            protocol = %context.protocol,
            remote = %context.remote_addr,
            "transport received complete message"
        );
        if context.events.send(event).await.is_err() {
            debug!(
                protocol = %context.protocol,
                remote = %context.remote_addr,
                "transport event receiver closed"
            );
            return false;
        }
    }
    true
}

async fn write_raw(
    writer: &Arc<Mutex<BoxWrite>>,
    bytes: &[u8],
    stats: &StatsInner,
) -> io::Result<()> {
    let mut writer = writer.lock().await;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    stats.record_sent_bytes(bytes.len());
    Ok(())
}

pub(crate) async fn write_stream_message(
    connection: &StreamConnection,
    bytes: &[u8],
    stats: &StatsInner,
) -> io::Result<()> {
    let mut writer = connection.writer.lock().await;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    drop(writer);
    *connection.last_activity.lock().await = Instant::now();
    stats.record_sent_message(bytes.len());
    Ok(())
}

async fn stream_read_loop(
    mut reader: BoxRead,
    writer: Arc<Mutex<BoxWrite>>,
    last_activity: Arc<Mutex<Instant>>,
    context: StreamReaderContext,
) {
    let mut parser =
        MessageParser::new(context.framing.protocol_mode()).with_max_size(context.max_message_size);
    let mut buffer = vec![0_u8; 16 * 1024];
    let mut whitespace_at_boundary = 0_usize;
    let mut at_message_boundary = true;
    let mut fatal_error = false;
    let mut clean_eof = false;

    loop {
        match tokio::io::AsyncReadExt::read(&mut reader, &mut buffer).await {
            Ok(0) => {
                trace!(
                    protocol = %context.protocol,
                    remote = %context.remote_addr,
                    "stream connection reached end of stream"
                );
                clean_eof = true;
                break;
            }
            Ok(read) => {
                *last_activity.lock().await = Instant::now();
                context.stats.record_recv_bytes(read);
                let chunk = &buffer[..read];
                let leading_whitespace = chunk
                    .iter()
                    .take_while(|&&byte| is_keepalive_whitespace(byte))
                    .count();

                if at_message_boundary && leading_whitespace > 0 {
                    whitespace_at_boundary += leading_whitespace;
                    if context.respond_to_keepalive && whitespace_at_boundary >= 4 {
                        whitespace_at_boundary = 0;
                        if let Err(error) = write_raw(&writer, b"\r\n", &context.stats).await {
                            debug!(
                                protocol = %context.protocol,
                                remote = %context.remote_addr,
                                %error,
                                "failed to send stream keepalive pong"
                            );
                            context.stats.record_send_error();
                            break;
                        }
                        trace!(
                            protocol = %context.protocol,
                            remote = %context.remote_addr,
                            "sent stream keepalive pong"
                        );
                    }
                }

                if leading_whitespace < read {
                    whitespace_at_boundary = 0;
                    at_message_boundary = false;
                }

                match parser.feed(chunk) {
                    Ok(messages) => {
                        let completed = !messages.is_empty();
                        if !emit_messages(messages, &context).await {
                            break;
                        }
                        if completed {
                            at_message_boundary = true;
                        }
                    }
                    Err(batch_error) => {
                        let (messages, error) = batch_error.into_parts();
                        if !emit_messages(messages, &context).await {
                            break;
                        }
                        context.stats.record_recv_error();
                        debug!(
                            protocol = %context.protocol,
                            remote = %context.remote_addr,
                            %error,
                            "stream message framing failed"
                        );
                        fatal_error = true;
                        break;
                    }
                }
            }
            Err(error) => {
                context.stats.record_recv_error();
                debug!(
                    protocol = %context.protocol,
                    remote = %context.remote_addr,
                    %error,
                    "stream read failed"
                );
                fatal_error = true;
                break;
            }
        }
    }

    // A peer that half-closes to terminate a close-delimited request can
    // still receive on its own read side, so that connection stays pooled
    // and writable for the reply. A close-delimited *response* means the
    // opposite: the peer finished the exchange and closed its side of the
    // connection entirely (HTTP `Connection: close` semantics), so keeping
    // it would route the next request into a dead socket. Requests and
    // responses are indistinguishable by close type alone, so the last
    // completed message decides.
    let mut reply_pending_at_eof = false;
    if !fatal_error {
        match parser.finish() {
            Ok(messages) => {
                reply_pending_at_eof = messages
                    .last()
                    .is_some_and(|message| message.start_line.is_request());
                let _ = emit_messages(messages, &context).await;
            }
            Err(batch_error) => {
                let (messages, error) = batch_error.into_parts();
                reply_pending_at_eof = messages
                    .last()
                    .is_some_and(|message| message.start_line.is_request());
                let _ = emit_messages(messages, &context).await;
                if !matches!(error, sofia_msg::MsgError::IncompleteMessage) {
                    context.stats.record_recv_error();
                    trace!(
                        protocol = %context.protocol,
                        remote = %context.remote_addr,
                        %error,
                        "stream ended with a framing error"
                    );
                }
            }
        }
    }

    if !(clean_eof && reply_pending_at_eof) {
        remove_stream_connection(
            &context.connections,
            context.remote_addr,
            context.connection_id,
        )
        .await;
    }
}

pub(crate) async fn remove_stream_connection(
    connections: &Weak<Mutex<ConnectionMap>>,
    remote_addr: SocketAddr,
    connection_id: u64,
) {
    let Some(connections) = connections.upgrade() else {
        return;
    };
    let mut guard = connections.lock().await;
    if guard
        .get(&remote_addr)
        .is_some_and(|connection| connection.id == connection_id)
    {
        guard.remove(&remote_addr);
    }
}

pub(crate) async fn close_connection_entry(
    connections: &Connections,
    remote_addr: SocketAddr,
    connection: &Arc<StreamConnection>,
) {
    {
        let mut guard = connections.lock().await;
        if guard
            .get(&remote_addr)
            .is_some_and(|existing| existing.id == connection.id)
        {
            guard.remove(&remote_addr);
        }
    }
    if let Some(task) = connection.reader_task.lock().await.as_ref() {
        task.abort();
    }
    let mut writer = connection.writer.lock().await;
    let _ = writer.shutdown().await;
}

pub(crate) async fn close_all_connections(connections: &Connections) {
    let entries = {
        let mut guard = connections.lock().await;
        std::mem::take(&mut *guard)
    };
    for (remote_addr, connection) in entries {
        if let Some(task) = connection.reader_task.lock().await.as_ref() {
            task.abort();
        }
        let mut writer = connection.writer.lock().await;
        if let Err(error) = writer.shutdown().await {
            trace!(%remote_addr, %error, "stream shutdown failed");
        }
    }
}

pub(crate) fn spawn_connection_maintenance(
    connections: &Connections,
    config: TportConfig,
    stats: Arc<StatsInner>,
) -> Option<JoinHandle<()>> {
    if config.idle_timeout.is_none() && config.keepalive_interval.is_none() {
        return None;
    }

    let connections_weak = Arc::downgrade(connections);
    let mut tick = Duration::from_secs(1);
    for duration in [config.idle_timeout, config.keepalive_interval]
        .into_iter()
        .flatten()
    {
        tick = tick.min((duration / 2).max(Duration::from_millis(10)));
    }

    Some(tokio::spawn(async move {
        loop {
            tokio::time::sleep(tick).await;
            let Some(connections) = connections_weak.upgrade() else {
                break;
            };
            let entries: Vec<(SocketAddr, Arc<StreamConnection>)> = connections
                .lock()
                .await
                .iter()
                .map(|(addr, connection)| (*addr, connection.clone()))
                .collect();

            for (remote_addr, connection) in entries {
                let now = Instant::now();
                let last_activity = *connection.last_activity.lock().await;

                if config
                    .idle_timeout
                    .is_some_and(|timeout| now.duration_since(last_activity) >= timeout)
                {
                    debug!(%remote_addr, "closing idle stream connection");
                    close_connection_entry(&connections, remote_addr, &connection).await;
                    continue;
                }

                if config
                    .keepalive_interval
                    .is_some_and(|interval| now.duration_since(last_activity) >= interval)
                {
                    match write_raw(&connection.writer, b"\r\n\r\n", &stats).await {
                        Ok(()) => {
                            *connection.last_activity.lock().await = Instant::now();
                            trace!(%remote_addr, "sent stream keepalive ping");
                        }
                        Err(error) => {
                            stats.record_send_error();
                            warn!(%remote_addr, %error, "stream keepalive ping failed");
                            close_connection_entry(&connections, remote_addr, &connection).await;
                        }
                    }
                }
            }
        }
    }))
}
