//! Asynchronous UDP transport with STUN demuxing.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, Weak};

use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::config::TportConfig;
use crate::error::{Result, TportError};
use crate::types::{StatsInner, TransportStats};

/// One UDP datagram with its endpoint addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpDatagram {
    /// Datagram payload bytes.
    pub data: Bytes,
    /// Local socket address that received the packet.
    pub local_addr: SocketAddr,
    /// Source socket address for received packets.
    pub remote_addr: SocketAddr,
}

/// UDP receive event after STUN classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UdpEvent {
    /// A datagram that should undergo SIP/HTTP message framing.
    Datagram(UdpDatagram),
    /// A datagram classified as STUN and excluded from SIP/HTTP framing.
    Stun(UdpDatagram),
}

impl UdpEvent {
    /// Consumes the event and returns the datagram payload wrapper.
    #[must_use]
    pub fn into_datagram(self) -> UdpDatagram {
        match self {
            Self::Datagram(datagram) | Self::Stun(datagram) => datagram,
        }
    }

    /// Returns true when this event is STUN.
    #[must_use]
    pub fn is_stun(&self) -> bool {
        matches!(self, Self::Stun(_))
    }
}

struct UdpTransportInner {
    /// The shared socket. Shutdown vacates the slot so the port is released
    /// even while transport clones survive; `send_to` clones the `Arc` out
    /// under a plain mutex because the critical section never awaits.
    socket: std::sync::Mutex<Option<Arc<UdpSocket>>>,
    local_addr: SocketAddr,
    config: TportConfig,
    event_rx: Mutex<mpsc::Receiver<UdpEvent>>,
    stun_tx: RwLock<Option<mpsc::Sender<UdpDatagram>>>,
    stats: Arc<StatsInner>,
    closed: AtomicBool,
    read_task: Mutex<Option<JoinHandle<()>>>,
}

/// Async UDP transport.
///
/// A single socket is both a server endpoint and an unconnected client
/// socket. Received datagrams are emitted on an internal bounded channel. If
/// [`TportConfig::stun_demux`] is enabled, packets passing
/// [`sofia_stun::is_stun_message`] are either sent to a user-provided STUN
/// channel (see [`UdpTransport::set_stun_channel`]) or emitted as
/// [`UdpEvent::Stun`]; they are never delivered as SIP/HTTP datagrams.
#[derive(Clone)]
pub struct UdpTransport {
    inner: Arc<UdpTransportInner>,
}

impl std::fmt::Debug for UdpTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UdpTransport")
            .field("local_addr", &self.inner.local_addr)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl UdpTransport {
    /// Binds a UDP socket and starts its receive task.
    pub async fn bind(local_addr: SocketAddr, config: TportConfig) -> Result<Self> {
        let socket = Arc::new(UdpSocket::bind(local_addr).await?);
        let local_addr = socket.local_addr()?;
        // The receive task owns the only sender. Aborting it during shutdown
        // drops the sender, which closes the channel and terminates pending
        // `recv()` calls with `None`.
        let (event_tx, event_rx) = mpsc::channel(config.channel_capacity.max(1));
        let inner = Arc::new(UdpTransportInner {
            socket: std::sync::Mutex::new(Some(socket)),
            local_addr,
            config,
            event_rx: Mutex::new(event_rx),
            stun_tx: RwLock::new(None),
            stats: Arc::new(StatsInner::default()),
            closed: AtomicBool::new(false),
            read_task: Mutex::new(None),
        });
        let task = spawn_udp_read_loop(&inner, event_tx);
        *inner.read_task.lock().await = Some(task);
        Ok(Self { inner })
    }

    /// Returns the local socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Returns a snapshot of transport statistics.
    #[must_use]
    pub fn stats(&self) -> TransportStats {
        self.inner.stats.snapshot()
    }

    /// Installs or replaces the channel receiving demultiplexed STUN packets.
    ///
    /// A bounded channel that is full does not stall the UDP receive loop;
    /// such packets fall back to [`UdpEvent::Stun`] on the transport event
    /// stream and are logged.
    pub fn set_stun_channel(&self, sender: mpsc::Sender<UdpDatagram>) {
        *self
            .inner
            .stun_tx
            .write()
            .expect("STUN sender lock poisoned") = Some(sender);
    }

    /// Removes the external STUN channel.
    pub fn clear_stun_channel(&self) {
        *self
            .inner
            .stun_tx
            .write()
            .expect("STUN sender lock poisoned") = None;
    }

    /// Sends one datagram to `target`.
    pub async fn send_to(&self, target: SocketAddr, bytes: impl AsRef<[u8]>) -> Result<()> {
        if self.inner.closed.load(Ordering::SeqCst) {
            self.inner.stats.record_send_error();
            return Err(TportError::Closed);
        }
        let bytes = bytes.as_ref();
        if bytes.len() > self.inner.config.mtu {
            self.inner.stats.record_send_error();
            return Err(TportError::MessageTooLarge {
                size: bytes.len(),
                max: self.inner.config.mtu,
            });
        }
        let socket = self
            .inner
            .socket
            .lock()
            .expect("UDP socket lock poisoned")
            .clone()
            .ok_or(TportError::Closed)?;
        match socket.send_to(bytes, target).await {
            Ok(sent) if sent == bytes.len() => {
                self.inner.stats.record_sent_message(bytes.len());
                trace!(%target, bytes = sent, "sent UDP datagram");
                Ok(())
            }
            Ok(sent) => {
                self.inner.stats.record_send_error();
                Err(TportError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    format!("short UDP send: {sent} of {} bytes", bytes.len()),
                )))
            }
            Err(error) => {
                self.inner.stats.record_send_error();
                Err(error.into())
            }
        }
    }

    /// Receives the next classified UDP event.
    pub async fn recv_event(&self) -> Option<UdpEvent> {
        self.inner.event_rx.lock().await.recv().await
    }

    /// Receives the next non-STUN datagram.
    ///
    /// STUN events without an external STUN channel are skipped by this
    /// convenience method; use [`UdpTransport::recv_event`] to observe them.
    pub async fn recv(&self) -> Option<UdpDatagram> {
        loop {
            match self.recv_event().await? {
                UdpEvent::Datagram(datagram) => return Some(datagram),
                UdpEvent::Stun(datagram) => {
                    trace!(remote = %datagram.remote_addr, "skipping demultiplexed STUN datagram");
                }
            }
        }
    }

    /// Gracefully stops the receive task and closes the transport. The
    /// socket is released before this call returns.
    pub async fn shutdown(&self) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let task = self.inner.read_task.lock().await.take();
        if let Some(task) = task {
            task.abort();
            // Awaiting the aborted task makes teardown deterministic: the
            // task's socket reference is gone before shutdown returns.
            let _ = task.await;
        }
        // Vacating the slot drops the last socket reference: the port is
        // released even while transport clones outlive shutdown.
        self.inner
            .socket
            .lock()
            .expect("UDP socket lock poisoned")
            .take();
        debug!(local = %self.inner.local_addr, "UDP transport shut down");
    }

    /// Returns true after [`UdpTransport::shutdown`] has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }
}

impl Drop for UdpTransportInner {
    fn drop(&mut self) {
        // The receive task holds only a weak reference to this struct, so the
        // last transport clone dropping reaches here: cancel the receive task
        // instead of leaking a bound socket nobody can shut down.
        if let Some(task) = self.read_task.get_mut().as_ref() {
            task.abort();
        }
    }
}

fn spawn_udp_read_loop(
    inner: &Arc<UdpTransportInner>,
    event_tx: mpsc::Sender<UdpEvent>,
) -> JoinHandle<()> {
    let weak: Weak<UdpTransportInner> = Arc::downgrade(inner);
    let socket = inner
        .socket
        .lock()
        .expect("UDP socket lock poisoned")
        .clone()
        .expect("read task spawned before the socket slot is vacated");
    tokio::spawn(async move {
        let mut buffer = vec![0_u8; 65_535];
        loop {
            // The socket is awaited without holding a strong `inner`
            // reference; otherwise the task itself would keep the transport
            // (and its port) alive forever.
            let received = socket.recv_from(&mut buffer).await;
            let Some(inner) = weak.upgrade() else {
                break;
            };
            if inner.closed.load(Ordering::SeqCst) {
                break;
            }
            match received {
                Ok((read, remote_addr)) => {
                    if read <= 1 {
                        trace!(%remote_addr, bytes = read, "discarding UDP runt datagram");
                        continue;
                    }
                    let data = Bytes::copy_from_slice(&buffer[..read]);
                    let datagram = UdpDatagram {
                        data,
                        local_addr: inner.local_addr,
                        remote_addr,
                    };
                    let is_stun =
                        inner.config.stun_demux && sofia_stun::is_stun_message(&datagram.data);
                    inner.stats.record_recv_bytes(read);

                    if is_stun {
                        let external = inner
                            .stun_tx
                            .read()
                            .expect("STUN sender lock poisoned")
                            .clone();
                        if let Some(sender) = external {
                            match sender.try_send(datagram.clone()) {
                                Ok(()) => {
                                    trace!(%remote_addr, bytes = read, "routed STUN datagram to handler channel");
                                    continue;
                                }
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    warn!(%remote_addr, "STUN handler channel is full; using transport event stream");
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    warn!(%remote_addr, "STUN handler channel is closed; using transport event stream");
                                }
                            }
                        }
                    } else {
                        inner.stats.record_recv_message();
                    }

                    let event = if is_stun {
                        UdpEvent::Stun(datagram)
                    } else {
                        UdpEvent::Datagram(datagram)
                    };
                    if event_tx.send(event).await.is_err() {
                        break;
                    }
                }
                Err(error) => {
                    if !inner.closed.load(Ordering::SeqCst) {
                        inner.stats.record_recv_error();
                        warn!(%error, "UDP receive failed");
                    }
                    break;
                }
            }
        }
    })
}
