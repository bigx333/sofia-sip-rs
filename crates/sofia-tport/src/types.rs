//! Shared transport event and statistics types.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use sofia_msg::RawMessage;

use crate::TransportProtocol;

/// A complete message received by a stream or WebSocket transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportMessage {
    /// Protocol over which the message arrived.
    pub protocol: TransportProtocol,
    /// Local socket address of the receiving connection.
    pub local_addr: SocketAddr,
    /// Peer socket address of the receiving connection.
    pub remote_addr: SocketAddr,
    /// Parsed SIP/HTTP message.
    pub message: RawMessage,
}

/// Snapshot of transport statistics.
///
/// Field names follow upstream `tport_t::tp_stats`. In this implementation
/// `*_on_line` counts payload bytes read from or written to the socket before
/// message-level framing, so it is normally identical to `*_bytes` for TCP,
/// TLS, and UDP. WebSocket frame overhead is not included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportStats {
    /// Successfully sent messages or datagrams.
    pub sent_msgs: u64,
    /// Send operations that failed.
    pub sent_errors: u64,
    /// Application message bytes sent.
    pub sent_bytes: u64,
    /// Bytes written to the socket.
    pub sent_on_line: u64,
    /// Successfully received and framed messages.
    pub recv_msgs: u64,
    /// Receive or framing operations that failed.
    pub recv_errors: u64,
    /// Application message bytes received.
    pub recv_bytes: u64,
    /// Bytes read from the socket.
    pub recv_on_line: u64,
}

impl TransportStats {
    pub(crate) fn add(&mut self, other: &Self) {
        self.sent_msgs += other.sent_msgs;
        self.sent_errors += other.sent_errors;
        self.sent_bytes += other.sent_bytes;
        self.sent_on_line += other.sent_on_line;
        self.recv_msgs += other.recv_msgs;
        self.recv_errors += other.recv_errors;
        self.recv_bytes += other.recv_bytes;
        self.recv_on_line += other.recv_on_line;
    }
}

#[derive(Debug, Default)]
pub(crate) struct StatsInner {
    sent_msgs: AtomicU64,
    sent_errors: AtomicU64,
    sent_bytes: AtomicU64,
    sent_on_line: AtomicU64,
    recv_msgs: AtomicU64,
    recv_errors: AtomicU64,
    recv_bytes: AtomicU64,
    recv_on_line: AtomicU64,
}

impl StatsInner {
    pub(crate) fn record_sent_message(&self, bytes: usize) {
        self.sent_msgs.fetch_add(1, Ordering::Relaxed);
        self.record_sent_bytes(bytes);
    }

    pub(crate) fn record_sent_bytes(&self, bytes: usize) {
        let bytes = bytes as u64;
        self.sent_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.sent_on_line.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_send_error(&self) {
        self.sent_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_recv_message(&self) {
        self.recv_msgs.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_recv_bytes(&self, bytes: usize) {
        let bytes = bytes as u64;
        self.recv_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.recv_on_line.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn record_recv_error(&self) {
        self.recv_errors.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub(crate) fn snapshot(&self) -> TransportStats {
        TransportStats {
            sent_msgs: self.sent_msgs.load(Ordering::Relaxed),
            sent_errors: self.sent_errors.load(Ordering::Relaxed),
            sent_bytes: self.sent_bytes.load(Ordering::Relaxed),
            sent_on_line: self.sent_on_line.load(Ordering::Relaxed),
            recv_msgs: self.recv_msgs.load(Ordering::Relaxed),
            recv_errors: self.recv_errors.load(Ordering::Relaxed),
            recv_bytes: self.recv_bytes.load(Ordering::Relaxed),
            recv_on_line: self.recv_on_line.load(Ordering::Relaxed),
        }
    }
}
