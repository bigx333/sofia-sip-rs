//! Globally unique identifiers and pseudo-random number helpers.
//!
//! `SuGuid` preserves the upstream Sofia layout: a version-1 UUID/GUID
//! derived from time, a clock sequence, and a six-octet node identifier.
//! Random bytes are obtained from the operating system through `rand`'s
//! thread-local RNG rather than reproducing upstream's userspace fallback
//! generator.

use std::fmt;
use std::fs;
use std::sync::{Mutex, OnceLock};

use rand::{Rng, RngCore};

use crate::time::{su_ntp_hi, su_ntp_lo, su_ntp_now};

/// Length of the canonical Sofia GUID string, excluding the terminator
/// used by C.
pub const SU_GUID_STRLEN: usize = 8 + 1 + 4 + 1 + 4 + 1 + 4 + 1 + 12;

const CLOCK_SEQUENCE_MASK: u16 = 0x3fff;
const UUID_GRANULARITY: u64 = 10_000_000;
const UUID_EPOCH_OFFSET_100NS: u64 = 12_219_292_800 * UUID_GRANULARITY;

/// A 128-bit globally unique identifier compatible with upstream
/// `su_guid_t`.
///
/// The bytes are stored in network (big-endian) order.  Version, variant,
/// timestamp, clock sequence, and node accessors interpret that layout.
#[derive(Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct SuGuid {
    bytes: [u8; 16],
}

struct GuidState {
    timestamp: u64,
    clock_sequence: u16,
    node: [u8; 6],
    initialized: bool,
}

impl GuidState {
    const fn new() -> Self {
        Self {
            timestamp: 0,
            clock_sequence: 0,
            node: [0; 6],
            initialized: false,
        }
    }
}

static GUID_STATE: OnceLock<Mutex<GuidState>> = OnceLock::new();

fn guid_state() -> &'static Mutex<GuidState> {
    GUID_STATE.get_or_init(|| Mutex::new(GuidState::new()))
}

fn uuid_timestamp_from_ntp(ntp: u64) -> u64 {
    // Upstream derives the UUID timestamp from its rounded NTP fixed-point
    // clock before converting the fraction to 100 ns intervals.
    let hi = u64::from(su_ntp_hi(ntp)) * UUID_GRANULARITY;
    let lo = u64::from(su_ntp_lo(ntp)) * UUID_GRANULARITY;
    let timestamp = hi + (lo >> 32) + UUID_EPOCH_OFFSET_100NS;
    let timestamp = timestamp & 0x0fff_ffff_ffff_ffff;
    if timestamp == 0 {
        1
    } else {
        timestamp
    }
}

fn uuid_timestamp_now() -> u64 {
    uuid_timestamp_from_ntp(su_ntp_now())
}

fn guid_from_parts(timestamp: u64, sequence: u16, node: [u8; 6]) -> SuGuid {
    let mut bytes = [0_u8; 16];
    bytes[0..4].copy_from_slice(&(timestamp as u32).to_be_bytes());
    bytes[4..6].copy_from_slice(&((timestamp >> 32) as u16).to_be_bytes());
    bytes[6..8].copy_from_slice(&((((timestamp >> 48) as u16) & 0x0fff) | 0x1000).to_be_bytes());
    bytes[8] = ((sequence >> 8) as u8) | 0x80;
    bytes[9] = sequence as u8;
    bytes[10..16].copy_from_slice(&node);
    SuGuid { bytes }
}

fn random_node() -> [u8; 6] {
    let mut node = [0_u8; 6];
    rand::thread_rng().fill_bytes(&mut node);
    // As in upstream, set the multicast bit when no IEEE 802 address is
    // available.  This prevents accidental collision with a real MAC.
    node[0] |= 1;
    node
}

fn advance_clock_sequence(state: &mut GuidState, timestamp: u64) -> u16 {
    if !state.initialized {
        state.clock_sequence = su_randint(0, i32::from(CLOCK_SEQUENCE_MASK)) as u16;
        state.node = system_node_identifier().unwrap_or_else(random_node);
        state.initialized = true;
    } else if timestamp <= state.timestamp {
        state.clock_sequence = (state.clock_sequence + 1) & CLOCK_SEQUENCE_MASK;
    }
    state.timestamp = timestamp;
    state.clock_sequence
}

fn system_node_identifier() -> Option<[u8; 6]> {
    let entries = fs::read_dir("/sys/class/net").ok()?;
    for entry in entries.flatten() {
        if entry.file_name() == "lo" {
            continue;
        }
        // Match upstream's getifaddrs() filter: Ethernet, experimental
        // Ethernet, or IEEE 802 hardware (`ARPHRD_ETHER`, `ARPHRD_EETHER`,
        // and `ARPHRD_IEEE802` on Linux).
        let interface_type = fs::read_to_string(entry.path().join("type"))
            .ok()
            .and_then(|value| value.trim().parse::<u32>().ok());
        if !matches!(interface_type, Some(1 | 2 | 6)) {
            continue;
        }
        let Ok(address) = fs::read_to_string(entry.path().join("address")) else {
            continue;
        };
        let fields: Vec<u8> = address
            .trim()
            .split(':')
            .filter_map(|part| u8::from_str_radix(part, 16).ok())
            .collect();
        if fields.len() == 6 && fields.iter().any(|octet| *octet != 0) {
            return Some([
                fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
            ]);
        }
    }
    None
}

impl SuGuid {
    /// Generates a new time-based GUID.
    ///
    /// If the clock does not advance between two calls, the 14-bit clock
    /// sequence is incremented, matching the collision-avoidance behavior
    /// of upstream `su_guid_generate()`.
    pub fn generate() -> Self {
        let timestamp = uuid_timestamp_now();

        let state_mutex = guid_state();
        let mut state = state_mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let sequence = advance_clock_sequence(&mut state, timestamp);
        let node = state.node;
        drop(state);

        guid_from_parts(timestamp, sequence, node)
    }

    /// Creates a GUID directly from its 16 network-order bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self { bytes }
    }

    /// Returns the 16 network-order bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.bytes
    }

    /// Returns the UUID version field.
    pub const fn version(&self) -> u8 {
        self.bytes[6] >> 4
    }

    /// Returns the 60-bit timestamp encoded in the GUID.
    pub fn timestamp(&self) -> u64 {
        let low = u64::from(u32::from_be_bytes([
            self.bytes[0],
            self.bytes[1],
            self.bytes[2],
            self.bytes[3],
        ]));
        let mid = u64::from(u16::from_be_bytes([self.bytes[4], self.bytes[5]]));
        let high = u64::from(u16::from_be_bytes([self.bytes[6], self.bytes[7]]) & 0x0fff);
        (high << 48) | (mid << 32) | low
    }

    /// Returns the 14-bit clock sequence encoded in the GUID.
    pub fn clock_sequence(&self) -> u16 {
        (u16::from(self.bytes[8] & 0x3f) << 8) | u16::from(self.bytes[9])
    }

    /// Returns the six-octet node identifier encoded in the GUID.
    pub fn node(&self) -> [u8; 6] {
        let mut node = [0_u8; 6];
        node.copy_from_slice(&self.bytes[10..16]);
        node
    }

    /// Formats the GUID exactly like upstream `su_guid_sprintf()`.
    ///
    /// Sofia historically prints the clock-sequence bytes as
    /// `clock_seq_low` followed by `clock_seq_hi_and_reserved`.  That order
    /// differs from RFC 4122's canonical UUID text layout and is preserved
    /// here for wire/log compatibility with Sofia.  Use
    /// [`SuGuid::to_rfc4122_string`] when standard UUID text is required.
    pub fn to_sofia_string(&self) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.bytes[0],
            self.bytes[1],
            self.bytes[2],
            self.bytes[3],
            self.bytes[4],
            self.bytes[5],
            self.bytes[6],
            self.bytes[7],
            // Deliberate Sofia order: low byte first, then hi/variant byte.
            self.bytes[9],
            self.bytes[8],
            self.bytes[10],
            self.bytes[11],
            self.bytes[12],
            self.bytes[13],
            self.bytes[14],
            self.bytes[15],
        )
    }

    /// Formats the GUID using the RFC 4122 canonical byte order.
    pub fn to_rfc4122_string(&self) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.bytes[0],
            self.bytes[1],
            self.bytes[2],
            self.bytes[3],
            self.bytes[4],
            self.bytes[5],
            self.bytes[6],
            self.bytes[7],
            self.bytes[8],
            self.bytes[9],
            self.bytes[10],
            self.bytes[11],
            self.bytes[12],
            self.bytes[13],
            self.bytes[14],
            self.bytes[15],
        )
    }
}

impl fmt::Display for SuGuid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_sofia_string())
    }
}

impl fmt::Debug for SuGuid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SuGuid")
            .field("value", &self.to_sofia_string())
            .finish()
    }
}

/// Generates a new globally unique identifier.
pub fn su_guid_generate() -> SuGuid {
    SuGuid::generate()
}

/// Formats a GUID using Sofia's historical string representation.
pub fn su_guid_sprintf(guid: SuGuid) -> String {
    guid.to_sofia_string()
}

/// Returns up to `len` bytes of the process-wide node identifier used in
/// generated GUIDs.
pub fn su_node_identifier(len: usize) -> Vec<u8> {
    // Ensure the state has been initialized.
    let _ = SuGuid::generate();
    let state = guid_state()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    state.node[..len.min(6)].to_vec()
}

/// Generates a random 32-bit unsigned integer.
pub fn su_random() -> u32 {
    rand::thread_rng().next_u32()
}

/// Generates a random 64-bit unsigned integer.
pub fn su_random64() -> u64 {
    rand::thread_rng().next_u64()
}

/// Generates a random signed integer in the inclusive range `[lb, ub]`.
///
/// # Panics
///
/// Panics when `lb > ub`; upstream's wraparound behavior for an inverted
/// range is not a useful semantic to preserve in safe Rust.
pub fn su_randint(lb: i32, ub: i32) -> i32 {
    assert!(lb <= ub, "su_randint lower bound exceeds upper bound");
    if lb == ub {
        return lb;
    }
    rand::thread_rng().gen_range(lb..=ub)
}

/// Generates a random signed 64-bit integer in the inclusive range
/// `[lb, ub]`.
///
/// # Panics
///
/// Panics when `lb > ub`.
pub fn su_randint64(lb: i64, ub: i64) -> i64 {
    assert!(lb <= ub, "su_randint64 lower bound exceeds upper bound");
    if lb == ub {
        return lb;
    }
    rand::thread_rng().gen_range(lb..=ub)
}

/// Fills `buffer` with random bytes.
pub fn su_randmem(buffer: &mut [u8]) {
    rand::thread_rng().fill_bytes(buffer);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::su_ntp_hilo;

    #[test]
    fn timestamp_and_layout_match_upstream_torture_vector() {
        // Deterministic vector from upstream torture_su_time.c:test2():
        // Sofia time 268435455.098765 seconds since 1900.
        let seconds = 268_435_455_u64;
        let micros = 98_765_u64;
        let nanos = seconds * 1_000_000_000 + micros * 1_000;
        let hi = (nanos / 1_000_000_000) as u32;
        let lo = ((((nanos % 1_000_000_000) << 32) + 500_000_000) / 1_000_000_000) as u32;
        let ntp = su_ntp_hilo(hi, lo);

        let timestamp = uuid_timestamp_from_ntp(ntp);
        let expected = seconds * UUID_GRANULARITY
            + micros * (UUID_GRANULARITY / 1_000_000)
            + UUID_EPOCH_OFFSET_100NS;
        assert_eq!(timestamp, expected);
        assert_eq!(timestamp, 124_877_282_550_987_650);

        let sequence = 0x0123;
        let node = [1, 2, 3, 4, 5, 6];
        let guid = guid_from_parts(timestamp, sequence, node);
        assert_eq!(&guid.as_bytes()[0..4], &0x12f7_bb82_u32.to_be_bytes());
        assert_eq!(&guid.as_bytes()[4..6], &0xa73a_u16.to_be_bytes());
        assert_eq!(&guid.as_bytes()[6..8], &0x11bb_u16.to_be_bytes());
        assert_eq!(guid.clock_sequence(), sequence);
        assert_eq!(guid.as_bytes()[8] & 0xc0, 0x80);
        assert_eq!(guid.node(), node);
    }

    #[test]
    fn repeated_or_stale_timestamps_increment_clock_sequence_with_wraparound() {
        let mut state = GuidState {
            timestamp: 100,
            clock_sequence: CLOCK_SEQUENCE_MASK,
            node: [1, 2, 3, 4, 5, 6],
            initialized: true,
        };

        assert_eq!(advance_clock_sequence(&mut state, 100), 0);
        assert_eq!(advance_clock_sequence(&mut state, 99), 1);
        // An advancing timestamp reuses the sequence, exactly as upstream.
        assert_eq!(advance_clock_sequence(&mut state, 101), 1);
    }
}
