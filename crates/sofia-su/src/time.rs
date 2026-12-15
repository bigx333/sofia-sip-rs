//! Sofia and NTP timestamp primitives.
//!
//! Upstream Sofia uses two related representations:
//!
//! * `su_time_t`, a seconds/microseconds pair whose epoch is
//!   1900-01-01T00:00:00Z;
//! * `su_ntp_t`, the standard 64-bit NTP fixed-point timestamp with 32
//!   whole-second bits and 32 fractional-second bits.
//!
//! This module exposes both representations as typed values while keeping
//! small free functions with the familiar upstream names for portability.

use std::cmp::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::{Result, SuError};

/// Seconds between 1900-01-01 and 1970-01-01.
pub const SU_TIME_EPOCH: u64 = 2_208_988_800;

/// Maximum millisecond duration used by upstream `su_duration()`.
pub const SU_DURATION_MAX: i64 = 0x7fff_ffff;

const MICROS_PER_SEC: i128 = 1_000_000;
const NANOS_PER_SEC: i128 = 1_000_000_000;
const NTP_FRACTION_BITS: u32 = 32;
const NTP_FRACTION_SCALE: u128 = 1_u128 << NTP_FRACTION_BITS;

fn unix_nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => {
            duration.as_secs() as i128 * NANOS_PER_SEC + i128::from(duration.subsec_nanos())
        }
        Err(error) => {
            let duration = error.duration();
            -(duration.as_secs() as i128 * NANOS_PER_SEC + i128::from(duration.subsec_nanos()))
        }
    }
}

fn system_time_from_unix_nanos(nanos: i128) -> Result<SystemTime> {
    if nanos >= 0 {
        let seconds = nanos / NANOS_PER_SEC;
        let subsec_nanos = nanos % NANOS_PER_SEC;
        let seconds = u64::try_from(seconds).map_err(|_| SuError::TimeOutOfRange)?;
        let duration = Duration::new(seconds, subsec_nanos as u32);
        UNIX_EPOCH
            .checked_add(duration)
            .ok_or(SuError::TimeOutOfRange)
    } else {
        let magnitude = -nanos;
        let seconds = magnitude / NANOS_PER_SEC;
        let subsec_nanos = magnitude % NANOS_PER_SEC;
        let seconds = u64::try_from(seconds).map_err(|_| SuError::TimeOutOfRange)?;
        let duration = Duration::new(seconds, subsec_nanos as u32);
        UNIX_EPOCH
            .checked_sub(duration)
            .ok_or(SuError::TimeOutOfRange)
    }
}

/// A Sofia timestamp: seconds and microseconds since 1900-01-01.
///
/// The fields are public to make the wire-level representation explicit.
/// Prefer [`SuTime::new`] when constructing a value from possibly
/// unnormalized input; it carries excess microseconds into the seconds
/// field.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct SuTime {
    /// Seconds since the Sofia/NTP epoch (1900-01-01).
    pub tv_sec: u64,
    /// Microseconds within the current second.
    pub tv_usec: u32,
}

impl SuTime {
    /// Timestamp at the Sofia/NTP epoch.
    pub const ZERO: Self = Self {
        tv_sec: 0,
        tv_usec: 0,
    };

    /// Timestamp at the Unix epoch.
    pub const UNIX_EPOCH: Self = Self {
        tv_sec: SU_TIME_EPOCH,
        tv_usec: 0,
    };

    /// Creates a normalized timestamp.  Microseconds greater than or equal
    /// to one second are carried into `seconds`; the seconds field wraps at
    /// the width of upstream's fixed-width representation.
    pub fn new(seconds: u64, microseconds: u64) -> Self {
        let carry = microseconds / 1_000_000;
        let micros = microseconds % 1_000_000;
        Self {
            tv_sec: seconds.wrapping_add(carry),
            tv_usec: micros as u32,
        }
    }

    /// Returns the current wall-clock time as a Sofia timestamp.
    ///
    /// # Panics
    ///
    /// Panics if the host clock is set before 1900-01-01.  This mirrors
    /// upstream, where such a clock is outside the domain of `su_time_t`.
    pub fn now() -> Self {
        Self::from_system_time(SystemTime::now()).expect("system clock is before the Sofia epoch")
    }

    /// Converts a Unix `SystemTime` into a Sofia timestamp.
    ///
    /// Conversion is to microsecond precision using floor semantics, which
    /// also gives correct behavior for times between 1900 and 1970.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::TimeBeforeEpoch`] before 1900-01-01 and
    /// [`SuError::TimeOutOfRange`] when the timestamp does not fit the
    /// fixed-width Sofia representation.
    pub fn from_system_time(time: SystemTime) -> Result<Self> {
        let micros_since_unix = unix_nanos(time).div_euclid(1_000);
        let micros_since_1900 = micros_since_unix + i128::from(SU_TIME_EPOCH) * MICROS_PER_SEC;

        if micros_since_1900 < 0 {
            return Err(SuError::TimeBeforeEpoch);
        }

        let seconds = micros_since_1900.div_euclid(MICROS_PER_SEC);
        let micros = micros_since_1900.rem_euclid(MICROS_PER_SEC);
        let seconds = u64::try_from(seconds).map_err(|_| SuError::TimeOutOfRange)?;

        Ok(Self {
            tv_sec: seconds,
            tv_usec: micros as u32,
        })
    }

    /// Converts a duration since the Unix epoch into a Sofia timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::TimeOutOfRange`] when the duration does not fit
    /// the fixed-width Sofia representation.
    pub fn from_unix_duration(duration: Duration) -> Result<Self> {
        let micros =
            duration.as_secs() as i128 * MICROS_PER_SEC + i128::from(duration.subsec_micros());
        let since_1900 = micros + i128::from(SU_TIME_EPOCH) * MICROS_PER_SEC;
        let seconds =
            u64::try_from(since_1900 / MICROS_PER_SEC).map_err(|_| SuError::TimeOutOfRange)?;
        Ok(Self {
            tv_sec: seconds,
            tv_usec: (since_1900 % MICROS_PER_SEC) as u32,
        })
    }

    /// Signed microseconds separating this timestamp from the Unix epoch.
    fn micros_since_unix(self) -> i128 {
        (self.tv_sec as i128 - i128::from(SU_TIME_EPOCH)) * MICROS_PER_SEC
            + i128::from(self.tv_usec)
    }

    /// Converts this timestamp into a Unix `SystemTime`.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::TimeOutOfRange`] when the host `SystemTime` type
    /// cannot represent the timestamp.
    pub fn to_system_time(self) -> Result<SystemTime> {
        system_time_from_unix_nanos(self.micros_since_unix() * 1_000)
    }

    /// Converts this timestamp into a duration since the Unix epoch.
    ///
    /// Use [`SuTime::to_system_time`] when representing pre-1970 times;
    /// a `Duration` cannot be negative.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::BeforeUnixEpoch`] for timestamps before
    /// 1970-01-01 and [`SuError::TimeOutOfRange`] when the duration does
    /// not fit the target representation.
    pub fn to_unix_duration(self) -> Result<Duration> {
        let micros = self.micros_since_unix();
        if micros < 0 {
            return Err(SuError::BeforeUnixEpoch);
        }
        let seconds =
            u64::try_from(micros / MICROS_PER_SEC).map_err(|_| SuError::TimeOutOfRange)?;
        Ok(Duration::new(
            seconds,
            ((micros % MICROS_PER_SEC) * 1_000) as u32,
        ))
    }
}

/// A 64-bit NTP fixed-point timestamp.
///
/// The high 32 bits contain seconds since 1900-01-01 and the low 32 bits
/// contain a binary fraction of one second.  The raw integer layout is the
/// same as upstream `su_ntp_t`, making the type suitable for RTP/RTCP and
/// other protocol timestamps.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct NtpTime(u64);

impl NtpTime {
    /// The zero NTP timestamp.
    pub const ZERO: Self = Self(0);

    /// Creates a timestamp from its raw 64-bit fixed-point representation.
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Creates a timestamp from high and low 32-bit words.
    pub const fn from_hilo(hi: u32, lo: u32) -> Self {
        Self(((hi as u64) << 32) | (lo as u64))
    }

    /// Returns the raw 64-bit fixed-point representation.
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns the high 32 bits: whole seconds since 1900.
    pub const fn hi(self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Returns the low 32 bits: the binary fraction of a second.
    pub const fn lo(self) -> u32 {
        self.0 as u32
    }

    /// Returns bits 48 through 16, sometimes called the NTP middle word.
    pub const fn middle(self) -> u32 {
        (self.0 >> 16) as u32
    }

    /// Returns the whole-second part of this timestamp.
    pub const fn seconds(self) -> u32 {
        self.hi()
    }

    /// Returns the fractional-second part of this timestamp.
    pub const fn fraction(self) -> u32 {
        self.lo()
    }

    /// Returns the current wall-clock time as an NTP timestamp.
    ///
    /// # Panics
    ///
    /// Panics if the host clock is before 1900-01-01.  Later times wrap in
    /// the 32-bit NTP seconds field, matching upstream era behavior.
    pub fn now() -> Self {
        Self::from_system_time(SystemTime::now()).expect("system clock is before the NTP epoch")
    }

    /// Converts a Unix `SystemTime` into an NTP timestamp.
    ///
    /// Subsecond precision is rounded to the nearest `2^-32` second, the
    /// same rounding used by upstream `su_ntp_now()` on 64-bit systems.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::TimeBeforeEpoch`] before 1900-01-01.
    pub fn from_system_time(time: SystemTime) -> Result<Self> {
        let unix = unix_nanos(time);
        let since_1900 = unix + i128::from(SU_TIME_EPOCH) * NANOS_PER_SEC;
        if since_1900 < 0 {
            return Err(SuError::TimeBeforeEpoch);
        }

        let seconds = since_1900 / NANOS_PER_SEC;
        // NTP stores only the low 32 bits of the seconds counter.  Preserve
        // upstream's era wrapping rather than rejecting post-2036 times.
        let seconds32 = seconds.rem_euclid(1_i128 << 32) as u32;
        let nanos = since_1900 % NANOS_PER_SEC;
        let fraction = (((nanos as u128) << NTP_FRACTION_BITS) + (NANOS_PER_SEC as u128 / 2))
            / NANOS_PER_SEC as u128;

        Ok(Self::from_hilo(seconds32, fraction as u32))
    }

    /// Converts a duration since the Unix epoch into an NTP timestamp.
    ///
    /// This conversion is infallible because the 32-bit NTP seconds field
    /// wraps at era boundaries, as it does in upstream Sofia.
    pub fn from_unix_duration(duration: Duration) -> Self {
        let nanos =
            duration.as_secs() as i128 * NANOS_PER_SEC + i128::from(duration.subsec_nanos());
        let since_1900 = nanos + i128::from(SU_TIME_EPOCH) * NANOS_PER_SEC;
        let seconds = since_1900 / NANOS_PER_SEC;
        let seconds32 = seconds.rem_euclid(1_i128 << 32) as u32;
        let subsec = since_1900 % NANOS_PER_SEC;
        let fraction = (((subsec as u128) << NTP_FRACTION_BITS) + (NANOS_PER_SEC as u128 / 2))
            / NANOS_PER_SEC as u128;
        Self::from_hilo(seconds32, fraction as u32)
    }

    fn nanos_since_1900(self) -> u128 {
        let seconds = u128::from(self.hi()) * NANOS_PER_SEC as u128;
        // Convert the binary fraction back to decimal nanoseconds with
        // nearest-integer rounding.  Any carry is intentionally included in
        // the total rather than treated as a separate field.
        let nanos = (u128::from(self.lo()) * NANOS_PER_SEC as u128 + (NTP_FRACTION_SCALE / 2))
            / NTP_FRACTION_SCALE;
        seconds + nanos
    }

    /// Converts this timestamp into a Unix `SystemTime`.
    ///
    /// Because a raw NTP timestamp carries only the low 32 bits of the
    /// seconds counter, this interpretation uses NTP era 0 (1900 through
    /// the first wrap in 2036).  Conversion is rounded to nanosecond
    /// precision and therefore is not bit-for-bit reversible.
    ///
    /// # Errors
    ///
    /// Returns [`SuError::TimeOutOfRange`] when the host `SystemTime` type
    /// cannot represent the timestamp.
    pub fn to_system_time(self) -> Result<SystemTime> {
        let total = self.nanos_since_1900();
        let epoch = u128::from(SU_TIME_EPOCH) * NANOS_PER_SEC as u128;
        let relative = if total >= epoch {
            i128::try_from(total - epoch).map_err(|_| SuError::TimeOutOfRange)?
        } else {
            -i128::try_from(epoch - total).map_err(|_| SuError::TimeOutOfRange)?
        };
        system_time_from_unix_nanos(relative)
    }

    /// Converts this timestamp into a duration since the Unix epoch,
    /// interpreting it in NTP era 0 as described for
    /// [`NtpTime::to_system_time`].
    ///
    /// # Errors
    ///
    /// Returns [`SuError::BeforeUnixEpoch`] for era-0 timestamps before
    /// 1970-01-01.  The limited era-0 range cannot otherwise overflow a
    /// Rust `Duration` on supported platforms.
    pub fn to_unix_duration(self) -> Result<Duration> {
        let total = self.nanos_since_1900();
        let epoch = u128::from(SU_TIME_EPOCH) * NANOS_PER_SEC as u128;
        if total < epoch {
            return Err(SuError::BeforeUnixEpoch);
        }
        let unix = total - epoch;
        let seconds =
            u64::try_from(unix / NANOS_PER_SEC as u128).map_err(|_| SuError::TimeOutOfRange)?;
        Ok(Duration::new(
            seconds,
            (unix % NANOS_PER_SEC as u128) as u32,
        ))
    }
}

/// Returns the current time as a Sofia timestamp.
pub fn su_now() -> SuTime {
    SuTime::now()
}

/// Compares two Sofia timestamps.
pub fn su_time_cmp(t1: SuTime, t2: SuTime) -> Ordering {
    t1.cmp(&t2)
}

/// Returns `t1 - t2` in seconds as a floating-point value.
pub fn su_time_diff(t1: SuTime, t2: SuTime) -> f64 {
    (t1.tv_sec as f64 - t2.tv_sec as f64)
        + (i64::from(t1.tv_usec) - i64::from(t2.tv_usec)) as f64 / 1_000_000.0
}

/// Returns the millisecond duration from `t2` to `t1`, clamped to
/// `[-SU_DURATION_MAX, SU_DURATION_MAX]` like upstream `su_duration()`.
pub fn su_duration(t1: SuTime, t2: SuTime) -> i64 {
    let sec_diff = t1.tv_sec as i128 - t2.tv_sec as i128;
    let usec_diff = i128::from(t1.tv_usec) - i128::from(t2.tv_usec);
    let millis = sec_diff * 1_000 + usec_diff / 1_000;
    millis.clamp(-SU_DURATION_MAX as i128, SU_DURATION_MAX as i128) as i64
}

/// Adds a signed millisecond duration to a Sofia timestamp.
///
/// Arithmetic wraps at the width of the upstream unsigned representation.
pub fn su_time_add(time: SuTime, duration_ms: i64) -> SuTime {
    let micros = time
        .tv_sec
        .wrapping_mul(1_000_000)
        .wrapping_add(u64::from(time.tv_usec));
    let delta = duration_ms.wrapping_mul(1_000) as u64;
    let sum = micros.wrapping_add(delta);
    SuTime {
        tv_sec: sum / 1_000_000,
        tv_usec: (sum % 1_000_000) as u32,
    }
}

/// Adds a signed floating-point number of seconds to a Sofia timestamp.
pub fn su_time_dadd(time: SuTime, seconds: f64) -> SuTime {
    let micros = time
        .tv_sec
        .wrapping_mul(1_000_000)
        .wrapping_add(u64::from(time.tv_usec));
    let delta = (seconds * 1_000_000.0) as i64 as u64;
    let sum = micros.wrapping_add(delta);
    SuTime {
        tv_sec: sum / 1_000_000,
        tv_usec: (sum % 1_000_000) as u32,
    }
}

/// Formats a timestamp as upstream `su_time_print()` does:
/// `seconds.microseconds` with at least six fractional digits.
pub fn su_time_print(time: SuTime) -> String {
    format!("{}.{:06}", time.tv_sec, time.tv_usec)
}

/// Returns the current NTP timestamp in raw fixed-point form.
pub fn su_ntp_now() -> u64 {
    NtpTime::now().raw()
}

/// Returns the current number of seconds since 1900-01-01, truncated to
/// the 32-bit NTP seconds field.
pub fn su_ntp_sec() -> u32 {
    (SuTime::now().tv_sec & u64::from(u32::MAX)) as u32
}

/// Combines high and low words into a raw NTP timestamp.
pub const fn su_ntp_hilo(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | (lo as u64)
}

/// Returns the high 32 bits of a raw NTP timestamp.
pub const fn su_ntp_hi(ntp: u64) -> u32 {
    (ntp >> 32) as u32
}

/// Returns the low 32 bits of a raw NTP timestamp.
pub const fn su_ntp_lo(ntp: u64) -> u32 {
    ntp as u32
}

/// Returns bits 48 through 16 of a raw NTP timestamp.
pub const fn su_ntp_mw(ntp: u64) -> u32 {
    (ntp >> 16) as u32
}

/// Converts a Sofia timestamp into the NTP middle-word format used by
/// upstream `su_ntp_fraq()`.
pub fn su_ntp_fraq(time: SuTime) -> u32 {
    let seconds = (time.tv_sec as u32) << 16;
    let fraction = ((1024_u64 * u64::from(time.tv_usec) + 7_812) / 15_625) as u32;
    seconds.wrapping_add(fraction)
}

/// Returns the timestamp in milliseconds with upstream rounding semantics.
pub fn su_time_ms(time: SuTime) -> u32 {
    (time.tv_sec as u32)
        .wrapping_mul(1_000)
        .wrapping_add(((u64::from(time.tv_usec) + 500) / 1_000) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntp_fixed_point_rounding_matches_upstream_formula() {
        // Ported from the expensive nanosecond sweep in torture_su_time.c.
        for nanos in (1..=2 * 1_000_000_000_u64).step_by(3_019) {
            let duration = Duration::from_nanos(nanos);
            let ntp = NtpTime::from_unix_duration(duration).raw();
            let whole_seconds = nanos / 1_000_000_000 + SU_TIME_EPOCH;
            let fraction = (((nanos % 1_000_000_000) << 32) + 500_000_000) / 1_000_000_000;
            let expected = (whole_seconds << 32) | fraction;
            assert_eq!(ntp, expected, "nanos={nanos}");
        }
    }
}
