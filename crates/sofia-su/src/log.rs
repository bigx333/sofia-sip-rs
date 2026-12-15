//! Sofia log-level helpers backed by `tracing`.
//!
//! Upstream Sofia uses integer levels 0 through 9, with level 3 as the
//! usual default.  Rust logging uses the typed levels exposed by `tracing`;
//! [`SuLogLevel`] preserves Sofia's numeric configuration surface while
//! mapping emitted records onto `tracing` levels.

use std::fmt;
use std::str::FromStr;

use tracing::Level;

/// Sofia logging level, clamped to the upstream range 0 through 9.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct SuLogLevel(u8);

impl SuLogLevel {
    /// Highest upstream Sofia log level.
    pub const MAX: u8 = 9;
    /// Sofia's usual default log level.
    pub const DEFAULT: Self = Self(3);
    /// Errors and other messages that should always be visible.
    pub const ERROR: Self = Self(0);
    /// Warning-level messages.
    pub const WARN: Self = Self(1);
    /// High-level informational messages.
    pub const INFO: Self = Self(2);
    /// Sofia's default debugging detail.
    pub const DEBUG: Self = Self(3);
    /// Verbose protocol debugging.
    pub const TRACE: Self = Self(5);

    /// Creates a level, clamping values above Sofia's maximum of 9.
    pub const fn new(level: u8) -> Self {
        if level > Self::MAX {
            Self(Self::MAX)
        } else {
            Self(level)
        }
    }

    /// Returns the numeric Sofia level.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Parses a numeric Sofia level, clamping large values to 9.
    pub fn parse_lossy(value: &str) -> Option<Self> {
        value
            .trim()
            .parse::<u64>()
            .ok()
            .map(|level| Self::new(level.min(u64::from(Self::MAX)) as u8))
    }

    /// Reads a Sofia numeric level from an environment variable.
    ///
    /// Missing or unparsable values return `None`, allowing callers to keep
    /// their subsystem default just as upstream `su_log_init()` does.
    pub fn from_env(variable: &str) -> Option<Self> {
        std::env::var(variable)
            .ok()
            .and_then(|value| Self::parse_lossy(&value))
    }

    /// Reads `SOFIA_DEBUG`, falling back to Sofia's default level 3.
    pub fn sofia_debug() -> Self {
        Self::from_env("SOFIA_DEBUG").unwrap_or(Self::DEFAULT)
    }

    /// Reads `SU_DEBUG`, falling back to Sofia's default level 3.
    ///
    /// Upstream's `su` module log does not inherit the separate
    /// `SOFIA_DEBUG` setting when `SU_DEBUG` itself is absent.
    pub fn su_debug() -> Self {
        Self::from_env("SU_DEBUG").unwrap_or(Self::DEFAULT)
    }

    /// Maps the Sofia level onto a `tracing` level.
    ///
    /// Sofia's levels are increasingly verbose: 0 maps to `ERROR`, 1 to
    /// `WARN`, 2 to `INFO`, 3 to `DEBUG`, and 4 or above to `TRACE`.
    pub const fn to_tracing(self) -> Level {
        match self.0 {
            0 => Level::ERROR,
            1 => Level::WARN,
            2 => Level::INFO,
            3 => Level::DEBUG,
            _ => Level::TRACE,
        }
    }

    /// Returns true if a message at `message_level` passes this configured
    /// level filter.
    pub fn allows(self, message_level: SuLogLevel) -> bool {
        message_level.0 <= self.0
    }

    /// Emits a message through `tracing` at this level.
    ///
    /// Subsystem crates normally instrument their own spans and events;
    /// this helper is for compatibility paths that only possess Sofia's
    /// numeric level.
    pub fn event(self, target: &str, message: &str) {
        // `tracing` callsites require a statically known level and target.
        // Dispatch explicitly and retain the dynamic Sofia subsystem target
        // as a structured field instead.
        match self.to_tracing() {
            Level::ERROR => tracing::event!(
                target: "sofia_su",
                Level::ERROR,
                original_target = %target,
                "{}",
                message
            ),
            Level::WARN => tracing::event!(
                target: "sofia_su",
                Level::WARN,
                original_target = %target,
                "{}",
                message
            ),
            Level::INFO => tracing::event!(
                target: "sofia_su",
                Level::INFO,
                original_target = %target,
                "{}",
                message
            ),
            Level::DEBUG => tracing::event!(
                target: "sofia_su",
                Level::DEBUG,
                original_target = %target,
                "{}",
                message
            ),
            Level::TRACE => tracing::event!(
                target: "sofia_su",
                Level::TRACE,
                original_target = %target,
                "{}",
                message
            ),
        }
    }
}

impl Default for SuLogLevel {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl From<SuLogLevel> for Level {
    fn from(level: SuLogLevel) -> Self {
        level.to_tracing()
    }
}

impl From<u8> for SuLogLevel {
    fn from(level: u8) -> Self {
        Self::new(level)
    }
}

impl FromStr for SuLogLevel {
    type Err = std::num::ParseIntError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        value
            .trim()
            .parse::<u64>()
            .map(|level| Self::new(level.min(u64::from(Self::MAX)) as u8))
    }
}

impl fmt::Display for SuLogLevel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}
