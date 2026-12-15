//! Error type used by the SDP parser and printer.

use thiserror::Error;

/// Error returned when parsing or printing an SDP description fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SdpError {
    /// The input was not valid UTF-8 or was otherwise not usable as an SDP
    /// message.
    #[error("invalid input message: {0}")]
    InvalidInput(String),
    /// A syntax or mandatory-field error at a line in the input. Line
    /// numbers are one-based physical lines in the original message.
    #[error("line {line}: {message}")]
    Parse {
        /// One-based input line number.
        line: usize,
        /// Human-readable parser diagnostic.
        message: String,
    },
    /// A mandatory-field or consistency error not attributable to one line.
    #[error("{0}")]
    Semantic(String),
    /// The AST could not be represented as valid SDP.
    #[error("printing error: {0}")]
    Print(String),
}

impl SdpError {
    pub(crate) fn parse(line: usize, message: impl Into<String>) -> Self {
        Self::Parse {
            line,
            message: message.into(),
        }
    }

    pub(crate) fn semantic(message: impl Into<String>) -> Self {
        Self::Semantic(message.into())
    }

    pub(crate) fn print(message: impl Into<String>) -> Self {
        Self::Print(message.into())
    }

    /// Return the one-based input line associated with the error, if any.
    pub fn line(&self) -> Option<usize> {
        match self {
            Self::Parse { line, .. } => Some(*line),
            _ => None,
        }
    }
}
