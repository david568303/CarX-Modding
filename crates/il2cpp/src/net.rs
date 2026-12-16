//! The .NET exception an operation of the managed bootstrap would have
//! thrown: its full type name and its `Message`. The bootstrap's log prints
//! failures as `<type>: <message>`, so both are kept.

use std::fmt;

pub const INVALID_DATA: &str = "System.IO.InvalidDataException";
pub const BAD_IMAGE_FORMAT: &str = "System.BadImageFormatException";
pub const OVERFLOW: &str = "System.OverflowException";
pub const IO: &str = "System.IO.IOException";
pub const FILE_NOT_FOUND: &str = "System.IO.FileNotFoundException";
pub const UNAUTHORIZED_ACCESS: &str = "System.UnauthorizedAccessException";

/// `Arithmetic operation resulted in an overflow.`, the message of a
/// `checked` conversion or addition that overflows.
pub const OVERFLOW_MESSAGE: &str = "Arithmetic operation resulted in an overflow.";

/// A .NET exception: type name and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetError {
    pub kind: &'static str,
    pub message: String,
}

impl NetError {
    pub fn new(kind: &'static str, message: impl Into<String>) -> Self {
        NetError { kind, message: message.into() }
    }

    /// An `InvalidDataException`.
    pub fn invalid(message: impl Into<String>) -> Self {
        NetError::new(INVALID_DATA, message)
    }

    /// An `OverflowException` from `checked` arithmetic.
    pub fn overflow() -> Self {
        NetError::new(OVERFLOW, OVERFLOW_MESSAGE)
    }

    /// A `BadImageFormatException` from `System.Reflection.Metadata`.
    pub fn bad_image(message: impl Into<String>) -> Self {
        NetError::new(BAD_IMAGE_FORMAT, message)
    }

    pub fn is_invalid_data(&self) -> bool {
        self.kind == INVALID_DATA
    }
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for NetError {}

pub type NetResult<T> = std::result::Result<T, NetError>;

/// Shorthand for an `InvalidDataException` result.
pub fn invalid<T>(message: impl Into<String>) -> NetResult<T> {
    Err(NetError::invalid(message))
}
