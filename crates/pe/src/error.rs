//! Error type for PE parsing.

use std::fmt;

/// Every way a PE image can be rejected or a lookup can fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    /// A read of `len` bytes at `offset` fell outside the input buffer.
    OutOfBounds { offset: usize, len: usize },
    /// The DOS header does not start with `MZ`.
    BadDosSignature,
    /// The NT headers do not start with `PE\0\0`.
    BadNtSignature,
    /// The COFF machine type is neither x86 (0x014C) nor x64 (0x8664).
    UnsupportedMachine(u16),
    /// The optional header magic is neither PE32 (0x010B) nor PE32+ (0x020B).
    UnsupportedOptionalMagic(u16),
    /// Machine type and optional header magic disagree.
    InconsistentHeaders(&'static str),
    /// A structure is malformed (bad counts, unterminated strings, ...).
    Invalid(&'static str),
    /// An RVA (or RVA range) is not backed by bytes in the file.
    RvaUnmapped(u32),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeError::OutOfBounds { offset, len } => write!(
                f,
                "read of {len} byte(s) at offset {offset:#x} is out of bounds"
            ),
            PeError::BadDosSignature => write!(f, "missing MZ signature"),
            PeError::BadNtSignature => write!(f, "missing PE signature"),
            PeError::UnsupportedMachine(m) => write!(
                f,
                "unsupported machine type {m:#06x} (only x86 and x64 are supported)"
            ),
            PeError::UnsupportedOptionalMagic(m) => {
                write!(f, "unsupported optional header magic {m:#06x}")
            }
            PeError::InconsistentHeaders(msg) => write!(f, "inconsistent headers: {msg}"),
            PeError::Invalid(msg) => write!(f, "invalid PE structure: {msg}"),
            PeError::RvaUnmapped(rva) => {
                write!(f, "RVA {rva:#x} is not backed by file data")
            }
        }
    }
}

impl std::error::Error for PeError {}
