//! Offline analysis of the IL2CPP native API map (port of CarX-Modding
//! `src/ApiResolver`).
//!
//! # What this crate is
//!
//! * Schema loading and validation of the public IL2CPP API declaration list.
//! * Discovery of the native export-binding routine from *decoded* instruction
//!   records, and its resolver's `GetProcAddress` witness.
//! * Semantic anchor checks (native ABI facts) that must agree before a
//!   canonical name is assigned.
//! * Canonical map generation, publication invariants, INI/JSON rendering, and
//!   atomic file publication.
//! * Generation of the C declaration header.
//!
//! # What this crate is not
//!
//! * It does **not** patch, hook, attach to, or inspect a running process.
//! * [`x86`] is an x86-64 decoder. [`pe_source::PeSource`] reads a PE file and
//!   decodes its functions into instruction records through
//!   [`InstructionSource`]. The analysis consumes those records.
//! * It does not read debug symbols, PDB files, or saved reference maps.
//!
//! Standard library only. No `unsafe`.

#![forbid(unsafe_code)]

pub mod anchors;
pub mod capstone;
mod capstone_valid;
pub mod canonical;
pub mod discover;
pub mod evidence;
pub mod getters;
pub mod header;
pub mod image;
pub mod insn;
pub mod json;
pub mod pe_source;
pub mod prepare;
pub mod publish;
pub mod schema;
pub mod sha256;
pub mod x86;
mod x86_evex;
mod x86_vex;

#[cfg(test)]
mod testkit;

pub use canonical::{CanonicalMap, PUBLISH_REQUIRED, SchemaInfo, SemanticValidation, Witness, canonicalize, prepare_map, validate_map};
pub use discover::{Binding, CallTarget, Discovery, ImageDigests, ImportWitness, Rejection, discover};
pub use header::generate_header;
pub use prepare::{Prepared, prepare};
pub use image::Image;
pub use insn::{Instruction, InstructionSource, MemRef, Operand, OperandKind, SectionInfo};
pub use schema::{ApiSchema, Declaration, Profile, load_schema};

use std::fmt;

/// Error type for every stage. Variants name the Python exception they replace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Malformed JSON text.
    Json(String),
    /// `SchemaError`: schema invalid or does not match the native binder.
    Schema(String),
    /// `SemanticAnchorError`.
    Anchor(String),
    /// `DiscoveryError`.
    Discovery(String),
    /// `ValueError` from map validation.
    Map(String),
    /// File-system failure during publication.
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Json(m) => write!(f, "JSON error: {m}"),
            Error::Schema(m) => write!(f, "schema error: {m}"),
            Error::Anchor(m) => write!(f, "semantic anchor error: {m}"),
            Error::Discovery(m) => write!(f, "discovery error: {m}"),
            Error::Map(m) => write!(f, "map error: {m}"),
            Error::Io(m) => write!(f, "I/O error: {m}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
