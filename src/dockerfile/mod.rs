//! The Dockerfile: directives, the parser, instructions and shell-word expansion.
//!
//! Ported from BuildKit v0.33.1's `frontend/dockerfile` packages (`parser`,
//! `instructions`, `shell`, `linter`), because the builder has to accept
//! exactly what BuildKit accepts and fail with the same words where it fails:
//! people read those errors, and the builder test data compares them byte
//! for byte. The golden vectors in
//! `golden/vectors/{parser,instructions,shell}.json` check this.
//!
//! Values come out as written. Variable expansion is a separate step the
//! converter runs with the stage's environment (`shell::Lex`), since what a
//! `$VAR` means depends on ARG and ENV lines that only the converter tracks.
//!
//! Notice: the files of this module are translations into Rust of the
//! BuildKit packages named above; each says which files it came from, so it
//! is a changed version of that code and not the original. BuildKit is
//! Copyright The BuildKit Authors, licensed under the Apache License 2.0.
//! Licence texts and upstream notices are in NOTICE, section "Code ported
//! into Kiri".

pub mod directives;
pub(crate) mod go;
pub mod instructions;
mod json;
pub mod limits;
pub mod linter;
pub mod parser;
pub(crate) mod quote;
pub mod shell;
pub(crate) mod suggest;

pub use parser::{Error, Position, Range};
