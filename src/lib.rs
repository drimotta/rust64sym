//! `rust64sym` — N64 symbol identification tool.
//!
//! A drop-in Rust replacement for `n64sym` with full cross-platform support
//! including macOS.

pub mod ar;
pub mod builtin_signatures;
pub mod cli;
pub mod crc32;
pub mod elf;
pub mod file_utils;
pub mod scanner;
pub mod signature;
