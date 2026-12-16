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
pub mod output;
pub mod scanner;
pub mod signature;

use std::fs::File;

use crate::cli::CliConfig;
use crate::file_utils::load_binary;
use crate::output::write_results_to_destination;
use crate::scanner::{run_scan, ScanOptions};

/// Runs the complete `rust64sym` workflow for a parsed [`CliConfig`].
pub fn execute(config: &CliConfig) -> Result<(), String> {
    let loaded = load_binary(&config.binary_path, config.header_size)?;

    // Validate output path upfront (matching n64sym's fail-fast behavior)
    if let Some(ref out_path) = config.output_path {
        File::create(out_path)
            .map_err(|_| format!("Could not open '{}'", out_path.display()))?;
    }

    let options = ScanOptions {
        use_builtin_signatures: config.use_builtin_signatures,
        lib_paths: config.lib_paths.clone(),
        thorough_scan: config.thorough_scan,
        verbose: config.verbose,
    };

    let results = run_scan(&loaded, &options)?;
    write_results_to_destination(&results, config.output_format, config.output_path.as_deref())
}
