//! Output formatters matching `n64sym`'s six supported symbol output formats.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use crate::cli::OutputFormat;
use crate::scanner::SearchResult;

/// Writes `results` formatted according to `format` into any `Write` sink.
pub fn write_results<W: Write>(
    writer: &mut W,
    results: &[SearchResult],
    format: OutputFormat,
) -> io::Result<()> {
    match format {
        OutputFormat::Pj64 => {
            for r in results {
                writeln!(writer, "{:08X},code,{}", r.address, r.name)?;
            }
        }
        OutputFormat::Nemu => {
            writeln!(writer, "Root")?;
            writeln!(writer, "\tCPU")?;
            for r in results {
                writeln!(writer, "\t\tCPU 0x{:08X}: {}", r.address, r.name)?;
            }
            writeln!(writer, "\tMemory")?;
            writeln!(writer, "\tRSP")?;
        }
        OutputFormat::Armips => {
            for r in results {
                writeln!(writer, ".definelabel {}, 0x{:08X}", r.name, r.address)?;
            }
        }
        OutputFormat::N64Split => {
            writeln!(writer, "labels:")?;
            for r in results {
                writeln!(writer, "   - [0x{:08X}, \"{}\"]", r.address, r.name)?;
            }
        }
        OutputFormat::Splat => {
            for r in results {
                writeln!(writer, "{} = 0x{:08X};", r.name, r.address)?;
            }
        }
        OutputFormat::Default => {
            for r in results {
                writeln!(writer, "{:08X} {}", r.address, r.name)?;
            }
        }
    }
    Ok(())
}

/// Formats `results` into a `String` using `format`.
pub fn format_results(results: &[SearchResult], format: OutputFormat) -> String {
    let mut buf = Vec::new();
    write_results(&mut buf, results, format).expect("writing to Vec<u8> cannot fail");
    String::from_utf8(buf).expect("output is always valid UTF-8")
}

/// Writes `results` either to `output_path` (if `Some`) or to standard output.
pub fn write_results_to_destination(
    results: &[SearchResult],
    format: OutputFormat,
    output_path: Option<&Path>,
) -> Result<(), String> {
    match output_path {
        Some(path) => {
            let file = File::create(path)
                .map_err(|_| format!("Could not open '{}'", path.display()))?;
            let mut writer = BufWriter::new(file);
            write_results(&mut writer, results, format)
                .map_err(|err| format!("Failed writing '{}': {err}", path.display()))?;
            writer
                .flush()
                .map_err(|err| format!("Failed flushing '{}': {err}", path.display()))?;
            Ok(())
        }
        None => {
            let stdout = io::stdout();
            let mut writer = BufWriter::new(stdout.lock());
            write_results(&mut writer, results, format)
                .map_err(|err| format!("Failed writing stdout: {err}"))?;
            writer
                .flush()
                .map_err(|err| format!("Failed flushing stdout: {err}"))?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_results() -> Vec<SearchResult> {
        vec![
            SearchResult {
                address: 0x8024_6000,
                size: 0x20,
                name: "osPiStartDma".to_string(),
            },
            SearchResult {
                address: 0x8024_6080,
                size: 0x14,
                name: "abs".to_string(),
            },
        ]
    }

    #[test]
    fn formats_default() {
        let out = format_results(&sample_results(), OutputFormat::Default);
        assert_eq!(out, "80246000 osPiStartDma\n80246080 abs\n");
    }

    #[test]
    fn formats_pj64() {
        let out = format_results(&sample_results(), OutputFormat::Pj64);
        assert_eq!(out, "80246000,code,osPiStartDma\n80246080,code,abs\n");
    }

    #[test]
    fn formats_nemu() {
        let out = format_results(&sample_results(), OutputFormat::Nemu);
        assert_eq!(
            out,
            "Root\n\tCPU\n\t\tCPU 0x80246000: osPiStartDma\n\t\tCPU 0x80246080: abs\n\tMemory\n\tRSP\n"
        );
    }

    #[test]
    fn formats_armips() {
        let out = format_results(&sample_results(), OutputFormat::Armips);
        assert_eq!(
            out,
            ".definelabel osPiStartDma, 0x80246000\n.definelabel abs, 0x80246080\n"
        );
    }

    #[test]
    fn formats_n64split() {
        let out = format_results(&sample_results(), OutputFormat::N64Split);
        assert_eq!(
            out,
            "labels:\n   - [0x80246000, \"osPiStartDma\"]\n   - [0x80246080, \"abs\"]\n"
        );
    }

    #[test]
    fn formats_splat() {
        let out = format_results(&sample_results(), OutputFormat::Splat);
        assert_eq!(
            out,
            "osPiStartDma = 0x80246000;\nabs = 0x80246080;\n"
        );
    }
}
