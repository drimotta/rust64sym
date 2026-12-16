//! Command-line argument parsing for `rust64sym`.

use std::path::PathBuf;

/// Usage text matching original `n64sym`.
pub const USAGE: &str = "\
rust64sym - N64 symbol identification tool (drop-in replacement for n64sym)

  Usage: rust64sym <binary path> [options]

  Options:
    -s                         scan for symbols from built-in signature file
    -l <sig/lib/obj path>      scan for symbols from signature/library/object file(s)
    -f <format>                set the output format (pj64, nemu, armips, n64split, splat, default)
    -o <output path>           set the output path
    -h <headersize>            set the headersize (default: 0x80000000)
    -t                         scan thoroughly
    -v                         enable verbose logging
";

/// Supported output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
    Default,
    Pj64,
    Nemu,
    Armips,
    N64Split,
    Splat,
}

impl OutputFormat {
    /// Parses a format name matching `n64sym`'s `-f` argument.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "default" => Some(Self::Default),
            "pj64" => Some(Self::Pj64),
            "nemu" => Some(Self::Nemu),
            "armips" => Some(Self::Armips),
            "n64split" => Some(Self::N64Split),
            "splat" => Some(Self::Splat),
            _ => None,
        }
    }
}

/// Parsed CLI configuration for running a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliConfig {
    pub binary_path: PathBuf,
    pub use_builtin_signatures: bool,
    pub lib_paths: Vec<PathBuf>,
    pub output_format: OutputFormat,
    pub output_path: Option<PathBuf>,
    pub header_size: Option<u32>,
    pub thorough_scan: bool,
    pub verbose: bool,
}

/// Top-level action resulting from CLI argument parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    ShowUsage { is_error: bool },
    Run(CliConfig),
}

/// Parses an unsigned 32-bit integer using C `strtoul(..., 0)` base conventions:
/// `0x`/`0X` for hex, leading `0` for octal, otherwise decimal.
pub fn parse_u32_auto(input: &str) -> Result<u32, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err(format!("Invalid numeric value '{input}'"));
    }
    let parsed = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else if s.starts_with('0') && s.len() > 1 {
        u32::from_str_radix(&s[1..], 8)
    } else {
        s.parse::<u32>()
    };
    parsed.map_err(|_| format!("Invalid numeric value '{input}'"))
}

/// Parses command-line arguments (excluding `argv[0]`).
pub fn parse_args<I, S>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args: Vec<String> = args.into_iter().map(Into::into).collect();
    if args.is_empty() {
        return Ok(CliAction::ShowUsage { is_error: true });
    }

    if args.len() == 1 && (args[0] == "--help" || args[0] == "-?") {
        return Ok(CliAction::ShowUsage { is_error: false });
    }

    let mut binary_path: Option<PathBuf> = None;
    let mut use_builtin_signatures = false;
    let mut lib_paths = Vec::new();
    let mut output_format = OutputFormat::Default;
    let mut output_path = None;
    let mut header_size = None;
    let mut thorough_scan = false;
    let mut verbose = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--help" {
            return Ok(CliAction::ShowUsage { is_error: false });
        }

        if let Some(flag) = arg.strip_prefix('-') {
            if flag.len() != 1 {
                return Err(format!("Invalid switch '{arg}'"));
            }

            match flag {
                "s" => use_builtin_signatures = true,
                "t" => thorough_scan = true,
                "v" => verbose = true,
                "l" => {
                    i += 1;
                    let value = args
                        .get(i)
                        .ok_or_else(|| "No path specified for '-l'".to_string())?;
                    lib_paths.push(PathBuf::from(value));
                }
                "f" => {
                    i += 1;
                    let value = args
                        .get(i)
                        .ok_or_else(|| "No output format specified for '-f'".to_string())?;
                    output_format = OutputFormat::parse(value)
                        .ok_or_else(|| format!("Invalid output format '{value}'"))?;
                }
                "h" => {
                    i += 1;
                    let value = args
                        .get(i)
                        .ok_or_else(|| "No header size specified for '-h'".to_string())?;
                    header_size = Some(parse_u32_auto(value)?);
                }
                "o" => {
                    i += 1;
                    let value = args
                        .get(i)
                        .ok_or_else(|| "No path specified for '-o'".to_string())?;
                    output_path = Some(PathBuf::from(value));
                }
                _ => return Err(format!("Invalid switch '{arg}'")),
            }
        } else if binary_path.is_none() {
            binary_path = Some(PathBuf::from(arg));
        } else {
            return Err(format!("Unexpected '{arg}' in command line"));
        }

        i += 1;
    }

    let binary_path = binary_path.ok_or_else(|| "No binary path specified".to_string())?;

    Ok(CliAction::Run(CliConfig {
        binary_path,
        use_builtin_signatures,
        lib_paths,
        output_format,
        output_path,
        header_size,
        thorough_scan,
        verbose,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_args_shows_usage_with_error() {
        let res = parse_args::<_, &str>([]).unwrap();
        assert_eq!(res, CliAction::ShowUsage { is_error: true });
    }

    #[test]
    fn long_help_shows_usage_without_error() {
        let res = parse_args(["--help"]).unwrap();
        assert_eq!(res, CliAction::ShowUsage { is_error: false });
    }

    #[test]
    fn minimal_binary_path_only() {
        let res = parse_args(["game.z64"]).unwrap();
        assert_eq!(
            res,
            CliAction::Run(CliConfig {
                binary_path: PathBuf::from("game.z64"),
                use_builtin_signatures: false,
                lib_paths: vec![],
                output_format: OutputFormat::Default,
                output_path: None,
                header_size: None,
                thorough_scan: false,
                verbose: false,
            })
        );
    }

    #[test]
    fn all_flags_and_multiple_lib_paths() {
        let res = parse_args([
            "sm64.z64",
            "-s",
            "-l",
            "libs/a.sig",
            "-l",
            "libs/libultra.a",
            "-f",
            "splat",
            "-o",
            "symbol_addrs.txt",
            "-h",
            "0x80245000",
            "-t",
            "-v",
        ])
        .unwrap();

        assert_eq!(
            res,
            CliAction::Run(CliConfig {
                binary_path: PathBuf::from("sm64.z64"),
                use_builtin_signatures: true,
                lib_paths: vec![PathBuf::from("libs/a.sig"), PathBuf::from("libs/libultra.a")],
                output_format: OutputFormat::Splat,
                output_path: Some(PathBuf::from("symbol_addrs.txt")),
                header_size: Some(0x8024_5000),
                thorough_scan: true,
                verbose: true,
            })
        );
    }

    #[test]
    fn parses_all_valid_output_formats() {
        for (name, expected) in [
            ("default", OutputFormat::Default),
            ("pj64", OutputFormat::Pj64),
            ("nemu", OutputFormat::Nemu),
            ("armips", OutputFormat::Armips),
            ("n64split", OutputFormat::N64Split),
            ("splat", OutputFormat::Splat),
        ] {
            let res = parse_args(["ram.bin", "-f", name]).unwrap();
            match res {
                CliAction::Run(cfg) => assert_eq!(cfg.output_format, expected),
                _ => panic!("expected Run"),
            }
        }
    }

    #[test]
    fn header_size_supports_hex_decimal_and_octal() {
        assert_eq!(parse_u32_auto("0x80000000").unwrap(), 0x8000_0000);
        assert_eq!(parse_u32_auto("0X1000").unwrap(), 0x1000);
        assert_eq!(parse_u32_auto("4096").unwrap(), 4096);
        assert_eq!(parse_u32_auto("0100").unwrap(), 64);
        assert_eq!(parse_u32_auto("0").unwrap(), 0);
        assert!(parse_u32_auto("notanumber").is_err());
    }

    #[test]
    fn rejects_invalid_options_and_missing_values() {
        assert!(parse_args(["rom.z64", "-x"]).is_err());
        assert!(parse_args(["rom.z64", "-sv"]).is_err());
        assert!(parse_args(["rom.z64", "-f", "unknown"]).is_err());
        assert!(parse_args(["rom.z64", "-f"]).is_err());
        assert!(parse_args(["rom.z64", "-l"]).is_err());
        assert!(parse_args(["rom.z64", "-h"]).is_err());
        assert!(parse_args(["rom.z64", "-o"]).is_err());
        assert!(parse_args(["rom.z64", "extra.z64"]).is_err());
    }
}
