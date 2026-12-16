use std::process::ExitCode;

use rust64sym::cli::{parse_args, CliAction, USAGE};
use rust64sym::execute;

fn main() -> ExitCode {
    match parse_args(std::env::args().skip(1)) {
        Ok(CliAction::ShowUsage { is_error }) => {
            print!("{USAGE}");
            if is_error {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Ok(CliAction::Run(config)) => match execute(&config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("Error: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}
