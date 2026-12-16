use std::process::ExitCode;

fn main() -> ExitCode {
    match rust64sym::cli::parse_args(std::env::args().skip(1)) {
        Ok(rust64sym::cli::CliAction::ShowUsage { is_error }) => {
            print!("{}", rust64sym::cli::USAGE);
            if is_error {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Ok(rust64sym::cli::CliAction::Run(_config)) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}
