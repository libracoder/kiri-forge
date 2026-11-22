//! `kiri-forge`: Kiri Forge as a command-line tool.

mod check;

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const COMMIT: &str = env!("KIRI_FORGE_GIT_COMMIT");
const LONG_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("KIRI_FORGE_GIT_COMMIT"), ")");

#[derive(Parser, Debug)]
#[command(name = "kiri-forge", about = "Build and check Dockerfiles with Kiri Forge", version = LONG_VERSION)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Parse a Dockerfile and run the lint rules (no network, reads only the Dockerfile)
    Check {
        /// Dockerfile to read, or `-` for stdin (default: CONTEXT/Dockerfile)
        #[arg(short = 'f', long = "file", value_name = "PATH")]
        file: Option<PathBuf>,
        /// Output format
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Build context folder
        #[arg(default_value = ".")]
        context: PathBuf,
    },
    /// Print the version
    Version,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Format {
    Text,
    Json,
}

fn main() -> ExitCode {
    // The sealed planner runs this same binary with a hidden first argument.
    if std::env::args_os().nth(1).is_some_and(|a| a == kiri_forge::isolate::SERVE_ARG) {
        kiri_forge::isolate::serve();
    }
    match Cli::parse().command {
        Command::Version => {
            use std::io::Write;
            match writeln!(std::io::stdout(), "kiri-forge {VERSION} ({COMMIT})") {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(2),
            }
        }
        Command::Check { file, format, context } => check::run(file, &context, format),
    }
}
