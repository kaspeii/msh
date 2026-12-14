mod access;
mod cli;
mod completion;
mod diagnostics;
mod integration;
mod keys;
mod model;
mod output;
mod permissions;
mod process;
mod remote;
mod session;
mod ssh;
mod store;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> std::process::ExitCode {
    match cli::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) if error.is::<output::Closed>() => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("msh: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
