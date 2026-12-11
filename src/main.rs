mod cli;
mod completion;
mod integration;
mod keys;
mod model;
mod permissions;
mod remote;
mod session;
mod ssh;
mod store;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> std::process::ExitCode {
    match cli::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("msh: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
