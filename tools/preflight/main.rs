// Compile these crates for each target without requiring a desktop or SSH server.
use arboard as _;
use clap as _;
use clap_complete as _;
use dialoguer as _;
use directories as _;
use getrandom as _;
use serde as _;
use ssh_key as _;
use tempfile as _;
use toml as _;
#[cfg(windows)]
use windows_sys as _;

fn main() {
    println!("msh dependency preflight built and linked");
}
