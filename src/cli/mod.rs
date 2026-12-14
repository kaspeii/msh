mod completion;
mod connect;
mod host;
mod key;
mod prompt;
mod user;

use crate::{Result, store::Store};
use clap::{Args, CommandFactory, Parser, Subcommand};
use prompt::Prompt;
use std::io::{self, IsTerminal};

#[derive(Parser)]
#[command(version, about = "Manage SSH hosts, accounts, and keys")]
struct Cli {
    #[arg(long, global = true, conflicts_with = "non_interactive")]
    interactive: bool,
    #[arg(long, global = true)]
    non_interactive: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Open an interactive SSH session with clipboard support
    Connect(ConnectArgs),
    /// Manage tab completion for Bash, Fish, or PowerShell
    #[command(args_conflicts_with_subcommands = true)]
    Completion {
        #[command(subcommand)]
        action: Option<completion::Action>,
        /// Print the script for this shell (shorthand for print SHELL)
        shell: Option<crate::completion::Shell>,
    },
    #[command(name = "__complete", hide = true)]
    Complete {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        words: Vec<String>,
    },
    /// Manage saved hosts and test SSH connections
    #[command(visible_alias = "h")]
    Host {
        #[command(subcommand)]
        command: HostCommand,
    },
    /// Manage SSH keys and authorize them on remote hosts
    #[command(visible_alias = "k")]
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Control how OpenSSH uses the hosts and keys saved in msh
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    #[command(external_subcommand)]
    Shorthand(Vec<String>),
}

#[derive(Args)]
struct ConnectArgs {
    host: Option<String>,
    user: Option<String>,
    #[arg(long)]
    trust: bool,
    #[arg(long)]
    remote_package: Option<std::path::PathBuf>,
}

#[derive(Parser)]
struct ShorthandArgs {
    #[command(flatten)]
    connect: ConnectArgs,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Preview the generated OpenSSH configuration without changing files
    Preview,
    /// Add an Include directive so OpenSSH can use saved host aliases
    Enable,
    /// Remove the msh Include directive while keeping all saved hosts
    Disable,
}

/// Commands for local keys and the SSH accounts that use them.
#[derive(Subcommand)]
enum KeyCommand {
    /// Print the remote account's authorized_keys file over SSH
    Authorized {
        host: Option<String>,
        user: Option<String>,
    },
    /// Assign a local key to a login without installing it remotely
    Bind {
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
    },
    /// Unlink a local key from a login without revoking remote access
    Unbind {
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
    },
    /// Add a public key to a remote account's authorized_keys file
    Install {
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
    },
    /// Remove a public key from a remote account's authorized_keys file
    Revoke {
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Generate a new Ed25519 key pair and save it under a name
    Add {
        name: Option<String>,
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Copy an existing private key and its matching public key into msh
    Import {
        name: Option<String>,
        private: Option<String>,
        public: Option<String>,
    },
    /// List saved keys, their algorithms, and the accounts that use them
    Ls,
    /// Show a key's fingerprint, file paths, and assigned accounts
    Show { name: Option<String> },
    /// Print the public key in OpenSSH format for sharing
    Pub { name: Option<String> },
    /// Set, change, or remove the passphrase protecting a private key
    Passphrase { name: Option<String> },
    /// Rename a saved key and update its local account assignments
    Rename {
        name: Option<String>,
        new: Option<String>,
    },
    /// Delete an unassigned key pair without revoking remote access
    Rm {
        name: Option<String>,
        #[arg(long)]
        yes: bool,
    },
}

/// Commands for saved SSH endpoints and the logins associated with them.
#[derive(Subcommand)]
enum HostCommand {
    /// Manage the saved logins for a host
    #[command(visible_alias = "u")]
    User {
        #[command(subcommand)]
        command: HostUserCommand,
    },
    /// Manage the msh-remote clipboard helper on a remote account
    Remote {
        #[command(subcommand)]
        command: RemoteCommand,
    },
    /// Test SSH access to a host, optionally with a specific key
    Test {
        host: Option<String>,
        user: Option<String>,
        #[arg(long)]
        key: Option<String>,
    },
    /// Save a server key in known_hosts after checking its fingerprint
    Trust {
        host: Option<String>,
        #[arg(long)]
        fingerprint: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Save a host and optionally set up a login and SSH key
    Add(HostAdd),
    /// List saved hosts with their addresses, default users, and ports
    Ls,
    /// Show connection settings, login names, and stored fingerprints
    Show { name: Option<String> },
    /// Change the hostname or SSH port of a saved host
    Edit {
        name: Option<String>,
        #[arg(long)]
        hostname: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
    },
    /// Change a host's local alias without changing its address
    Rename {
        name: Option<String>,
        new: Option<String>,
    },
    /// Remove a saved host and its local account settings
    Rm {
        name: Option<String>,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RemoteCommand {
    /// Install msh-remote and pair this client with the remote account
    Install(RemoteArgs),
    /// Update the remote clipboard helper for the selected account
    Update(RemoteArgs),
    /// Uninstall the remote helper and remove its local pairing
    Remove(RemoteArgs),
    /// Check whether msh-remote is installed and report its version
    Status(RemoteArgs),
}

#[derive(Args)]
struct RemoteArgs {
    host: Option<String>,
    user: Option<String>,
    #[arg(long)]
    remote_package: Option<std::path::PathBuf>,
    #[arg(long)]
    yes: bool,
}

/// Arguments for creating a host, with an optional initial login and key.
#[derive(Args)]
struct HostAdd {
    name: Option<String>,
    hostname: Option<String>,
    user: Option<String>,
    #[arg(value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    positional_port: Option<u16>,
    #[arg(long, conflicts_with = "positional_port", value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    #[arg(long, conflicts_with = "key")]
    no_key: bool,
    /// Add the host without an initial login
    #[arg(long, conflicts_with_all = ["user", "default", "no_key", "key", "no_passphrase"])]
    no_user: bool,
    /// Set USER as the explicit default for the new host
    #[arg(long, requires = "user")]
    default: bool,
    #[arg(long)]
    key: Option<String>,
    #[arg(long, conflicts_with_all = ["key", "no_key"])]
    no_passphrase: bool,
}

/// Operations on the logins saved under a single host.
#[derive(Subcommand)]
enum HostUserCommand {
    /// Save a login name locally for an existing host
    Add {
        host: Option<String>,
        user: Option<String>,
        /// Assign an existing local key to the new login
        #[arg(long)]
        key: Option<String>,
    },
    /// List saved logins, their keys, and the default for a host
    Show { host: Option<String> },
    /// Forget a saved login without deleting the remote account
    #[command(visible_alias = "remove")]
    Rm {
        host: Option<String>,
        user: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Set or clear the default login for a saved host
    Default {
        host: Option<String>,
        user: Option<String>,
        #[arg(long, conflicts_with = "user")]
        clear: bool,
    },
}

pub(crate) fn run() -> Result<()> {
    let args = Cli::parse();
    let prompt = Prompt::new(args.interactive, args.non_interactive)?;
    match args.command {
        Command::Connect(args) => connect::run(&Store::open()?, prompt, args),
        Command::Shorthand(words) => {
            let args = ShorthandArgs::try_parse_from(
                std::iter::once("msh").chain(words.iter().map(String::as_str)),
            )?;
            connect::run(&Store::open()?, prompt, args.connect)
        }
        Command::Completion { action, shell } => completion::run(prompt, action, shell),
        Command::Complete { words } => {
            crate::completion::complete(Cli::command(), &Store::open()?.read()?, words)
        }
        Command::Host { command } => host::run(&Store::open()?, prompt, command),
        Command::Key { command } => key::run(&Store::open()?, prompt, command),
        Command::Config { command } => match command {
            ConfigCommand::Preview => {
                let store = Store::open()?;
                println!(
                    "# User configuration: {}",
                    store.ssh_dir()?.join("config").display()
                );
                print!("{}", store.preview_config()?);
                Ok(())
            }
            ConfigCommand::Enable => Store::open()?.set_integration(true),
            ConfigCommand::Disable => Store::open()?.set_integration(false),
        },
    }
}

fn table<const COLUMNS: usize>(
    header: [&str; COLUMNS],
    rows: impl IntoIterator<Item = [String; COLUMNS]>,
) {
    let rows = std::iter::once(header.map(str::to_owned)).chain(rows);
    if !io::stdout().is_terminal() {
        for row in rows {
            println!("{}", row.join("\t"));
        }
        return;
    }
    let rows: Vec<_> = rows.collect();
    let mut widths = [0; COLUMNS];
    for row in &rows {
        for (width, field) in widths.iter_mut().zip(row) {
            *width = (*width).max(field.chars().count());
        }
    }
    for row in rows {
        for (index, field) in row.iter().enumerate() {
            if index + 1 == COLUMNS {
                println!("{field}");
            } else {
                print!("{field:<width$}  ", width = widths[index]);
            }
        }
    }
}

#[test]
fn help_describes_every_visible_command() {
    fn check(mut group: clap::Command) {
        let help = group.render_long_help().to_string();
        for command in group.get_subcommands().filter(|cmd| !cmd.is_hide_set()) {
            let name = command.get_name();
            let about = command
                .get_about()
                .unwrap_or_else(|| panic!("missing help for {name}"))
                .to_string();
            assert!(!about.trim().is_empty());
            assert!(
                help.lines().any(|line| {
                    line.trim_start()
                        .strip_prefix(name)
                        .is_some_and(|rest| rest.trim_start().starts_with(&about))
                }),
                "missing description for {name} in {help}"
            );
            if name != "help" && command.has_subcommands() {
                check(command.clone());
            }
        }
    }
    check(Cli::command());
}
