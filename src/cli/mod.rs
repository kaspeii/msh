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
    /// Connect with clipboard support or use plain OpenSSH with --ssh
    Connect(ConnectArgs),
    /// Manage tab completion for Bash, Fish, PowerShell, or CMD with Clink
    #[command(args_conflicts_with_subcommands = true)]
    Completion {
        #[command(subcommand)]
        action: Option<completion::Action>,
        /// Print the script for this shell (shorthand for print SHELL)
        shell: Option<crate::completion::Shell>,
    },
    #[command(name = "__complete", hide = true)]
    Complete {
        /// Read NUL-delimited completion words from standard input.
        #[arg(long, conflicts_with = "words")]
        stdin: bool,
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

/// Shared options for explicit connect and the host shorthand.
#[derive(Args)]
struct ConnectArgs {
    host: Option<String>,
    user: Option<String>,
    /// Open a regular OpenSSH session without msh-remote or clipboard access
    #[arg(long, conflicts_with_all = ["trust", "remote_package"])]
    ssh: bool,
    /// Confirm the server fingerprint for this session only, with or without --ssh
    #[arg(long, conflicts_with = "trust")]
    force: bool,
    /// Allow msh-remote to read the local clipboard during this session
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
    /// Check profile data, key pairs, and OpenSSH integration
    Check,
    /// Repair recoverable profile files without contacting servers
    Repair,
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
    /// Rotate one account, keeping its previous identities as fallbacks
    Regen {
        account: Option<String>,
        #[arg(long)]
        no_passphrase: bool,
    },
    /// List known remote installations for all keys or a selected ID
    Installations { id: Option<String> },
    /// Record a known authorization without connecting
    Record {
        /// Full key ID or a unique hexadecimal prefix
        #[arg(long)]
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
    },
    /// Remove an installation record without connecting
    Forget {
        /// Select an archived installation using [hostname]:port
        #[arg(long)]
        endpoint: Option<String>,
        /// Full key ID or a unique hexadecimal prefix
        #[arg(long)]
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
    },
    /// Update installation records from remote authorized_keys
    Sync {
        host: Option<String>,
        user: Option<String>,
        #[arg(long, conflicts_with_all = ["host", "user"])]
        all: bool,
    },
    /// Print the remote account's authorized_keys file over SSH
    Authorized {
        host: Option<String>,
        user: Option<String>,
    },
    /// Bind a local key with --key ID or --from USER@HOST
    Bind {
        /// Make this the first identity, preserving the order of the others
        #[arg(long)]
        primary: bool,
        /// Use the primary key of another account
        #[arg(long, conflicts_with = "key")]
        from: Option<String>,
        /// Full key ID or a unique hexadecimal prefix
        #[arg(long)]
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
    },
    /// Unlink the primary or selected key without revoking remote access
    Unbind {
        /// Full key ID or a unique hexadecimal prefix
        #[arg(long)]
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
    },
    /// Add a public key to a remote account's authorized_keys file
    Install {
        /// Full key ID or a unique hexadecimal prefix
        #[arg(long)]
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
    },
    /// Remove a public key from a remote account's authorized_keys file
    Revoke {
        /// Full key ID or a unique hexadecimal prefix
        #[arg(long)]
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Generate an unbound Ed25519 key and print its ID
    Add {
        #[arg(long, default_value = "")]
        comment: String,
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Copy an existing private key and its matching public key into msh
    Import {
        private: Option<String>,
        public: Option<String>,
    },
    /// List saved keys, their algorithms, and the accounts that use them
    Ls,
    /// Show the primary key of HOST or USER@HOST, or inspect a key by ID
    Show { target: Option<String> },
    /// Print the OpenSSH public key for HOST, USER@HOST or ID
    Pub { target: Option<String> },
    /// Change the private key passphrase for HOST, USER@HOST or ID
    Passphrase { target: Option<String> },
    /// Edit the public file comment without changing the key ID
    Comment { target: String, comment: String },
    /// Delete an unassigned key pair without revoking remote access
    Rm {
        id: Option<String>,
        #[arg(long)]
        yes: bool,
        /// Retain records of potentially authorized keys after removing their local pairs
        #[arg(long)]
        force: bool,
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
        /// Test every saved account without interactive prompts
        #[arg(long, conflicts_with_all = ["host", "user", "key"])]
        all: bool,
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
        /// Keep installation records for accounts removed from the profile
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum RemoteCommand {
    /// Install msh-remote and pair this client with the remote account
    Install(RemoteArgs),
    /// Update the remote clipboard helper for one account or all paired accounts
    Update {
        #[command(flatten)]
        args: RemoteArgs,
        /// Update all accounts paired with this profile without prompting
        #[arg(long, conflicts_with_all = ["host", "user"])]
        all: bool,
    },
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
        /// Keep installation records for the removed account
        #[arg(long)]
        force: bool,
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
        Command::Complete { stdin, words } => {
            let words = if stdin {
                crate::completion::read_clink_words()?
            } else {
                words
            };
            crate::completion::complete(Cli::command(), &Store::open()?.read()?, words)
        }
        Command::Host { command } => host::run(&Store::open()?, prompt, command),
        Command::Key { command } => key::run(&Store::open()?, prompt, command),
        Command::Config { command } => match command {
            ConfigCommand::Check => Store::open()?.check_config(false),
            ConfigCommand::Repair => Store::open()?.check_config(true),
            ConfigCommand::Preview => {
                let store = Store::open()?;
                crate::output::outln!(
                    "# User configuration: {}",
                    store.ssh_dir()?.join("config").display()
                )?;
                crate::output::out!("{}", store.preview_config()?)?;
                Ok(())
            }
            ConfigCommand::Enable => Store::open()?.set_integration(true),
            ConfigCommand::Disable => Store::open()?.set_integration(false),
        },
    }
}

pub(crate) fn table<const COLUMNS: usize>(
    header: [&str; COLUMNS],
    rows: impl IntoIterator<Item = [String; COLUMNS]>,
) -> Result<()> {
    let rows = std::iter::once(header.map(str::to_owned)).chain(rows);
    if !io::stdout().is_terminal() {
        for row in rows {
            crate::output::outln!("{}", row.join("\t"))?;
        }
        return Ok(());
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
                crate::output::outln!("{field}")?;
            } else {
                crate::output::out!("{field:<width$}  ", width = widths[index])?;
            }
        }
    }
    Ok(())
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
