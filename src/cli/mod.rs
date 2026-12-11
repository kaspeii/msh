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
    Connect(ConnectArgs),
    Completion {
        shell: crate::completion::Shell,
    },
    #[command(name = "__complete", hide = true)]
    Complete {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        words: Vec<String>,
    },
    #[command(visible_alias = "h")]
    Host {
        #[command(subcommand)]
        command: HostCommand,
    },
    #[command(visible_alias = "u")]
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
    #[command(visible_alias = "k")]
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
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
    Preview,
    Enable,
    Disable,
}

#[derive(Subcommand)]
enum KeyCommand {
    Install {
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
    },
    Revoke {
        key: Option<String>,
        host: Option<String>,
        user: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    Add {
        name: Option<String>,
        #[arg(long)]
        no_passphrase: bool,
    },
    Import {
        name: Option<String>,
        private: Option<String>,
        public: Option<String>,
    },
    Ls,
    Show {
        name: Option<String>,
    },
    Pub {
        name: Option<String>,
    },
    Passphrase {
        name: Option<String>,
    },
    Rename {
        name: Option<String>,
        new: Option<String>,
    },
    Rm {
        name: Option<String>,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum HostCommand {
    Remote {
        #[command(subcommand)]
        command: RemoteCommand,
    },
    Test {
        host: Option<String>,
        user: Option<String>,
        #[arg(long)]
        key: Option<String>,
    },
    Trust {
        host: Option<String>,
        #[arg(long)]
        fingerprint: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    Add(HostAdd),
    Ls,
    Show {
        name: Option<String>,
    },
    Edit {
        name: Option<String>,
        #[arg(long)]
        hostname: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
    },
    Rename {
        name: Option<String>,
        new: Option<String>,
    },
    Rm {
        name: Option<String>,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RemoteCommand {
    Install(RemoteArgs),
    Update(RemoteArgs),
    Remove(RemoteArgs),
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
    #[arg(long, conflicts_with_all = ["user", "no_key", "key", "no_passphrase"])]
    no_user: bool,
    #[arg(long)]
    key: Option<String>,
    #[arg(long, conflicts_with_all = ["key", "no_key"])]
    no_passphrase: bool,
}

#[derive(Subcommand)]
enum UserCommand {
    Keys {
        host: Option<String>,
        user: Option<String>,
    },
    Add {
        host: Option<String>,
        user: Option<String>,
    },
    Ls {
        host: Option<String>,
    },
    Rm {
        host: Option<String>,
        user: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    Default {
        host: Option<String>,
        user: Option<String>,
        #[arg(long, conflicts_with = "user")]
        clear: bool,
    },
    Bind {
        host: Option<String>,
        user: Option<String>,
        key: Option<String>,
    },
    Unbind {
        host: Option<String>,
        user: Option<String>,
        key: Option<String>,
    },
}

pub(crate) fn run() -> Result<()> {
    let args = Cli::parse();
    let prompt = Prompt::new(args.interactive, args.non_interactive)?;
    let store = Store::open()?;
    match args.command {
        Command::Connect(args) => connect::run(&store, prompt, args),
        Command::Shorthand(words) => {
            let args = ShorthandArgs::try_parse_from(
                std::iter::once("msh").chain(words.iter().map(String::as_str)),
            )?;
            connect::run(&store, prompt, args.connect)
        }
        Command::Completion { shell } => {
            print!("{}", crate::completion::script(shell));
            Ok(())
        }
        Command::Complete { words } => {
            crate::completion::complete(Cli::command(), &store.read()?, words)
        }
        Command::Host { command } => host::run(&store, prompt, command),
        Command::User { command } => user::run(&store, prompt, command),
        Command::Key { command } => key::run(&store, prompt, command),
        Command::Config { command } => match command {
            ConfigCommand::Preview => {
                println!(
                    "# User configuration: {}",
                    store.ssh_dir()?.join("config").display()
                );
                print!("{}", store.preview_config()?);
                Ok(())
            }
            ConfigCommand::Enable => store.set_integration(true),
            ConfigCommand::Disable => store.set_integration(false),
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
