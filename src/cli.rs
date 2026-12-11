use crate::{Result, model, model::DefaultSource, store::Store};
use clap::{Args, Parser, Subcommand};
use dialoguer::{Confirm, Input, Select};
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
}

#[derive(Subcommand)]
enum HostCommand {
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

#[derive(Args)]
struct HostAdd {
    name: Option<String>,
    hostname: Option<String>,
    user: Option<String>,
    #[arg(value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    positional_port: Option<u16>,
    #[arg(long, conflicts_with = "positional_port", value_parser = clap::value_parser!(u16).range(1..))]
    port: Option<u16>,
    #[arg(long)]
    no_key: bool,
    #[arg(long, conflicts_with_all = ["user", "no_key"])]
    no_user: bool,
}

#[derive(Subcommand)]
enum UserCommand {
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
}

#[derive(Clone, Copy)]
struct Prompt {
    available: bool,
    force_optional: bool,
}

impl Prompt {
    fn new(interactive: bool, non_interactive: bool) -> Result<Self> {
        let terminal = io::stdin().is_terminal() && io::stderr().is_terminal();
        if interactive && !terminal {
            return Err("--interactive requires a terminal on stdin and stderr".into());
        }
        Ok(Self {
            available: terminal && !non_interactive,
            force_optional: interactive,
        })
    }

    fn required(self, supplied: Option<String>, label: &str) -> Result<String> {
        match supplied {
            Some(value) => Ok(value),
            None if self.available => Ok(Input::new().with_prompt(label).interact_text()?),
            None => Err(format!("missing required argument: {label}").into()),
        }
    }

    fn with_default<T>(
        self,
        supplied: Option<T>,
        label: &str,
        default: T,
        missing_required: bool,
    ) -> Result<T>
    where
        T: Clone + std::str::FromStr + ToString,
        T::Err: std::fmt::Display,
    {
        match supplied {
            Some(value) => Ok(value),
            None if self.available && (missing_required || self.force_optional) => Ok(Input::new()
                .with_prompt(label)
                .default(default)
                .interact_text()?),
            None => Ok(default),
        }
    }

    fn confirm(self, yes: bool, question: String) -> Result<bool> {
        if yes {
            return Ok(true);
        }
        if !self.available {
            return Err("this operation requires --yes outside an interactive terminal".into());
        }
        Ok(Confirm::new().with_prompt(question).interact()?)
    }

    fn choose_user(self, host: &model::Host) -> Result<Option<String>> {
        if host.users.is_empty() {
            return Err("host has no users".into());
        }
        if !self.available {
            return Err("missing required argument: user".into());
        }
        let users: Vec<_> = host.users.iter().collect();
        let selected = Select::new()
            .with_prompt("SSH user")
            .items(&users)
            .interact_opt()?;
        Ok(selected.map(|index| users[index].to_owned()))
    }
}

pub(crate) fn run() -> Result<()> {
    let args = Cli::parse();
    let prompt = Prompt::new(args.interactive, args.non_interactive)?;
    let store = Store::open()?;
    match args.command {
        Command::Host { command } => run_host(&store, prompt, command),
        Command::User { command } => run_user(&store, prompt, command),
    }
}

fn name(prompt: Prompt, value: Option<String>, label: &str) -> Result<String> {
    model::entity_name(&prompt.required(value, label)?)
}

fn user(prompt: Prompt, value: Option<String>) -> Result<String> {
    model::login(&prompt.required(value, "user")?)
}

fn run_host(store: &Store, prompt: Prompt, command: HostCommand) -> Result<()> {
    match command {
        HostCommand::Add(args) => add_host(store, prompt, args),
        HostCommand::Ls => {
            println!("NAME\tHOSTNAME\tUSER\tPORT");
            for (name, host) in store.read()?.hosts {
                let user = host.effective_user().map_or("-", |(user, _)| user);
                println!("{name}\t{}\t{user}\t{}", host.hostname, host.port);
            }
            Ok(())
        }
        HostCommand::Show { name: value } => {
            let name = name(prompt, value, "name")?;
            let state = store.read()?;
            let host = state.host(&name)?;
            println!("Name: {name}");
            println!("Hostname: {}", host.hostname);
            println!("Port: {}", host.port);
            match host.effective_user() {
                Some((user, DefaultSource::Assigned)) => {
                    println!("Default user: {user} (assigned)")
                }
                Some((user, DefaultSource::OnlyUser)) => {
                    println!("Default user: {user} (only user)")
                }
                None => println!("Default user: -"),
            }
            for user in &host.users {
                println!("User: {user}");
            }
            Ok(())
        }
        HostCommand::Edit {
            name: value,
            hostname,
            port,
        } => {
            let name = name(prompt, value, "name")?;
            let snapshot = store.read()?;
            let current = snapshot.host(&name)?;
            if hostname.is_none() && port.is_none() && !prompt.available {
                return Err("provide --hostname or --port".into());
            }
            let edit_interactively = prompt.available
                && (prompt.force_optional || (hostname.is_none() && port.is_none()));
            let hostname = if edit_interactively {
                Some(prompt.with_default(hostname, "hostname", current.hostname.clone(), true)?)
            } else {
                hostname
            }
            .as_deref()
            .map(model::hostname)
            .transpose()?;
            let port = if edit_interactively {
                Some(prompt.with_default(port, "port", current.port, true)?)
            } else {
                port
            };
            store.update(|state| {
                let host = state.host_mut(&name)?;
                if edit_interactively
                    && (host.hostname != current.hostname || host.port != current.port)
                {
                    return Err("host endpoint changed while editing; retry the command".into());
                }
                if let Some(hostname) = hostname {
                    host.hostname = hostname;
                }
                if let Some(port) = port {
                    host.port = port;
                }
                Ok(())
            })
        }
        HostCommand::Rename { name: value, new } => {
            let name = name(prompt, value, "name")?;
            let new = model::entity_name(&prompt.required(new, "new name")?)?;
            store.update(|state| {
                state.host(&name)?;
                if name == new {
                    return Ok(());
                }
                if state.hosts.contains_key(&new) {
                    return Err(format!("host '{new}' already exists").into());
                }
                let host = state.hosts.remove(&name).ok_or("host disappeared")?;
                state.hosts.insert(new, host);
                Ok(())
            })
        }
        HostCommand::Rm { name: value, yes } => {
            let name = name(prompt, value, "name")?;
            store.read()?.host(&name)?;
            if !prompt.confirm(yes, format!("Remove host '{name}' and its local users?"))? {
                return Err("cancelled".into());
            }
            store.update(|state| {
                state.host(&name)?;
                state.hosts.remove(&name);
                Ok(())
            })
        }
    }
}

fn add_host(store: &Store, prompt: Prompt, args: HostAdd) -> Result<()> {
    let missing_required = args.name.is_none() || args.hostname.is_none();
    let name = name(prompt, args.name, "name")?;
    let hostname = model::hostname(&prompt.required(args.hostname, "hostname")?)?;
    let user = if args.no_user {
        None
    } else {
        let user =
            prompt.with_default(args.user, "user", String::from("root"), missing_required)?;
        Some(model::login(&user)?)
    };
    let port = prompt.with_default(
        args.port.or(args.positional_port),
        "port",
        22,
        missing_required,
    )?;
    if !args.no_key && !args.no_user {
        return Err("key generation is pending; use --no-key to add a host without a key".into());
    }
    store.update(|state| {
        if state.hosts.contains_key(&name) {
            return Err(format!("host '{name}' already exists").into());
        }
        state
            .hosts
            .insert(name, model::Host::new(hostname, port, user));
        Ok(())
    })
}

fn run_user(store: &Store, prompt: Prompt, command: UserCommand) -> Result<()> {
    match command {
        UserCommand::Add { host, user: value } => {
            let host = name(prompt, host, "host")?;
            let user = user(prompt, value)?;
            store.update(|state| state.host_mut(&host)?.add_user(user))
        }
        UserCommand::Ls { host } => {
            let host = name(prompt, host, "host")?;
            let state = store.read()?;
            let host = state.host(&host)?;
            println!("USER\tDEFAULT");
            for user in &host.users {
                let label = match host.effective_user() {
                    Some((name, DefaultSource::Assigned)) if name == user => "assigned",
                    Some((name, DefaultSource::OnlyUser)) if name == user => "only user",
                    _ => "-",
                };
                println!("{user}\t{label}");
            }
            Ok(())
        }
        UserCommand::Rm {
            host,
            user: value,
            yes,
        } => {
            let host = name(prompt, host, "host")?;
            let user = user(prompt, value)?;
            store.read()?.host(&host)?.require_user(&user)?;
            if !prompt.confirm(yes, format!("Remove local user '{user}' from '{host}'?"))? {
                return Err("cancelled".into());
            }
            store.update(|state| state.host_mut(&host)?.remove_user(&user))
        }
        UserCommand::Default { host, user, clear } => {
            let host = name(prompt, host, "host")?;
            let selected = match (clear, user) {
                (true, _) => None,
                (false, Some(user)) => Some(model::login(&user)?),
                (false, None) => Some(
                    prompt
                        .choose_user(store.read()?.host(&host)?)?
                        .ok_or("cancelled")?,
                ),
            };
            store.update(|state| state.host_mut(&host)?.set_default(selected))
        }
    }
}
