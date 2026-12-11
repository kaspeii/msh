use crate::{
    Result,
    keys::{self, PreparedKey},
    model,
    model::DefaultSource,
    remote, session,
    ssh::{self, Target},
    store::Store,
};
use clap::{Args, CommandFactory, Parser, Subcommand};
use dialoguer::{Confirm, Input, Select};
use std::io::{self, IsTerminal, Write};
use std::path::Path;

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
            .default(0)
            .interact_opt()?;
        Ok(selected.map(|index| users[index].to_owned()))
    }
}

pub(crate) fn run() -> Result<()> {
    let args = Cli::parse();
    let prompt = Prompt::new(args.interactive, args.non_interactive)?;
    let store = Store::open()?;
    match args.command {
        Command::Connect(args) => run_connect(&store, prompt, args),
        Command::Shorthand(words) => {
            let args = ShorthandArgs::try_parse_from(
                std::iter::once("msh").chain(words.iter().map(String::as_str)),
            )?;
            run_connect(&store, prompt, args.connect)
        }
        Command::Completion { shell } => {
            print!("{}", crate::completion::script(shell));
            Ok(())
        }
        Command::Complete { words } => {
            crate::completion::complete(Cli::command(), &store.read()?, words)
        }
        Command::Host { command } => run_host(&store, prompt, command),
        Command::User { command } => run_user(&store, prompt, command),
        Command::Key { command } => run_key(&store, prompt, command),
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

fn name(prompt: Prompt, value: Option<String>, label: &str) -> Result<String> {
    model::entity_name(&prompt.required(value, label)?)
}

fn user(prompt: Prompt, value: Option<String>) -> Result<String> {
    model::login(&prompt.required(value, "user")?)
}

fn run_host(store: &Store, prompt: Prompt, command: HostCommand) -> Result<()> {
    match command {
        HostCommand::Remote { command } => {
            let (action, args) = match command {
                RemoteCommand::Install(args) => ("install", args),
                RemoteCommand::Update(args) => ("update", args),
                RemoteCommand::Remove(args) => ("remove", args),
                RemoteCommand::Status(args) => ("status", args),
            };
            let host = name(prompt, args.host, "host")?;
            let state = store.read()?;
            let target = target(store, &state, prompt, host, args.user)?;
            if action == "remove"
                && !prompt.confirm(
                    args.yes,
                    format!("Remove msh-remote for {}@{}?", target.user, target.hostname),
                )?
            {
                return Err("cancelled".into());
            }
            session::lifecycle(store, &target, action, args.remote_package.as_deref())
        }
        HostCommand::Add(args) => add_host(store, prompt, args),
        HostCommand::Test { host, user, key } => {
            let host = name(prompt, host, "host")?;
            let state = store.read()?;
            let target = target(store, &state, prompt, host, user)?;
            if let Some(key) = key {
                let key = model::entity_name(&key)?;
                let kind = state.require_key(&key)?;
                return target.test_key(&kind.private_file(&store.key_dir(&key)));
            }
            let mut command = target.command()?;
            command.arg("-T");
            target.destination(&mut command);
            ssh::require_success(command.arg("true").status()?)
        }
        HostCommand::Trust {
            host,
            fingerprint,
            yes,
        } => {
            let name = name(prompt, host, "host")?;
            let fingerprint = prompt.required(fingerprint, "verified SHA256 fingerprint")?;
            if !fingerprint.starts_with("SHA256:") || fingerprint.len() != 50 {
                return Err("supply the verified SHA256 fingerprint".into());
            }
            let state = store.read()?;
            let host = state.host(&name)?;
            if !prompt.confirm(
                yes,
                format!(
                    "Update known_hosts for {}:{} with {fingerprint}?",
                    host.hostname, host.port
                ),
            )? {
                return Err("cancelled".into());
            }
            ssh::trust_host(store, host, &fingerprint)
        }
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
                let keys = host
                    .bindings
                    .get(user)
                    .into_iter()
                    .flatten()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "User: {user}{}",
                    if keys.is_empty() {
                        String::new()
                    } else {
                        format!(" ({keys})")
                    }
                );
            }
            for fingerprint in ssh::known_fingerprints(store, host)? {
                println!("Server fingerprint: {fingerprint}");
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
    let existing = args.key.as_deref().map(model::entity_name).transpose()?;
    let generate = existing.is_none() && !args.no_key && !args.no_user;
    if generate {
        require_key_terminal(prompt, args.no_passphrase)?;
    }
    store.transact(|state, changes| {
        if state.hosts.contains_key(&name) {
            return Err(format!("host '{name}' already exists").into());
        }
        let mut host = model::Host::new(hostname, port, user.clone());
        let key = if generate {
            require_new_key(state, &name)?;
            let prepared = PreparedKey::generate(&store.key_root(), &name, args.no_passphrase)?;
            state.keys.insert(name.clone(), prepared.kind);
            changes.install = Some((name.clone(), prepared));
            Some(name.clone())
        } else {
            existing
        };
        if let (Some(key), Some(user)) = (key, user) {
            state.require_key(&key)?;
            host.bind(&user, key)?;
        }
        state.hosts.insert(name, host);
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
        UserCommand::Keys { host, user } => {
            let host = name(prompt, host, "host")?;
            let state = store.read()?;
            let target = target(store, &state, prompt, host, user)?;
            let mut session = remote::KeySession::start(&target, false)?;
            let contents = session.snapshot()?;
            session.finish(None)?;
            io::stdout().write_all(&contents)?;
            Ok(())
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
        UserCommand::Bind {
            host,
            user: login,
            key,
        } => {
            let host = name(prompt, host, "host")?;
            let user = user(prompt, login)?;
            let key = name(prompt, key, "key")?;
            store.update(|state| {
                state.require_key(&key)?;
                state.host_mut(&host)?.bind(&user, key)
            })
        }
        UserCommand::Unbind {
            host,
            user: login,
            key,
        } => {
            let host = name(prompt, host, "host")?;
            let user = user(prompt, login)?;
            let key = name(prompt, key, "key")?;
            store.update(|state| state.host_mut(&host)?.unbind(&user, &key))
        }
    }
}

fn require_key_terminal(prompt: Prompt, no_passphrase: bool) -> Result<()> {
    if !no_passphrase && !prompt.available {
        return Err("key generation requires a terminal or explicit --no-passphrase".into());
    }
    Ok(())
}

fn require_new_key(state: &model::State, name: &str) -> Result<()> {
    if state.keys.contains_key(name) {
        return Err(format!("key '{name}' already exists").into());
    }
    Ok(())
}

fn run_key(store: &Store, prompt: Prompt, command: KeyCommand) -> Result<()> {
    match command {
        KeyCommand::Add {
            name: key,
            no_passphrase,
        } => {
            let key = name(prompt, key, "key")?;
            require_key_terminal(prompt, no_passphrase)?;
            store.transact(|state, changes| {
                require_new_key(state, &key)?;
                let prepared = PreparedKey::generate(&store.key_root(), &key, no_passphrase)?;
                state.keys.insert(key.clone(), prepared.kind);
                changes.install = Some((key, prepared));
                Ok(())
            })
        }
        KeyCommand::Import {
            name: key,
            private,
            public,
        } => {
            let key = name(prompt, key, "key")?;
            let private = prompt.required(private, "private key path")?;
            let public = prompt.required(public, "public key path")?;
            store.transact(|state, changes| {
                require_new_key(state, &key)?;
                let prepared = PreparedKey::import(
                    &store.key_root(),
                    Path::new(&private),
                    Path::new(&public),
                    prompt.available,
                )?;
                state.keys.insert(key.clone(), prepared.kind);
                changes.install = Some((key, prepared));
                Ok(())
            })
        }
        KeyCommand::Install { key, host, user } => {
            mutate_remote(store, prompt, key, host, user, None)
        }
        KeyCommand::Revoke {
            key,
            host,
            user,
            yes,
        } => mutate_remote(store, prompt, key, host, user, Some(yes)),
        KeyCommand::Ls => {
            let state = store.read()?;
            println!("NAME\tALGORITHM\tACCOUNTS");
            for (name, kind) in &state.keys {
                let accounts = state.bound_accounts(name);
                let accounts = if accounts.is_empty() {
                    "-".to_owned()
                } else {
                    accounts.join(", ")
                };
                println!("{name}\t{}\t{accounts}", kind.label());
            }
            Ok(())
        }
        KeyCommand::Show { name: key } => {
            let key = name(prompt, key, "key")?;
            let _lock = store.lock()?;
            let state = store.read()?;
            let kind = state.require_key(&key)?;
            let info = kind.read_info(&store.key_dir(&key))?;
            println!("Name: {key}");
            println!("Algorithm: {}", kind.label());
            println!("Fingerprint: {}", info.fingerprint);
            println!("Comment: {}", info.comment.escape_debug());
            if let Some(protected) = info.protected {
                println!(
                    "Passphrase: {}",
                    if protected { "protected" } else { "none" }
                );
            }
            println!("Private key: {}", info.private_path.display());
            println!("Public key: {}", info.public_path.display());
            for account in state.bound_accounts(&key) {
                println!("Account: {account}");
            }
            Ok(())
        }
        KeyCommand::Pub { name: key } => {
            let key = name(prompt, key, "key")?;
            let _lock = store.lock()?;
            let public = store
                .read()?
                .require_key(&key)?
                .read_public(&store.key_dir(&key))?;
            println!("{}", public.to_openssh()?);
            Ok(())
        }
        KeyCommand::Passphrase { name: key } => {
            let key = name(prompt, key, "key")?;
            if !prompt.available {
                return Err("changing a passphrase requires an interactive terminal".into());
            }
            let _lock = store.lock()?;
            let kind = store.read()?.require_key(&key)?;
            keys::change_passphrase(&store.key_root(), &store.key_dir(&key), kind)
        }
        KeyCommand::Rename { name: key, new } => {
            let key = name(prompt, key, "key")?;
            let new = name(prompt, new, "new key name")?;
            store.transact(|state, changes| {
                let kind = state.require_key(&key)?;
                if key == new {
                    return Ok(());
                }
                require_new_key(state, &new)?;
                let prepared =
                    PreparedKey::duplicate(&store.key_root(), &store.key_dir(&key), kind)?;
                for keys in state
                    .hosts
                    .values_mut()
                    .flat_map(|host| host.bindings.values_mut())
                {
                    if keys.remove(&key) {
                        keys.insert(new.clone());
                    }
                }
                state.keys.remove(&key);
                state.keys.insert(new.clone(), kind);
                changes.install = Some((new, prepared));
                changes.retire = Some((key, kind));
                Ok(())
            })
        }
        KeyCommand::Rm { name: key, yes } => {
            let key = name(prompt, key, "key")?;
            store.read()?.require_key(&key)?;
            if !prompt.confirm(yes, format!("Remove key '{key}' from this machine?"))? {
                return Err("cancelled".into());
            }
            store.transact(|state, changes| {
                let kind = state.require_key(&key)?;
                let accounts = state.bound_accounts(&key);
                if !accounts.is_empty() {
                    return Err(format!(
                        "unbind '{key}' from {} before removing it",
                        accounts.join(", ")
                    )
                    .into());
                }
                state.keys.remove(&key);
                changes.retire = Some((key, kind));
                Ok(())
            })
        }
    }
}

fn run_connect(store: &Store, prompt: Prompt, args: ConnectArgs) -> Result<()> {
    let raw = prompt.required(args.host, "host")?;
    let (host, user) = if let Some((user, host)) = raw.split_once('@') {
        if args.user.is_some() {
            return Err("specify the SSH user once".into());
        }
        (model::entity_name(host)?, Some(model::login(user)?))
    } else {
        (model::entity_name(&raw)?, args.user)
    };
    let state = store.read()?;
    let target = target(store, &state, prompt, host, user)?;
    session::connect(
        store,
        &target,
        args.trust,
        args.remote_package.as_deref(),
        || {
            if !prompt.available {
                return Ok(false);
            }
            prompt.confirm(
                false,
                format!(
                    "Install or pair msh-remote for {}@{}?",
                    target.user, target.hostname
                ),
            )
        },
    )
}

fn target(
    store: &Store,
    state: &model::State,
    prompt: Prompt,
    name: String,
    user: Option<String>,
) -> Result<Target> {
    let host = state.host(&name)?;
    let user = if let Some(user) = user {
        model::login(&user)?
    } else if let Some((user, _)) = host.effective_user() {
        user.to_owned()
    } else {
        prompt.choose_user(host)?.ok_or("cancelled")?
    };
    Target::new(store, state, name, user, !prompt.available)
}

fn mutate_remote(
    store: &Store,
    prompt: Prompt,
    key: Option<String>,
    host: Option<String>,
    user: Option<String>,
    revoke: Option<bool>,
) -> Result<()> {
    let key = name(prompt, key, "key")?;
    let state = store.read()?;
    let kind = state.require_key(&key)?;
    let host = if host.is_none() && state.hosts.contains_key(&key) {
        key.clone()
    } else {
        name(prompt, host, "host")?
    };
    if revoke == Some(false) && !prompt.available {
        return Err("key revoke requires --yes outside an interactive terminal".into());
    }
    let target = target(store, &state, prompt, host, user)?;
    let public = kind.read_public(&store.key_dir(&key))?;
    let mut session = remote::KeySession::start(&target, true)?;
    let before = session.snapshot()?;
    let changed = remote::modified(&before, &public, revoke.is_some())?;
    if let Some(yes) = revoke
        && changed.is_some()
    {
        if remote::ordinary_keys(changed.as_deref().unwrap_or_default()) == 0 {
            eprintln!("This would remove the last ordinary key in this account's authorized_keys.");
        }
        if !prompt.confirm(
            yes,
            format!(
                "Revoke '{key}' from {}@{}:{}?",
                target.user, target.hostname, target.port
            ),
        )? {
            return Err("cancelled".into());
        }
    }
    session.finish(Some(changed.as_deref()))
}
