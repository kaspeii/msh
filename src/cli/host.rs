//! Host commands for saved endpoints, connection settings, and remote helpers.

use super::{
    HostAdd, HostCommand, RemoteCommand,
    connect::target,
    key::{require_key_terminal, require_new_key},
    prompt::{Prompt, name},
    table,
};
use crate::{
    Result,
    keys::PreparedKey,
    model::{self, DefaultSource},
    session, ssh,
    store::Store,
};

/// Dispatches host commands against the active profile, including host-scoped logins.
pub(super) fn run(store: &Store, prompt: Prompt, command: HostCommand) -> Result<()> {
    match command {
        HostCommand::User { command } => super::user::run(store, prompt, command),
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
                let directory = store.key_dir(&key);
                return target.test_key(
                    store,
                    &kind.private_file(&directory),
                    &kind.read_public(&directory)?,
                );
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
            ssh::trust_host(store, &name, host, &fingerprint)
        }
        HostCommand::Ls => {
            table(
                ["NAME", "HOSTNAME", "DEFAULT", "PORT"],
                store.read()?.hosts.into_iter().map(|(name, host)| {
                    let user = host
                        .effective_user()
                        .map_or("-", |(user, _)| user)
                        .to_owned();
                    [name, host.hostname, user, host.port.to_string()]
                }),
            );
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
            if host.users.is_empty() {
                println!("Users: -");
            } else {
                let users = host.users.iter().map(String::as_str).collect::<Vec<_>>();
                println!("Users: {}", users.join(", "));
            }
            for fingerprint in ssh::known_fingerprints(store, host) {
                println!("Stored server fingerprint: {fingerprint}");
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

/// Saves a host and its initial login and key in one transaction, pinning the
/// login when requested. Interactive setups can then offer profile integration.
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
        if args.default {
            host.set_default(user.clone())?;
        }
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
    })?;
    if prompt.available
        && let Err(error) = store.offer_integration(|path| {
            Ok(dialoguer::Confirm::new()
                .with_prompt(format!(
                    "Enable OpenSSH integration (add Include to {})?",
                    path.display()
                ))
                .default(true)
                .interact()?)
        })
    {
        eprintln!(
            "msh: host saved. OpenSSH setup failed: {error}. Retry with 'msh config enable'."
        );
    }
    if prompt.available
        && let Err(error) = super::completion::offer(store)
    {
        eprintln!(
            "msh: host saved. Completion setup failed: {error}. Retry with 'msh completion enable'."
        );
    }
    Ok(())
}
