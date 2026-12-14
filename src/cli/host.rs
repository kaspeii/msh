//! Host commands for saved endpoints, connection settings, and remote helpers.

use super::{
    HostAdd, HostCommand, RemoteCommand,
    connect::target,
    key::{archive_installations, require_key_terminal},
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
                RemoteCommand::Update { args, all: true } => {
                    return session::update_all(store, args.remote_package.as_deref());
                }
                RemoteCommand::Update { args, all: false } => ("update", args),
                RemoteCommand::Remove(args) => ("remove", args),
                RemoteCommand::Status(args) => ("status", args),
            };
            let host = prompt.required(args.host, "host")?;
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
        HostCommand::Test {
            host,
            user,
            key,
            all,
        } => {
            if all {
                return crate::diagnostics::all(store);
            }
            let host = prompt.required(host, "host")?;
            let state = store.read()?;
            let target = target(store, &state, prompt, host, user)?;
            if let Some(key) = key {
                let key = state.resolve_id(&key)?;
                let pair = state.kind(&key)?;
                let directory = state.directory(&store.key_root(), &key);
                return crate::diagnostics::one(
                    store,
                    &state,
                    &target,
                    Some((&key, pair, directory)),
                );
            }
            crate::diagnostics::one(store, &state, &target, None)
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
            )?;
            Ok(())
        }
        HostCommand::Show { name: value } => {
            let name = name(prompt, value, "name")?;
            let state = store.read()?;
            let host = state.host(&name)?;
            crate::output::outln!("Name: {name}")?;
            crate::output::outln!("Hostname: {}", host.hostname)?;
            crate::output::outln!("Port: {}", host.port)?;
            match host.effective_user() {
                Some((user, DefaultSource::Assigned)) => {
                    crate::output::outln!("Default user: {user} (assigned)")?
                }
                Some((user, DefaultSource::OnlyUser)) => {
                    crate::output::outln!("Default user: {user} (only user)")?
                }
                None => crate::output::outln!("Default user: -")?,
            }
            if host.users.is_empty() {
                crate::output::outln!("Users: -")?;
            } else {
                let users = host.users.iter().map(String::as_str).collect::<Vec<_>>();
                crate::output::outln!("Users: {}", users.join(", "))?;
            }
            for (user, ids) in &host.bindings {
                for (index, id) in ids.iter().enumerate() {
                    let role = if index == 0 { "primary" } else { "fallback" };
                    let status = state
                        .installations
                        .iter()
                        .find(|e| e.retired.is_none() && e.matches(id, &name, user))
                        .map_or("-", |e| e.source.label());
                    crate::output::outln!(
                        "Key: {user} {} {} {role} {status}",
                        state.display_id(id),
                        state.kind(id)?.label()
                    )?;
                }
            }
            for fingerprint in ssh::known_fingerprints(store, host) {
                crate::output::outln!("Stored server fingerprint: {fingerprint}")?;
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
                let host = state.host(&name)?;
                if edit_interactively
                    && (host.hostname != current.hostname || host.port != current.port)
                {
                    return Err("host endpoint changed while editing; retry the command".into());
                }
                if (hostname
                    .as_ref()
                    .is_some_and(|value| *value != host.hostname)
                    || port.is_some_and(|value| value != host.port))
                    && state
                        .installations
                        .iter()
                        .any(|entry| entry.host == name && entry.retired.is_none())
                {
                    return Err(
                        "forget registered installations before changing the host endpoint".into(),
                    );
                }
                let host = state.host_mut(&name)?;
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
                state.hosts.insert(new.clone(), host);
                for entry in &mut state.installations {
                    if entry.host == name && entry.retired.is_none() {
                        entry.host.clone_from(&new);
                    }
                }
                Ok(())
            })
        }
        HostCommand::Rm {
            name: value,
            yes,
            force,
        } => {
            let name = name(prompt, value, "name")?;
            store.read()?.host(&name)?;
            if !prompt.confirm(yes, format!("Remove host '{name}' and its local users?"))? {
                return Err("cancelled".into());
            }
            store.update(|state| {
                state.host(&name)?;
                archive_installations(state, force, |entry| entry.host == name)?;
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
            let prepared = PreparedKey::generate(
                &store.key_root(),
                &format!("{}@{name}", user.as_deref().unwrap_or_default()),
                args.no_passphrase,
            )?;
            Some(changes.install(state, prepared)?)
        } else {
            existing.map(|id| state.resolve_id(&id)).transpose()?
        };
        if let (Some(key), Some(user)) = (key, user) {
            state.kind(&key)?;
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
