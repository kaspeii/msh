//! Manages local SSH keys, account assignments, and remote authorization.

use super::{
    KeyCommand,
    connect::{select_user, target},
    prompt::{Prompt, name},
    table,
};
use crate::{
    Result,
    keys::{self, PreparedKey},
    model, remote,
    ssh::Target,
    store::Store,
};
use std::io::{self, Write};
use std::path::Path;

pub(super) fn require_key_terminal(prompt: Prompt, no_passphrase: bool) -> Result<()> {
    if !no_passphrase && !prompt.available {
        return Err("key generation requires a terminal or explicit --no-passphrase".into());
    }
    Ok(())
}

pub(super) fn require_new_key(state: &model::State, name: &str) -> Result<()> {
    if state.keys.contains_key(name) {
        return Err(format!("key '{name}' already exists").into());
    }
    Ok(())
}

/// Runs key management commands against the active profile and contacts the
/// remote account for operations on its authorized_keys file.
pub(super) fn run(store: &Store, prompt: Prompt, command: KeyCommand) -> Result<()> {
    match command {
        KeyCommand::Authorized { host, user } => {
            let host = name(prompt, host, "host")?;
            let state = store.read()?;
            let target = target(store, &state, prompt, host, user)?;
            let mut session = remote::KeySession::start(&target, false)?;
            let contents = session.snapshot()?;
            session.finish(None)?;
            io::stdout().write_all(&contents)?;
            Ok(())
        }
        KeyCommand::Bind { key, host, user } => {
            mutate_binding(store, prompt, key, host, user, true)
        }
        KeyCommand::Unbind { key, host, user } => {
            mutate_binding(store, prompt, key, host, user, false)
        }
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
            table(
                ["NAME", "ALGORITHM", "ACCOUNTS"],
                state.keys.iter().map(|(name, kind)| {
                    let accounts = state.bound_accounts(name);
                    let accounts = if accounts.is_empty() {
                        "-".to_owned()
                    } else {
                        accounts.join(", ")
                    };
                    [name.clone(), kind.label().to_owned(), accounts]
                }),
            );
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
            let kind = store.read_for_write()?.require_key(&key)?;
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

/// Resolves the account for a key operation. An omitted host defaults to the
/// key's name when that alias exists. Login selection follows the SSH target rules.
fn resolve_key_account(
    state: &model::State,
    prompt: Prompt,
    key: &str,
    host: Option<String>,
    user: Option<String>,
) -> Result<(String, String)> {
    let host = match host {
        None if state.hosts.contains_key(key) => key.to_owned(),
        host => name(prompt, host, "host")?,
    };
    let user = select_user(state.host(&host)?, prompt, user)?;
    Ok((host, user))
}

/// Resolves the login before taking the write lock, then adds or removes the
/// local assignment against the current profile.
fn mutate_binding(
    store: &Store,
    prompt: Prompt,
    key: Option<String>,
    host: Option<String>,
    user: Option<String>,
    bind: bool,
) -> Result<()> {
    let key = name(prompt, key, "key")?;
    let (host, user) = resolve_key_account(&store.read()?, prompt, &key, host, user)?;
    store.update(|state| {
        if bind {
            state.require_key(&key)?;
            state.host_mut(&host)?.bind(&user, key)
        } else {
            state.host_mut(&host)?.unbind(&user, &key)
        }
    })
}

/// Resolves the account and edits its authorized_keys over SSH. Revocation
/// requires confirmation, supplied through the terminal or the --yes flag.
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
    if revoke == Some(false) && !prompt.available {
        return Err("key revoke requires --yes outside an interactive terminal".into());
    }
    let (host, user) = resolve_key_account(&state, prompt, &key, host, user)?;
    let target = Target::new(store, &state, host, user, !prompt.available)?;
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
