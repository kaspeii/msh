//! Account-first key commands and explicit management of independent local pairs.
mod registry;
use super::{
    KeyCommand,
    connect::{resolve_account, target},
    prompt::Prompt,
    table,
};
use crate::{
    Result,
    access::key_id,
    keys::{self, PreparedKey},
    model::State,
    output::outln,
    remote,
    store::{self, Store},
};
pub(super) use registry::archive_installations;
use std::io::{self, Write};
use std::path::Path;

/// Prevents passphrase prompts in unattended generation.
pub(super) fn require_key_terminal(prompt: Prompt, no_passphrase: bool) -> Result<()> {
    if !no_passphrase && !prompt.available {
        return Err("key generation requires a terminal or explicit --no-passphrase".into());
    }
    Ok(())
}

/// Resolves explicit IDs or the first binding of a saved account.
fn selected(state: &State, host: &str, user: &str, key: Option<&str>) -> Result<String> {
    match key {
        Some(id) => state.resolve_id(id),
        None => state.primary(host, user),
    }
}

/// Accepts an ID or account for local inspection. Disambiguate hex host aliases
/// with USER@HOST, never by silently preferring a different key.
fn reference(state: &State, prompt: Prompt, value: &str) -> Result<String> {
    if value.contains('@') || state.hosts.contains_key(&value.to_ascii_lowercase()) {
        if state
            .ids(true)
            .iter()
            .any(|id| id.starts_with(&value.to_ascii_lowercase()))
        {
            return Err("ambiguous host and key ID, use USER@HOST or a longer ID".into());
        }
        let (host, user) = resolve_account(state, prompt, value, None)?;
        state.primary(&host, &user)
    } else {
        state.resolve_id(value)
    }
}

/// Verifies that a public file still belongs to the selected immutable identity.
fn public(store: &Store, state: &State, id: &str) -> Result<ssh_key::PublicKey> {
    let key = state
        .kind(id)?
        .read_public(&state.directory(&store.key_root(), id))?;
    if key_id(&key)? != id {
        return Err("public key does not match stored ID".into());
    }
    Ok(key)
}

/// Publishes a new unbound pair and prints its complete machine-readable ID.
fn save(store: &Store, prepare: impl FnOnce() -> Result<PreparedKey>) -> Result<()> {
    let id = store.transact(|state, changes| changes.install(state, prepare()?))?;
    outln!("{id}")
}

/// Dispatches local and remote operations, keeping remote changes explicit.
pub(super) fn run(store: &Store, prompt: Prompt, command: KeyCommand) -> Result<()> {
    match command {
        KeyCommand::Authorized { host, user } => {
            let host = prompt.required(host, "host")?;
            let state = store.read()?;
            let target = target(store, &state, prompt, host, user)?;
            crate::output::checked(
                io::stdout()
                    .lock()
                    .write_all(&remote::authorized_keys(&target)?),
            )
        }
        KeyCommand::Add {
            comment,
            no_passphrase,
        } => {
            require_key_terminal(prompt, no_passphrase)?;
            check_comment(&comment)?;
            save(store, || {
                PreparedKey::generate(&store.key_root(), &comment, no_passphrase)
            })
        }
        KeyCommand::Import { private, public } => {
            let private = prompt.required(private, "private key path")?;
            let public = prompt.required(public, "public key path")?;
            save(store, || {
                PreparedKey::import(
                    &store.key_root(),
                    Path::new(&private),
                    Path::new(&public),
                    prompt.available,
                )
            })
        }
        KeyCommand::Regen {
            account,
            no_passphrase,
        } => {
            require_key_terminal(prompt, no_passphrase)?;
            let raw = prompt.required(account, "account")?;
            let (host, user) = resolve_account(&store.read()?, prompt, &raw, None)?;
            let account = format!("{user}@{host}");
            let (new, previous) = store.transact(|state, changes| {
                state.host(&host)?.require_user(&user)?;
                let pair = PreparedKey::generate(&store.key_root(), &account, no_passphrase)?;
                let id = changes.install(state, pair)?;
                let account = state.host_mut(&host)?;
                let old = account
                    .bindings
                    .get(&user)
                    .and_then(|ids| ids.first())
                    .cloned();
                account.bind_ordered(&user, id.clone(), true)?;
                Ok((id, old))
            })?;
            outln!(
                "Account: {account}\nGenerated: {new}\nPrevious: {}\nRemote authorizations have not been changed.",
                previous.as_deref().unwrap_or("-")
            )
        }
        KeyCommand::Bind {
            primary,
            key,
            from,
            host,
            user,
        } => {
            let state = store.read()?;
            let (host, user) =
                resolve_account(&state, prompt, &prompt.required(host, "host")?, user)?;
            let id = if let Some(source) = from {
                let (alias, login) = resolve_account(&state, prompt, &source, None)?;
                state.primary(&alias, &login)?
            } else {
                state.resolve_id(&prompt.required(key, "--key or --from")?)?
            };
            store.update(|state| {
                state.kind(&id)?;
                state.host_mut(&host)?.bind_ordered(&user, id, primary)
            })
        }
        KeyCommand::Unbind { key, host, user } => {
            let (host, user) = resolve_account(
                &store.read()?,
                prompt,
                &prompt.required(host, "host")?,
                user,
            )?;
            store.update(|state| {
                let id = selected(state, &host, &user, key.as_deref())?;
                state.host_mut(&host)?.unbind(&user, &id)
            })
        }
        KeyCommand::Install { key, host, user } => {
            registry::authorize(store, prompt, key, host, user, registry::Edit::Install)
        }
        KeyCommand::Revoke {
            key,
            host,
            user,
            yes,
        } => registry::authorize(
            store,
            prompt,
            key,
            host,
            user,
            registry::Edit::Revoke { yes },
        ),
        KeyCommand::Installations { id } => registry::list(store, id),
        KeyCommand::Record { key, host, user } => {
            registry::record(store, prompt, key, host, user, false, None)
        }
        KeyCommand::Forget {
            key,
            host,
            user,
            endpoint,
        } => registry::record(store, prompt, key, host, user, true, endpoint),
        KeyCommand::Sync { host, user, all } => registry::sync(store, prompt, host, user, all),
        KeyCommand::Ls => {
            let state = store.read()?;
            let mut rows = Vec::new();
            for (id, kind) in &state.keys {
                let accounts = state.bound_accounts(id);
                let installed = state
                    .installations
                    .iter()
                    .filter(|e| e.key == *id && e.retired.is_none())
                    .map(|e| format!("{}@{}", e.user, e.host))
                    .collect::<Vec<_>>();
                let comment = public(store, &state, id).map_or_else(
                    |_| "<unavailable>".into(),
                    |p| p.comment().escape_debug().to_string(),
                );
                rows.push([
                    state.display_id(id).to_owned(),
                    kind.label().into(),
                    comment,
                    accounts.join(", "),
                    installed.join(", "),
                ]);
            }
            table(
                ["ID", "ALGORITHM", "COMMENT", "BOUND TO", "INSTALLED ON"],
                rows,
            )
        }
        KeyCommand::Show { target } => {
            let raw = prompt.required(target, "account or ID")?;
            let state = store.read()?;
            let id = reference(&state, prompt, &raw)?;
            public(store, &state, &id)?;
            let kind = state.kind(&id)?;
            let info = kind.read_info(&state.directory(&store.key_root(), &id))?;
            outln!(
                "ID: {id}\nAlgorithm: {}\nFingerprint: {}\nComment: {}",
                kind.label(),
                info.fingerprint,
                info.comment.escape_debug()
            )?;
            if let Some(protected) = info.protected {
                outln!(
                    "Passphrase: {}",
                    if protected { "protected" } else { "none" }
                )?;
            }
            outln!(
                "Private key: {}\nPublic key: {}",
                info.private_path.display(),
                info.public_path.display()
            )?;
            for account in state.bound_accounts(&id) {
                outln!("Account: {account}")?;
            }
            Ok(())
        }
        KeyCommand::Pub { target } => {
            let state = store.read()?;
            let id = reference(&state, prompt, &prompt.required(target, "account or ID")?)?;
            outln!("{}", public(store, &state, &id)?.to_openssh()?)
        }
        KeyCommand::Comment { target, comment } => {
            check_comment(&comment)?;
            let id = reference(&store.read()?, prompt, &target)?;
            let _lock = store.lock()?;
            let state = store.read_for_write()?;
            let mut key = public(store, &state, &id)?;
            key.set_comment(comment);
            let path = state
                .kind(&id)?
                .public_file(&state.directory(&store.key_root(), &id));
            store::atomic_write(&path, format!("{}\n", key.to_openssh()?).as_bytes())
        }
        KeyCommand::Passphrase { target } => {
            if !prompt.available {
                return Err("changing a passphrase requires an interactive terminal".into());
            }
            let id = reference(
                &store.read()?,
                prompt,
                &prompt.required(target, "account or ID")?,
            )?;
            let _lock = store.lock()?;
            let state = store.read_for_write()?;
            public(store, &state, &id)?;
            keys::change_passphrase(
                &store.key_root(),
                &state.directory(&store.key_root(), &id),
                state.kind(&id)?,
            )
        }
        KeyCommand::Rm { id, yes, force } => {
            let id = store.read()?.resolve_id(&prompt.required(id, "key ID")?)?;
            if !prompt.confirm(yes, format!("Remove key '{id}' from this machine?"))? {
                return Err("cancelled".into());
            }
            store.transact(|state, changes| {
                let kind = state.kind(&id)?;
                let accounts = state.bound_accounts(&id);
                if !accounts.is_empty() {
                    return Err(format!(
                        "unbind '{id}' from {} before removing it",
                        accounts.join(", ")
                    )
                    .into());
                }
                archive_installations(state, force, |e| e.key == id)?;
                changes.remove(state, id, kind);
                Ok(())
            })
        }
    }
}

/// Public comments must never introduce additional authorized_keys lines.
fn check_comment(value: &str) -> Result<()> {
    if value.chars().any(char::is_control) {
        return Err("key comment must be a single line without control characters".into());
    }
    Ok(())
}
