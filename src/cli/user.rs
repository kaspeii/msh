//! Manages the SSH logins saved for a host.

use super::{
    HostUserCommand,
    connect::account_parts,
    key::archive_installations,
    prompt::{Prompt, user},
    table,
};
use crate::{
    Result,
    model::{self, DefaultSource},
    store::Store,
};

/// Lists or updates local logins, their initial key assignment, and the host default.
pub(super) fn run(store: &Store, prompt: Prompt, command: HostUserCommand) -> Result<()> {
    match command {
        HostUserCommand::Add {
            host,
            user: value,
            key,
        } => {
            let (host, value) = account_parts(&prompt.required(host, "host")?, value)?;
            let user = user(prompt, value)?;
            let key = key.as_deref().map(model::entity_name).transpose()?;
            store.update(|state| {
                let key = key.map(|id| state.resolve_id(&id)).transpose()?;
                let host = state.host_mut(&host)?;
                host.add_user(user.clone())?;
                if let Some(key) = key {
                    host.bind(&user, key)?;
                }
                Ok(())
            })
        }
        HostUserCommand::Show { host } => {
            let (host, selected) = account_parts(&prompt.required(host, "host")?, None)?;
            let state = store.read()?;
            let host = state.host(&host)?;
            if let Some(selected) = &selected {
                host.require_user(selected)?;
            }
            table(
                ["USER", "DEFAULT", "KEYS"],
                host.users
                    .iter()
                    .filter(|user| selected.as_ref().is_none_or(|value| value == *user))
                    .map(|user| {
                        let label = match host.effective_user() {
                            Some((name, DefaultSource::Assigned)) if name == user => "assigned",
                            Some((name, DefaultSource::OnlyUser)) if name == user => "only user",
                            _ => "-",
                        };
                        let keys = host
                            .bindings
                            .get(user)
                            .filter(|keys| !keys.is_empty())
                            .map_or_else(
                                || "-".to_owned(),
                                |keys| {
                                    keys.iter()
                                        .map(|id| state.display_id(id))
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                },
                            );
                        [user.clone(), label.to_owned(), keys]
                    }),
            )?;
            Ok(())
        }
        HostUserCommand::Rm {
            host,
            user: value,
            yes,
            force,
        } => {
            let (host, value) = account_parts(&prompt.required(host, "host")?, value)?;
            let user = user(prompt, value)?;
            store.read()?.host(&host)?.require_user(&user)?;
            if !prompt.confirm(yes, format!("Remove local user '{user}' from '{host}'?"))? {
                return Err("cancelled".into());
            }
            store.update(|state| {
                archive_installations(state, force, |entry| {
                    entry.host == host && entry.user == user
                })?;
                state.host_mut(&host)?.remove_user(&user)
            })
        }
        HostUserCommand::Default { host, user, clear } => {
            let (host, user) = account_parts(&prompt.required(host, "host")?, user)?;
            if clear && user.is_some() {
                return Err("--clear cannot be used with an explicit user".into());
            }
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
