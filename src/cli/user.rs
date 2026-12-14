//! Manages the SSH logins saved for a host.

use super::{
    HostUserCommand,
    prompt::{Prompt, name, user},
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
            let host = name(prompt, host, "host")?;
            let user = user(prompt, value)?;
            let key = key.as_deref().map(model::entity_name).transpose()?;
            store.update(|state| {
                if let Some(key) = &key {
                    state.require_key(key)?;
                }
                let host = state.host_mut(&host)?;
                host.add_user(user.clone())?;
                if let Some(key) = key {
                    host.bind(&user, key)?;
                }
                Ok(())
            })
        }
        HostUserCommand::Show { host } => {
            let host = name(prompt, host, "host")?;
            let state = store.read()?;
            let host = state.host(&host)?;
            table(
                ["USER", "DEFAULT", "KEYS"],
                host.users.iter().map(|user| {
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
                                    .map(String::as_str)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            },
                        );
                    [user.clone(), label.to_owned(), keys]
                }),
            );
            Ok(())
        }
        HostUserCommand::Rm {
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
        HostUserCommand::Default { host, user, clear } => {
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
