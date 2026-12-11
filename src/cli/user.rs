use super::{
    UserCommand,
    connect::target,
    prompt::{Prompt, name, user},
    table,
};
use crate::{
    Result,
    model::{self, DefaultSource},
    remote,
    store::Store,
};
use std::io::{self, Write};

pub(super) fn run(store: &Store, prompt: Prompt, command: UserCommand) -> Result<()> {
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
