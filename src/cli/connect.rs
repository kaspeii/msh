use super::{ConnectArgs, prompt::Prompt};
use crate::{Result, model, session, ssh::Target, store::Store};

pub(super) fn run(store: &Store, prompt: Prompt, args: ConnectArgs) -> Result<()> {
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

/// Builds an OpenSSH target using a saved host and its selected login.
pub(super) fn target(
    store: &Store,
    state: &model::State,
    prompt: Prompt,
    name: String,
    user: Option<String>,
) -> Result<Target> {
    let host = state.host(&name)?;
    let user = select_user(host, prompt, user)?;
    Target::new(store, state, name, user, !prompt.available)
}

/// Normalizes an explicit login or selects the host default. Prompts when
/// several logins are available and the host has no default.
pub(super) fn select_user(
    host: &model::Host,
    prompt: Prompt,
    user: Option<String>,
) -> Result<String> {
    if let Some(user) = user {
        model::login(&user)
    } else if let Some((user, _)) = host.effective_user() {
        Ok(user.to_owned())
    } else {
        prompt.choose_user(host)?.ok_or_else(|| "cancelled".into())
    }
}
