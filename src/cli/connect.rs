use super::{ConnectArgs, prompt::Prompt};
use crate::{Result, model, session, ssh::Target, store::Store};

/// Selects plain OpenSSH before any clipboard, pairing or helper setup.
pub(super) fn run(store: &Store, prompt: Prompt, args: ConnectArgs) -> Result<()> {
    let raw = prompt.required(args.host, "host")?;
    let state = store.read()?;
    let mut target = target(store, &state, prompt, raw, args.user)?;
    if args.force {
        target.use_temporary_trust(store)?;
    }
    if args.ssh {
        return target.plain_session();
    }
    session::connect(
        store,
        &target,
        args.trust,
        args.remote_package.as_deref(),
        || {
            if !prompt.available {
                return Ok(false);
            }
            let action = if args.force {
                "Upload a temporary msh-remote for this session on"
            } else {
                "Pair this device and install or update msh-remote if needed on"
            };
            prompt.confirm(
                false,
                format!("{action} {}@{}?", target.user, target.hostname),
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
    let (name, user) = resolve_account(state, prompt, &name, user)?;
    Target::new(store, state, name, user, !prompt.available)
}

/// Splits USER@HOST, validates both components, and preserves an omitted login.
pub(super) fn account_parts(host: &str, user: Option<String>) -> Result<(String, Option<String>)> {
    if let Some((login, host)) = host.split_once('@') {
        if user.is_some() {
            return Err("specify the SSH user once".into());
        }
        Ok((model::entity_name(host)?, Some(model::login(login)?)))
    } else {
        Ok((model::entity_name(host)?, user))
    }
}

/// Resolves an account spelling against saved hosts and user selection rules.
pub(super) fn resolve_account(
    state: &model::State,
    prompt: Prompt,
    host: &str,
    user: Option<String>,
) -> Result<(String, String)> {
    let (host, user) = account_parts(host, user)?;
    let selected = state.host(&host)?;
    let user = select_user(selected, prompt, user)?;
    selected.require_user(&user)?;
    Ok((host, user))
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
