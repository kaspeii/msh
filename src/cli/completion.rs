use super::prompt::Prompt;
use crate::{
    Result,
    completion::{self, Profile, Shell},
    permissions,
    store::{self, Store},
};
use std::io::{self, IsTerminal};

#[derive(clap::Subcommand)]
pub(super) enum Action {
    /// Check whether msh manages completion in the shell's startup file
    Status { shell: Option<Shell> },
    /// Enable tab completion for future sessions of this shell
    Enable { shell: Option<Shell> },
    /// Remove only the completion settings added by msh
    Disable { shell: Option<Shell> },
    /// Print the completion script without editing any files
    Print { shell: Option<Shell> },
}

pub(super) fn run(prompt: Prompt, action: Option<Action>, shell: Option<Shell>) -> Result<()> {
    // Older startup files pipe bare `msh completion` into the shell.
    let action = action.unwrap_or_else(|| {
        if shell.is_some() || !io::stdout().is_terminal() {
            Action::Print { shell }
        } else {
            Action::Status { shell }
        }
    });
    let shell = prompt.completion_shell(match action {
        Action::Print { shell }
        | Action::Status { shell }
        | Action::Enable { shell }
        | Action::Disable { shell } => shell,
    })?;
    if matches!(action, Action::Print { .. }) {
        crate::output::out!("{}", completion::script(shell))?;
        return Ok(());
    }
    let profile = Profile::locate(shell)?;
    if matches!(action, Action::Status { .. }) {
        crate::output::outln!(
            "{} completion: {} ({})",
            profile.shell.name(),
            profile.status()?,
            profile.path.display()
        )?;
        return Ok(());
    }
    let store = Store::open()?;
    let _lock = store.lock()?;
    set(&store, &profile, matches!(action, Action::Enable { .. }))
}

fn set(store: &Store, profile: &Profile, enable: bool) -> Result<()> {
    profile.set(enable)?;
    store::atomic_write(
        &store.completion_choice(profile.shell),
        if enable { b"enabled\n" } else { b"disabled\n" },
    )?;
    eprintln!(
        "{} completion {} in {}. Open a new shell for changes to take effect.",
        profile.shell.name(),
        if enable { "enabled" } else { "disabled" },
        profile.path.display()
    );
    Ok(())
}

/// Offers completion once per shell during interactive host setup.
pub(super) fn offer(store: &Store) -> Result<()> {
    // cmd.exe may be running without Clink. Its installer is opt-in via enable.
    let Some(shell) = Shell::detect().filter(|shell| *shell != Shell::Cmd) else {
        return Ok(());
    };
    let _lock = store.lock()?;
    let choice = store.completion_choice(shell);
    if store::metadata(&choice)?.is_some() {
        permissions::managed(&choice, false, false)?;
        return Ok(());
    }
    let profile = Profile::locate(shell)?;
    if !profile.status()?.is_disabled() {
        return Ok(());
    }
    if dialoguer::Confirm::new()
        .with_prompt(format!(
            "Enable {} tab completion in {}?",
            profile.shell.name(),
            profile.path.display()
        ))
        .default(true)
        .interact()?
    {
        set(store, &profile, true)
    } else {
        store::atomic_write(&choice, b"declined\n")
    }
}
