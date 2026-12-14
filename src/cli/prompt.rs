use crate::{Result, completion::Shell, model};
use clap::ValueEnum;
use dialoguer::{Confirm, Input, Select};
use std::io::{self, IsTerminal};

#[derive(Clone, Copy)]
pub(super) struct Prompt {
    pub(super) available: bool,
    pub(super) force_optional: bool,
}

impl Prompt {
    pub(super) fn new(interactive: bool, non_interactive: bool) -> Result<Self> {
        let terminal = io::stdin().is_terminal() && io::stderr().is_terminal();
        if interactive && !terminal {
            return Err("--interactive requires a terminal on stdin and stderr".into());
        }
        Ok(Self {
            available: terminal && !non_interactive,
            force_optional: interactive,
        })
    }

    pub(super) fn required(self, supplied: Option<String>, label: &str) -> Result<String> {
        match supplied {
            Some(value) => Ok(value),
            None if self.available => Ok(Input::new().with_prompt(label).interact_text()?),
            None => Err(format!("missing required argument: {label}").into()),
        }
    }

    pub(super) fn with_default<T>(
        self,
        supplied: Option<T>,
        label: &str,
        default: T,
        missing_required: bool,
    ) -> Result<T>
    where
        T: Clone + std::str::FromStr + ToString,
        T::Err: std::fmt::Display,
    {
        match supplied {
            Some(value) => Ok(value),
            None if self.available && (missing_required || self.force_optional) => Ok(Input::new()
                .with_prompt(label)
                .default(default)
                .interact_text()?),
            None => Ok(default),
        }
    }

    pub(super) fn confirm(self, yes: bool, question: String) -> Result<bool> {
        if yes {
            return Ok(true);
        }
        if !self.available {
            return Err("this operation requires --yes outside an interactive terminal".into());
        }
        Ok(Confirm::new().with_prompt(question).interact()?)
    }

    /// Uses an explicit or detected shell, or prompts for one when interactive.
    pub(super) fn completion_shell(self, supplied: Option<Shell>) -> Result<Shell> {
        if let Some(shell) = supplied {
            return Ok(shell);
        }
        if !self.force_optional
            && let Some(shell) = Shell::detect()
        {
            return Ok(shell);
        }
        if !self.available {
            return Err(
                "could not detect shell; specify bash, fish, powershell, or cmd as the last argument"
                    .into(),
            );
        }
        let shells = Shell::value_variants();
        let labels: Vec<_> = shells.iter().map(|shell| shell.name()).collect();
        let index = Select::new()
            .with_prompt("Shell")
            .items(&labels)
            .default(0)
            .interact_opt()?
            .ok_or("cancelled")?;
        Ok(shells[index])
    }

    pub(super) fn choose_user(self, host: &model::Host) -> Result<Option<String>> {
        if host.users.is_empty() {
            return Err("host has no users".into());
        }
        if !self.available {
            return Err("missing required argument: user".into());
        }
        let users: Vec<_> = host.users.iter().collect();
        let selected = Select::new()
            .with_prompt("SSH user")
            .items(&users)
            .default(0)
            .interact_opt()?;
        Ok(selected.map(|index| users[index].to_owned()))
    }
}

pub(super) fn name(prompt: Prompt, value: Option<String>, label: &str) -> Result<String> {
    model::entity_name(&prompt.required(value, label)?)
}

pub(super) fn user(prompt: Prompt, value: Option<String>) -> Result<String> {
    model::login(&prompt.required(value, "user")?)
}
