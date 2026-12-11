use crate::{Result, model::State};
use clap::{Command, ValueEnum};
use std::collections::BTreeSet;

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Shell {
    Bash,
    Fish,
    Powershell,
}

pub(crate) fn script(shell: Shell) -> &'static str {
    match shell {
        Shell::Bash => {
            r#"_msh_complete() {
    local -a words=("${COMP_WORDS[@]:1:COMP_CWORD}")
    mapfile -t COMPREPLY < <(command msh __complete -- "${words[@]}")
}
complete -F _msh_complete msh
"#
        }
        Shell::Fish => {
            r#"function __msh_complete
    set -l words (commandline -opc)
    set -e words[1]
    set -l current (commandline -ct)
    command msh __complete -- $words "$current"
end
complete -c msh -f -a '(__msh_complete)'
"#
        }
        Shell::Powershell => {
            r#"Register-ArgumentCompleter -Native -CommandName msh -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $words = @(
        $commandAst.CommandElements | Select-Object -Skip 1 |
            Where-Object { $_.Extent.EndOffset -le ($cursorPosition - $wordToComplete.Length) } |
            ForEach-Object { $_.Value ?? $_.Extent.Text }
    )
    & msh __complete -- @words "$wordToComplete" | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"#
        }
    }
}

pub(crate) fn complete(command: Command, state: &State, mut words: Vec<String>) -> Result<()> {
    let prefix = words.pop().unwrap_or_default();
    let mut node = &command;
    let mut path = Vec::new();
    let mut positional = Vec::new();
    let mut option_value = false;
    for word in &words {
        if option_value {
            option_value = false;
            continue;
        }
        if word.starts_with('-') {
            option_value = !word.contains('=')
                && [
                    "--port",
                    "--hostname",
                    "--fingerprint",
                    "--key",
                    "--remote-package",
                ]
                .contains(&word.as_str());
            continue;
        }
        if positional.is_empty()
            && let Some(next) = node.find_subcommand(word)
        {
            node = next;
            path.push(next.get_name());
        } else {
            positional.push(word.as_str());
        }
    }
    let mut candidates = BTreeSet::new();
    if let Some("--key") = words.last().filter(|_| option_value).map(String::as_str) {
        candidates.extend(state.keys.keys().cloned());
    } else if prefix.starts_with('-') {
        candidates.extend(
            node.get_arguments()
                .filter(|arg| !arg.is_hide_set())
                .filter_map(|arg| arg.get_long())
                .map(|name| format!("--{name}")),
        );
    } else if positional.is_empty() {
        candidates.extend(
            node.get_subcommands()
                .filter(|sub| !sub.is_hide_set())
                .map(|sub| sub.get_name().to_owned()),
        );
        candidates.extend(in_values(state, &path, &positional));
    } else {
        candidates.extend(in_values(state, &path, &positional));
    }
    for value in candidates
        .into_iter()
        .filter(|value| value.starts_with(&prefix))
    {
        println!("{value}");
    }
    Ok(())
}

fn in_values(state: &State, path: &[&str], words: &[&str]) -> Vec<String> {
    let hosts = || state.hosts.keys().cloned().collect();
    let keys = || state.keys.keys().cloned().collect();
    let accounts = |host: &str| {
        state
            .hosts
            .get(host)
            .map_or_else(Vec::new, |host| host.users.iter().cloned().collect())
    };
    match (path, words) {
        ([], []) | (["connect"], []) => hosts(),
        ([], [host]) | (["connect"], [host]) => accounts(host),
        (["host", "show" | "rm" | "edit" | "rename" | "trust" | "test"], [])
        | (["host", "remote", _], [])
        | (["user", _], []) => hosts(),
        (["host", "test"], [host])
        | (["host", "remote", _], [host])
        | (["user", "keys" | "bind" | "unbind" | "default" | "rm"], [host]) => accounts(host),
        (["user", "bind" | "unbind"], [_, _]) => keys(),
        (
            [
                "key",
                "show" | "pub" | "passphrase" | "rename" | "rm" | "install" | "revoke",
            ],
            [],
        ) => keys(),
        (["key", "install" | "revoke"], [_]) => hosts(),
        (["key", "install" | "revoke"], [_, host]) => accounts(host),
        _ => Vec::new(),
    }
}
