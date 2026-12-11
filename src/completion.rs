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
    local replace_prefix=''
    local last=$((${#words[@]} - 1))
    if (( last >= 2 )) && [[ ${words[last-1]} == '@' ]]; then
        replace_prefix="${words[last-2]}@"
        words[last-2]="${replace_prefix}${words[last]}"
        unset 'words[last-1]' 'words[last]'
    elif (( last >= 1 )) && [[ ${words[last]} == '@' ]]; then
        replace_prefix="${words[last-1]}@"
        words[last-1]="$replace_prefix"
        unset 'words[last]'
    fi
    mapfile -t COMPREPLY < <(command msh __complete -- "${words[@]}")
    if [[ -n $replace_prefix ]]; then
        COMPREPLY=("${COMPREPLY[@]#"$replace_prefix"}")
    fi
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
    let mut option_value = None;
    for word in &words {
        if option_value.take().is_some() {
            continue;
        }
        if let Some(long) = word.strip_prefix("--") {
            let context = if path.is_empty() && !positional.is_empty() {
                command.find_subcommand("connect").unwrap_or(node)
            } else {
                node
            };
            if !long.contains('=')
                && context
                    .get_arguments()
                    .chain(command.get_arguments())
                    .any(|arg| arg.get_long() == Some(long) && arg.get_action().takes_values())
            {
                option_value = Some(long);
            }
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
    if prefix.starts_with("--key=") {
        candidates.extend(state.keys.keys().map(|name| format!("--key={name}")));
    } else if option_value == Some("key") {
        candidates.extend(state.keys.keys().cloned());
    } else if option_value.is_some() {
        return Ok(());
    } else if prefix.starts_with('-') {
        let context = if path.is_empty() && !positional.is_empty() {
            command.find_subcommand("connect").unwrap_or(node)
        } else {
            node
        };
        candidates.extend(
            context
                .get_arguments()
                .chain(command.get_arguments())
                .filter(|arg| !arg.is_hide_set())
                .filter_map(|arg| arg.get_long())
                .map(|name| format!("--{name}")),
        );
    } else if positional.is_empty() {
        candidates.extend(
            node.get_subcommands()
                .filter(|sub| !sub.is_hide_set())
                .flat_map(|sub| std::iter::once(sub.get_name()).chain(sub.get_visible_aliases()))
                .map(str::to_owned),
        );
        candidates.extend(in_values(state, &path, &positional));
        if matches!(path.as_slice(), [] | ["connect"]) && !prefix.is_empty() {
            candidates.extend(state.hosts.iter().flat_map(|(name, host)| {
                host.users.iter().map(move |user| format!("{user}@{name}"))
            }));
        }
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
        (["user", "bind"], [_, _]) => keys(),
        (["user", "unbind"], [host, user]) => state
            .hosts
            .get(*host)
            .and_then(|host| host.bindings.get(*user))
            .into_iter()
            .flatten()
            .cloned()
            .collect(),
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
