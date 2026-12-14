use crate::{Result, model::State};
use clap::{Command, ValueEnum};
use std::collections::BTreeSet;
mod profile;
pub(crate) use profile::Profile;

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
/// Shells for which msh can generate a completion script.
pub(crate) enum Shell {
    Bash,
    Fish,
    Powershell,
    /// Command Prompt extended with Clink.
    Cmd,
}

impl Shell {
    /// Detects the shell by the immediate parent process name.
    pub(crate) fn detect() -> Option<Self> {
        // SHELL names the login shell, which can differ from the calling shell.
        let name = parent_name()?.to_ascii_lowercase();
        match name.trim().trim_end_matches(".exe") {
            "bash" => Some(Self::Bash),
            "fish" => Some(Self::Fish),
            "pwsh" | "powershell" => Some(Self::Powershell),
            #[cfg(windows)]
            "cmd" => Some(Self::Cmd),
            _ => None,
        }
    }

    /// Returns the shell label shown in the menu and status output.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Bash => "Bash",
            Self::Fish => "Fish",
            Self::Powershell => "PowerShell",
            Self::Cmd => "CMD (Clink)",
        }
    }
}

#[cfg(unix)]
fn parent_name() -> Option<String> {
    let pid = rustix::process::getppid()?.as_raw_pid();
    std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()
}

#[cfg(windows)]
fn parent_name() -> Option<String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
    };

    // Both lookups use the same snapshot, regardless of enumeration order.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return None;
    }
    // The snapshot is a new handle owned by this function.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let find = |pid| {
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
        while ok != 0 {
            if entry.th32ProcessID == pid {
                return Some(entry);
            }
            ok = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
        }
        None
    };
    let parent = find(find(std::process::id())?.th32ParentProcessID)?;
    let len = parent.szExeFile.iter().position(|&c| c == 0)?;
    String::from_utf16(&parent.szExeFile[..len]).ok()
}

/// Returns the adapter script for the given shell.
pub(crate) fn script(shell: Shell) -> &'static str {
    match shell {
        Shell::Bash => {
            r#"_msh_complete() {
    local -a raw=("${COMP_WORDS[@]:1:COMP_CWORD}") words=()
    local replace_prefix='' word
    local index join=0 i
    for ((i = 0; i < ${#raw[@]}; i++)); do
        word=${raw[i]}
        index=$((${#words[@]} - 1))
        if (( index >= 0 )) && [[ $word == @ || $word == : || $word == = ]]; then
            words[index]+=$word
            join=1
            if (( i >= ${#raw[@]} - 2 )); then replace_prefix=${words[index]}; fi
        elif (( join )); then
            words[index]+=$word
            join=0
        else
            words+=("$word")
        fi
    done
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
            ForEach-Object { if ($null -ne $_.Value) { $_.Value } else { $_.Extent.Text } }
    )
    & msh __complete -- @words "$wordToComplete" | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"#
        }
        Shell::Cmd => include_str!("completion/clink.lua"),
    }
}

/// Reads the UTF-8 words sent by Clink, including an empty final prefix.
/// NUL delimiters keep the typed text out of the child process command line.
pub(crate) fn read_clink_words() -> Result<Vec<String>> {
    let input = std::io::read_to_string(std::io::stdin().lock())?;
    let words = input.strip_suffix('\0').ok_or("incomplete Clink input")?;
    Ok(words.split('\0').map(str::to_owned).collect())
}

/// Emits matching CLI operands, prioritizing recorded identities for the selected
/// account while leaving explicit testing and installation open to any local key.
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
    let mut priority = BTreeSet::new();
    let retained = matches!(path.as_slice(), ["key", "revoke" | "forget"]);
    if prefix.starts_with("--key=") || option_value == Some("key") {
        let flag = if prefix.starts_with("--key=") {
            "--key="
        } else {
            ""
        };
        // Resolve only unambiguous accounts. Explicit USER@HOST also addresses archives.
        let raw = positional.first().copied().unwrap_or_default();
        let (login, alias) = raw
            .split_once('@')
            .map_or((positional.get(1).copied(), raw), |(u, h)| (Some(u), h));
        let alias = alias.to_ascii_lowercase();
        let host = state.hosts.get(&alias);
        let login = login.or_else(|| host?.effective_user().map(|(user, _)| user));
        for id in state.ids(retained) {
            let installed = retained
                && state.installations.iter().any(|entry| {
                    entry.host == alias
                        && Some(entry.user.as_str()) == login
                        && entry.key == id
                        && (path.last() == Some(&"forget")
                            || entry.retired.as_ref().is_none_or(|old| {
                                host.is_some_and(|h| {
                                    h.hostname == old.hostname && h.port == old.port
                                })
                            }))
                });
            match path.as_slice() {
                ["key", "unbind"]
                    if !login
                        .and_then(|u| host?.bindings.get(u))
                        .is_some_and(|ids| ids.iter().any(|key| key == id)) =>
                {
                    continue;
                }
                ["key", "forget"] if !installed => continue,
                ["key", "revoke"] if !installed && !state.keys.contains_key(id) => continue,
                _ => {}
            }
            let candidates = if installed {
                &mut priority
            } else {
                &mut candidates
            };
            let short = format!("{flag}{}", state.short(id));
            candidates.insert(if short.len() < prefix.len() {
                format!("{flag}{id}")
            } else {
                short
            });
        }
    } else if option_value == Some("from") {
        candidates.extend(state.hosts.keys().cloned());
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
    } else {
        candidates.extend(in_values(state, &path, &positional));
    }
    if !prefix.is_empty()
        && (option_value == Some("from")
            || option_value.is_none() && account_operand(&path, &positional))
    {
        for (name, host) in &state.hosts {
            for user in &host.users {
                candidates.insert(format!("{user}@{name}"));
            }
        }
    }
    for value in priority
        .into_iter()
        .chain(candidates)
        .filter(|value| value.starts_with(&prefix))
    {
        crate::output::outln!("{value}")?;
    }
    Ok(())
}

/// Identifies a positional operand that accepts USER@HOST.
fn account_operand(path: &[&str], words: &[&str]) -> bool {
    matches!(
        (path, words),
        (
            [] | ["connect"]
                | ["host", "test"]
                | ["host", "remote", _]
                | ["host", "user", "add" | "rm" | "default" | "show"]
                | [
                    "key",
                    "authorized"
                        | "sync"
                        | "install"
                        | "revoke"
                        | "bind"
                        | "unbind"
                        | "record"
                        | "forget"
                        | "regen"
                        | "pub"
                        | "show"
                        | "comment"
                        | "passphrase"
                ],
            []
        )
    )
}

/// Returns saved names that fit the next positional argument of the canonical
/// command path. The path uses full command names even when the user types aliases.
fn in_values(state: &State, path: &[&str], words: &[&str]) -> Vec<String> {
    let hosts = || state.hosts.keys().cloned().collect();

    let accounts = |host: &str| {
        state
            .hosts
            .get(&host.to_ascii_lowercase())
            .map_or_else(Vec::new, |host| host.users.iter().cloned().collect())
    };
    match (path, words) {
        (["completion"] | ["completion", _], []) => Shell::value_variants()
            .iter()
            .filter_map(|shell| shell.to_possible_value())
            .map(|value| value.get_name().to_owned())
            .collect(),
        ([], []) | (["connect"], []) => hosts(),
        ([], [host]) | (["connect"], [host]) => accounts(host),
        (["host", "show" | "rm" | "edit" | "rename" | "trust" | "test"], [])
        | (["host", "remote", _], [])
        | (["host", "user", _], [])
        | (["key", "authorized" | "sync"], []) => hosts(),
        (["host", "test"], [host])
        | (["host", "remote", _], [host])
        | (["host", "user", "default" | "rm"], [host])
        | (["key", "authorized" | "sync"], [host]) => accounts(host),
        (
            [
                "key",
                "install" | "revoke" | "bind" | "unbind" | "record" | "forget" | "regen",
            ],
            [],
        ) => hosts(),
        (
            [
                "key",
                "install" | "revoke" | "bind" | "unbind" | "record" | "forget",
            ],
            [host],
        ) => accounts(host),
        (["key", "pub" | "show" | "comment" | "passphrase"], []) => state
            .hosts
            .keys()
            .cloned()
            .chain(state.keys.keys().map(|id| state.short(id).to_owned()))
            .collect(),
        (["key", "rm" | "installations"], []) => state
            .ids(path[1] == "installations")
            .into_iter()
            .map(|id| state.short(id).to_owned())
            .collect(),
        _ => Vec::new(),
    }
}
