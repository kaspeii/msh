use crate::{Result, model::State};
use clap::{Command, ValueEnum};
use std::collections::BTreeSet;
mod profile;
pub(crate) use profile::Profile;

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum Shell {
    Bash,
    Fish,
    Powershell,
}

impl Shell {
    pub(crate) fn detect() -> Option<Self> {
        // SHELL names the login shell, which can differ from the calling shell.
        let name = parent_name()?.to_ascii_lowercase();
        match name.trim().trim_end_matches(".exe") {
            "bash" => Some(Self::Bash),
            "fish" => Some(Self::Fish),
            "pwsh" | "powershell" => Some(Self::Powershell),
            _ => None,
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
            ForEach-Object { if ($null -ne $_.Value) { $_.Value } else { $_.Extent.Text } }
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

/// Returns saved names that fit the next positional argument of the canonical
/// command path. The path uses full command names even when the user types aliases.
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
        (["completion"] | ["completion", _], []) => {
            ["bash", "fish", "powershell"].map(String::from).into()
        }
        ([], []) | (["connect"], []) => hosts(),
        ([], [host]) | (["connect"], [host]) => accounts(host),
        (["host", "show" | "rm" | "edit" | "rename" | "trust" | "test"], [])
        | (["host", "remote", _], [])
        | (["host", "user", _], [])
        | (["key", "authorized"], []) => hosts(),
        (["host", "test"], [host])
        | (["host", "remote", _], [host])
        | (["host", "user", "default" | "rm"], [host])
        | (["key", "authorized"], [host]) => accounts(host),
        (
            [
                "key",
                "show" | "pub" | "passphrase" | "rename" | "rm" | "install" | "revoke" | "bind",
            ],
            [],
        ) => keys(),
        (["key", "install" | "revoke" | "bind"], [_]) => hosts(),
        (["key", "install" | "revoke" | "bind"], [_, host]) => accounts(host),
        (["key", "unbind"], []) => state
            .hosts
            .values()
            .flat_map(|host| host.bindings.values().flatten())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .cloned()
            .collect(),
        (["key", "unbind"], [key]) => {
            let key = key.to_ascii_lowercase();
            state
                .hosts
                .iter()
                .filter(|(_, host)| host.bindings.values().any(|keys| keys.contains(&key)))
                .map(|(name, _)| name.clone())
                .collect()
        }
        (["key", "unbind"], [key, host]) => {
            let key = key.to_ascii_lowercase();
            state
                .hosts
                .get(&host.to_ascii_lowercase())
                .into_iter()
                .flat_map(|host| &host.bindings)
                .filter(|(_, keys)| keys.contains(&key))
                .map(|(user, _)| user.clone())
                .collect()
        }
        _ => Vec::new(),
    }
}
