use super::{Shell, script};
use crate::{Result, permissions, store};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(crate) struct Profile {
    pub(crate) shell: Shell,
    pub(crate) path: PathBuf,
}

/// Exact adapter shipped in v0.1.0 through v0.1.3. Never match edited variants.
const PREVIOUS_BASH: &str = r#"_msh_complete() {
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
"#;

/// Classification of a startup file and byte-preserving managed edits.
pub(crate) enum State {
    Disabled,
    Manual,
    /// An intact current or previously released managed block.
    Enabled {
        /// File contents after disabling, or None to remove a file created by msh.
        remaining: Option<String>,
        /// Replacement with the current adapter at the original position, if outdated.
        upgrade: Option<String>,
    },
}

impl State {
    pub(crate) fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }
}

impl std::fmt::Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Enabled {
                upgrade: Some(_), ..
            } => "enabled (update available, run msh completion enable bash)",
            Self::Enabled { .. } => "enabled",
            Self::Manual => "configured manually",
            Self::Disabled => "disabled",
        })
    }
}

impl Profile {
    /// Resolves the shell startup file or the script in the user's Clink profile.
    pub(crate) fn locate(shell: Shell) -> Result<Self> {
        let home = store::account_home()?;
        let path = match shell {
            Shell::Bash => home.join(".bashrc"),
            Shell::Fish => config_dir(&home).join("fish/completions/msh.fish"),
            #[cfg(unix)]
            Shell::Powershell => {
                config_dir(&home).join("powershell/Microsoft.PowerShell_profile.ps1")
            }
            #[cfg(windows)]
            Shell::Powershell => {
                let dirs = directories::UserDirs::new().ok_or("cannot locate user folders")?;
                let legacy =
                    super::parent_name().is_some_and(|p| p.eq_ignore_ascii_case("powershell.exe"));
                dirs.document_dir()
                    .ok_or("cannot locate Documents")?
                    .join(if legacy {
                        "WindowsPowerShell"
                    } else {
                        "PowerShell"
                    })
                    .join("Microsoft.PowerShell_profile.ps1")
            }
            #[cfg(windows)]
            Shell::Cmd => {
                let profile = if let Some(path) =
                    std::env::var_os("CLINK_PROFILE").filter(|path| !path.is_empty())
                {
                    let path = PathBuf::from(path);
                    let path = match path.strip_prefix("~") {
                        Ok(rest) => home.join(rest),
                        Err(_) => path,
                    };
                    if !path.is_absolute() {
                        return Err("CLINK_PROFILE must be an absolute path or start with ~".into());
                    }
                    path
                } else {
                    directories::BaseDirs::new()
                        .ok_or("cannot locate Local AppData")?
                        .data_local_dir()
                        .join("clink")
                };
                profile.join("msh-completion.lua")
            }
            #[cfg(not(windows))]
            Shell::Cmd => return Err("CMD integration requires Windows and Clink".into()),
        };
        Ok(Self { shell, path })
    }

    /// Returns block delimiters in the script's comment syntax.
    fn markers(&self) -> (&'static str, &'static str) {
        if self.shell == Shell::Cmd {
            ("-- >>> msh completion", "-- <<< msh completion <<<")
        } else {
            ("# >>> msh completion", "# <<< msh completion <<<")
        }
    }

    /// Validates ownership and access permissions before reading the startup file.
    fn read(&self) -> Result<Option<String>> {
        permissions::parents(&self.path)?;
        if store::metadata(&self.path)?.is_some() {
            match self.shell {
                #[cfg(windows)]
                Shell::Powershell => permissions::powershell_profile(&self.path),
                _ => permissions::managed(&self.path, false, false),
            }?;
        }
        let text = store::read_optional(&self.path)?;
        if text.as_ref().is_some_and(|s| s.contains('\0')) {
            return Err("unsupported shell profile encoding; use completion print".into());
        }
        Ok(text)
    }

    /// Encodes whether msh created the file or supplied a missing final newline.
    fn block(&self, kind: &str, newline: &str, adapter: &str) -> String {
        let (start, end) = self.markers();
        let prefix = if kind == "joined" { "\n" } else { "" };
        format!("{prefix}{start} {kind} >>>\n{adapter}{end}\n").replace('\n', newline)
    }

    /// Recognizes intact managed blocks and protects preexisting manual scripts.
    fn inspect(&self, text: &str) -> Result<State> {
        let (start, end) = self.markers();
        if !text.contains(start) && !text.contains(end) {
            if self.shell == Shell::Cmd {
                // This path is dedicated to msh, so any other script is user-owned.
                return Ok(if text.is_empty() {
                    State::Disabled
                } else {
                    State::Manual
                });
            }
            let manual = text.trim_start_matches('\u{feff}').lines().any(|line| {
                let line = line.trim_start().to_ascii_lowercase();
                !line.starts_with('#')
                    && (line.contains("msh completion")
                        || line.contains("msh.exe completion")
                        || line.starts_with("complete -c msh ")
                        || line.contains("__msh_complete")
                        || line.contains("_msh_complete()")
                        || line.contains("register-argumentcompleter -native -commandname msh "))
            });
            return Ok(if manual {
                State::Manual
            } else {
                State::Disabled
            });
        }
        if text.matches(start).count() == 1 && text.matches(end).count() == 1 {
            for kind in ["created", "joined", "added"] {
                for newline in ["\n", "\r\n"] {
                    let current = self.block(kind, newline, script(self.shell));
                    let (before, after, upgrade) =
                        if let Some((before, after)) = text.split_once(&current) {
                            (before, after, None)
                        } else if self.shell == Shell::Bash
                            && let Some((before, after)) =
                                text.split_once(&self.block(kind, newline, PREVIOUS_BASH))
                        {
                            (before, after, Some(format!("{before}{current}{after}")))
                        } else {
                            continue;
                        };
                    if kind != "joined" && !before.is_empty() && !before.ends_with('\n') {
                        continue;
                    }
                    let remaining = if kind == "created" && before.is_empty() && after.is_empty() {
                        None
                    } else {
                        let separator = if kind == "joined" && !after.is_empty() {
                            newline
                        } else {
                            ""
                        };
                        Some(format!("{before}{separator}{after}"))
                    };
                    return Ok(State::Enabled { remaining, upgrade });
                }
            }
        }
        Err(format!(
            "modified or duplicate msh completion block in {}; review it manually",
            self.path.display()
        )
        .into())
    }

    pub(crate) fn status(&self) -> Result<State> {
        self.inspect(&self.read()?.unwrap_or_default())
    }

    /// Installs or upgrades an intact block, preserving unrelated profile bytes.
    pub(crate) fn set(&self, enable: bool) -> Result<()> {
        let original = self.read()?;
        let text = original.as_deref().unwrap_or_default();
        let changed = match (self.inspect(text)?, enable) {
            (State::Manual, _) => {
                return Err(format!(
                    "manual completion setup in {}; left unchanged",
                    self.path.display()
                )
                .into());
            }
            (State::Enabled { remaining, .. }, false) => remaining,
            (
                State::Enabled {
                    upgrade: Some(updated),
                    ..
                },
                true,
            ) => Some(updated),
            (State::Disabled, true) => {
                let newline = if text.contains("\r\n") || (cfg!(windows) && !text.contains('\n')) {
                    "\r\n"
                } else {
                    "\n"
                };
                let kind = if original.is_none() {
                    "created"
                } else if !text.is_empty() && !text.ends_with('\n') {
                    "joined"
                } else {
                    "added"
                };
                Some(format!(
                    "{text}{}",
                    self.block(kind, newline, script(self.shell))
                ))
            }
            _ => return Ok(()),
        };
        let parent = self.path.parent().ok_or("missing profile directory")?;
        store::ensure_directory(parent)?;
        let pending = changed
            .map(|s| store::prepare(&self.path, s.as_bytes()))
            .transpose()?;
        if self.read()? != original {
            return Err("shell profile changed during setup; retry".into());
        }
        match pending {
            None => fs::remove_file(&self.path)?,
            Some(file) if original.is_none() => {
                #[cfg(windows)]
                permissions::managed(file.path(), false, false)?;
                file.persist_noclobber(&self.path)?;
            }
            Some(file) => replace(file, &self.path)?,
        }
        store::sync_directory(parent)
    }
}

fn config_dir(home: &Path) -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".config"))
}

#[test]
/// Exercises completion edits and owner validation for new and existing profiles.
fn profile_round_trip_and_conflicts() -> Result<()> {
    #[cfg(windows)]
    let temp = tempfile::tempdir_in(directories::BaseDirs::new().unwrap().data_local_dir())?;
    #[cfg(unix)]
    let temp = tempfile::tempdir()?;
    for shell in [Shell::Bash, Shell::Fish, Shell::Powershell] {
        let profile = Profile {
            shell,
            path: temp.path().join(format!("{shell:?}")),
        };
        profile.set(true)?;
        // A newly created file must belong to the user even in an elevated process.
        permissions::managed(&profile.path, false, false)?;
        assert!(matches!(profile.status()?, State::Enabled { .. }));
        profile.set(false)?;
        assert!(!profile.path.exists());
        for original in ["", "# mine", "# mine\n", "\u{feff}# привет\r\n# end"] {
            if cfg!(windows) && shell == Shell::Powershell {
                // Simulate a preexisting Windows profile using the default token owner.
                fs::write(&profile.path, original)?;
            } else {
                store::atomic_write(&profile.path, original.as_bytes())?;
            }
            profile.set(true)?;
            let once = fs::read(&profile.path)?;
            profile.set(true)?;
            assert_eq!(fs::read(&profile.path)?, once);
            profile.set(false)?;
            profile.set(false)?;
            assert_eq!(fs::read_to_string(&profile.path)?, original);
        }
        store::atomic_write(&profile.path, b"# before\n")?;
        profile.set(true)?;
        let block = fs::read_to_string(&profile.path)?;
        fs::write(&profile.path, format!("{block}# after\n"))?;
        profile.set(false)?;
        assert_eq!(fs::read_to_string(&profile.path)?, "# before\n# after\n");
        for conflict in [
            block.replace(profile.markers().1, "# changed"),
            block.repeat(2),
            "msh completion fish | source".into(),
        ] {
            fs::write(&profile.path, &conflict)?;
            assert!(profile.set(false).is_err());
            assert!(profile.set(true).is_err());
            assert_eq!(fs::read_to_string(&profile.path)?, conflict);
        }
    }
    Ok(())
}

#[test]
/// Checks that CMD uses a Lua script and preserves a manually installed script.
fn clink_script_round_trip() -> Result<()> {
    #[cfg(windows)]
    let temp = tempfile::tempdir_in(directories::BaseDirs::new().unwrap().data_local_dir())?;
    #[cfg(unix)]
    let temp = tempfile::tempdir()?;
    let profile = Profile {
        shell: Shell::Cmd,
        path: temp.path().join("msh-completion.lua"),
    };
    profile.set(true)?;
    let first = fs::read_to_string(&profile.path)?;
    assert!(first.starts_with("-- >>> msh completion"));
    profile.set(true)?;
    assert_eq!(fs::read_to_string(&profile.path)?, first);
    assert!(matches!(profile.status()?, State::Enabled { .. }));
    profile.set(false)?;
    assert!(!profile.path.exists());

    let manual = b"-- user script\n";
    store::atomic_write(&profile.path, manual)?;
    assert!(matches!(profile.status()?, State::Manual));
    assert!(profile.set(true).is_err());
    assert!(profile.set(false).is_err());
    assert_eq!(fs::read(&profile.path)?, manual);
    Ok(())
}

#[cfg(unix)]
fn replace(file: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    file.as_file()
        .set_permissions(fs::metadata(path)?.permissions())?;
    file.persist(path)?;
    Ok(())
}

#[cfg(windows)]
fn replace(file: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    use std::{os::windows::ffi::OsStrExt, ptr};
    use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
    let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let pending = file.into_temp_path();
    // ReplaceFileW retains the original profile's DACL. Both paths are NUL-terminated.
    if unsafe {
        ReplaceFileW(
            wide(path).as_ptr(),
            wide(&pending).as_ptr(),
            ptr::null(),
            0,
            ptr::null(),
            ptr::null(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// A released Bash block upgrades in place and still restores the original file.
/// A single user change must prevent both replacement and removal.
#[cfg(test)]
#[test]
fn previous_bash_upgrades_without_touching_user_text() -> Result<()> {
    #[cfg(windows)]
    let temp = tempfile::tempdir_in(directories::BaseDirs::new().unwrap().data_local_dir())?;
    #[cfg(unix)]
    let temp = tempfile::tempdir()?;
    let profile = Profile {
        shell: Shell::Bash,
        path: temp.path().join("bashrc"),
    };
    for newline in ["\n", "\r\n"] {
        for (kind, before, after) in [
            ("created", "", ""),
            ("joined", "# original", ""),
            ("added", "# before\n", "# after\n"),
        ] {
            let old = format!(
                "{before}{}{after}",
                profile.block(kind, newline, PREVIOUS_BASH)
            );
            store::atomic_write(&profile.path, old.as_bytes())?;
            assert!(profile.status()?.to_string().contains("update available"));
            assert_eq!(fs::read_to_string(&profile.path)?, old);
            profile.set(true)?;
            profile.set(true)?;
            assert_eq!(
                fs::read_to_string(&profile.path)?,
                format!(
                    "{before}{}{after}",
                    profile.block(kind, newline, script(Shell::Bash))
                )
            );
            profile.set(false)?;
            if kind == "created" {
                assert!(!profile.path.exists());
            } else {
                assert_eq!(
                    fs::read_to_string(&profile.path)?,
                    format!("{before}{after}")
                );
            }
            let edited = old.replace("local last", "local custom");
            store::atomic_write(&profile.path, edited.as_bytes())?;
            assert!(profile.set(true).is_err());
            assert!(profile.set(false).is_err());
            assert_eq!(fs::read_to_string(&profile.path)?, edited);
        }
    }
    Ok(())
}
