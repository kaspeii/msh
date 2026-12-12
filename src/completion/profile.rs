use super::{Shell, script};
use crate::{Result, permissions, store};
use std::{
    fs,
    path::{Path, PathBuf},
};

const START: &str = "# >>> msh completion";
const END: &str = "# <<< msh completion <<<";

pub(crate) struct Profile {
    pub(crate) shell: Shell,
    pub(crate) path: PathBuf,
}

pub(crate) enum State {
    Disabled,
    Manual,
    Enabled { remaining: Option<String> },
}

impl State {
    pub(crate) fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }
}

impl std::fmt::Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Enabled { .. } => "enabled",
            Self::Manual => "configured manually",
            Self::Disabled => "disabled",
        })
    }
}

impl Profile {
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
        };
        Ok(Self { shell, path })
    }

    pub(crate) fn name(&self) -> &'static str {
        match self.shell {
            Shell::Powershell => "PowerShell",
            Shell::Bash => "Bash",
            Shell::Fish => "Fish",
        }
    }

    fn read(&self) -> Result<Option<String>> {
        permissions::parents(&self.path)?;
        if store::metadata(&self.path)?.is_some() {
            permissions::managed(&self.path, false, false)?;
        }
        let text = store::read_optional(&self.path)?;
        if text.as_ref().is_some_and(|s| s.contains('\0')) {
            return Err("unsupported shell profile encoding; use completion print".into());
        }
        Ok(text)
    }

    // Remember whether we created the file or supplied its missing final newline.
    fn block(&self, kind: &str, newline: &str) -> String {
        let prefix = if kind == "joined" { "\n" } else { "" };
        format!("{prefix}{START} {kind} >>>\n{}{END}\n", script(self.shell)).replace('\n', newline)
    }

    fn inspect(&self, text: &str) -> Result<State> {
        if !text.contains(START) && !text.contains(END) {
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
        if text.matches(START).count() == 1 && text.matches(END).count() == 1 {
            for kind in ["created", "joined", "added"] {
                for newline in ["\n", "\r\n"] {
                    let block = self.block(kind, newline);
                    if let Some((before, after)) = text.split_once(&block) {
                        if kind != "joined" && !before.is_empty() && !before.ends_with('\n') {
                            continue;
                        }
                        let remaining =
                            if kind == "created" && before.is_empty() && after.is_empty() {
                                None
                            } else {
                                let separator = if kind == "joined" && !after.is_empty() {
                                    newline
                                } else {
                                    ""
                                };
                                Some(format!("{before}{separator}{after}"))
                            };
                        return Ok(State::Enabled { remaining });
                    }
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
            (State::Enabled { remaining }, false) => remaining,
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
                Some(format!("{text}{}", self.block(kind, newline)))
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
        assert!(matches!(profile.status()?, State::Enabled { .. }));
        profile.set(false)?;
        assert!(!profile.path.exists());
        for original in ["", "# mine", "# mine\n", "\u{feff}# привет\r\n# end"] {
            fs::write(&profile.path, original)?;
            profile.set(true)?;
            let once = fs::read(&profile.path)?;
            profile.set(true)?;
            assert_eq!(fs::read(&profile.path)?, once);
            profile.set(false)?;
            profile.set(false)?;
            assert_eq!(fs::read_to_string(&profile.path)?, original);
        }
        fs::write(&profile.path, "# before\n")?;
        profile.set(true)?;
        let block = fs::read_to_string(&profile.path)?;
        fs::write(&profile.path, format!("{block}# after\n"))?;
        profile.set(false)?;
        assert_eq!(fs::read_to_string(&profile.path)?, "# before\n# after\n");
        for conflict in [
            block.replace(END, "# changed"),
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
