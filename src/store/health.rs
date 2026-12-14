//! Local profile diagnostics and conservative repair of derived files.

use super::{Store, atomic_write, ensure_directory, metadata, read_optional};
use crate::{Result, integration, model::State, permissions};
use std::io::{self, Write};

impl Store {
    /// Checks the canonical profile, journal, key pairs and integration. Repair
    /// uses the profile write lock and only recreates identifiable managed data.
    pub(crate) fn check_config(&self, repair: bool) -> Result<()> {
        let _lock = if repair && metadata(&self.root)?.is_some() {
            Some(self.lock()?)
        } else {
            let path = self.root.join("state.lock");
            if metadata(&path)?.is_some() {
                permissions::managed(&path, false, false)?;
                let file = std::fs::File::open(path)?;
                file.lock_shared()?;
                Some(file)
            } else {
                None
            }
        };
        let (state, original) = self.snapshot()?;
        let journal = self.root.join("recovery.toml");
        let projection = self.root.join("config");
        let fragment = integration::render(&state, &self.root)?;
        let actual = read_optional(&projection)?;
        let key_root = self.key_root();
        if metadata(&key_root)?.is_some() {
            permissions::managed(&key_root, true, false)?;
        }
        let mut out = io::stdout().lock();
        let mut problems = 0;
        crate::output::checked(writeln!(out, "OK state.toml and local references"))?;
        let pending = metadata(&journal)?.is_some();
        let drifted =
            (original.is_some() || actual.is_some()) && actual.as_deref() != Some(&fragment);

        if repair {
            if pending || drifted {
                match self.recover(&state) {
                    Ok(()) => {
                        if pending {
                            crate::output::checked(writeln!(out, "REPAIRED transaction journal"))?;
                        }
                        if drifted {
                            crate::output::checked(writeln!(
                                out,
                                "REPAIRED generated OpenSSH configuration"
                            ))?;
                        }
                    }
                    Err(error) => {
                        crate::output::checked(writeln!(
                            out,
                            "FAIL profile recovery: {}",
                            error.to_string().escape_debug()
                        ))?;
                        problems += 1;
                    }
                }
            }
        } else {
            if pending {
                let recovery = read_optional(&journal)?.expect("present transaction journal");
                if let Err(error) = toml::from_str::<super::Recovery>(&recovery) {
                    crate::output::checked(writeln!(
                        out,
                        "FAIL invalid transaction journal: {}",
                        error.to_string().escape_debug()
                    ))?;
                } else {
                    crate::output::checked(writeln!(out, "FAIL unfinished profile transaction"))?;
                }
                problems += 1;
            }
            if drifted {
                crate::output::checked(writeln!(
                    out,
                    "FAIL generated OpenSSH configuration differs from state"
                ))?;
                problems += 1;
            }
        }
        if !drifted {
            crate::output::checked(writeln!(out, "OK generated OpenSSH configuration"))?;
        }

        for (name, kind) in &state.keys {
            let label = state.display_id(name);
            match kind.check_pair(&state.directory(&self.key_root(), name), name, repair) {
                Ok(rebuilt) => {
                    if rebuilt {
                        crate::output::checked(writeln!(out, "REPAIRED {label} public key"))?;
                    } else {
                        crate::output::checked(writeln!(out, "OK {label} public identity"))?;
                    }
                    let directory = state.directory(&self.key_root(), name);
                    let actual = kind.read_public(&directory)?;
                    let public = crate::keys::public_identity(&actual)?;
                    for entry in state.installations.iter().filter(|entry| {
                        entry.key == *name && entry.retired.is_none() && entry.public_key != public
                    }) {
                        crate::output::checked(writeln!(
                            out,
                            "FAIL {label}: recorded public key differs for {}@{}",
                            entry.user, entry.host
                        ))?;
                        problems += 1;
                    }
                }
                Err(error) => {
                    crate::output::checked(writeln!(
                        out,
                        "FAIL {label}: {}",
                        error.to_string().escape_debug()
                    ))?;
                    problems += 1;
                }
            }
        }
        match self.check_include(&state, repair) {
            Ok(Some(status)) => crate::output::checked(writeln!(out, "{status}"))?,
            Ok(None) => {}
            Err(error) => {
                crate::output::checked(writeln!(
                    out,
                    "FAIL OpenSSH Include: {}",
                    error.to_string().escape_debug()
                ))?;
                problems += 1;
            }
        }
        if problems > 0 {
            return Err(format!("{problems} issue(s) require attention").into());
        }
        if repair
            && let Some(text) = original
            && toml::from_str::<toml::Table>(&text)?
                .get("format_version")
                .and_then(toml::Value::as_integer)
                != Some(3)
        {
            if read_optional(&self.root.join("state.toml"))?.as_ref() != Some(&text) {
                return Err("profile changed during repair".into());
            }
            self.transact_locked(|_, _| Ok(()))?;
            crate::output::checked(writeln!(out, "REPAIRED migrated state to format 3"))?;
        }
        Ok(())
    }

    /// Repairs only a managed block that exists or was explicitly enabled.
    /// A recorded opt-out prevents recreating a missing Include.
    fn check_include(&self, state: &State, repair: bool) -> Result<Option<&'static str>> {
        let Some(directory) = &self.ssh_directory else {
            return Ok(None);
        };
        let path = directory.join("config");
        permissions::parents(&path)?;
        if metadata(directory)?.is_some() {
            permissions::managed(directory, true, false)?;
        }
        if metadata(&path)?.is_some() {
            permissions::managed(&path, false, false)?;
        }
        let choice_file = self.root.join("openssh-choice");
        if metadata(&choice_file)?.is_some() {
            permissions::managed(&choice_file, false, false)?;
        }
        let choice = read_optional(&choice_file)?;
        let choice = choice.as_deref().map(str::trim);
        if !matches!(
            choice,
            None | Some("enabled" | "requested" | "disabled" | "declined")
        ) {
            return Err("invalid OpenSSH integration choice".into());
        }
        let previous = read_optional(&path)?;
        let content = previous.as_deref().unwrap_or_default();
        let fragment = self.root.join("config");
        let present = integration::enabled(content)?;
        let enabled = choice != Some("disabled")
            && (present || matches!(choice, Some("enabled" | "requested")));
        if enabled && metadata(&fragment)?.is_none() {
            if repair && metadata(&self.root)?.is_some() {
                atomic_write(
                    &fragment,
                    integration::render(state, &self.root)?.as_bytes(),
                )?;
            } else {
                return Err("managed Include points to a missing configuration".into());
            }
        }
        let desired = if enabled {
            let desired = integration::repaired(content, &fragment)?;
            integration::check_conflicts(&path, &desired, &fragment, state)?;
            desired
        } else {
            integration::altered(content, &fragment, false)?
        };
        let changed = desired != content;
        if changed {
            if !repair {
                return Err(
                    "managed Include differs from the saved integration choice or path".into(),
                );
            }
            ensure_directory(directory)?;
            let pending = super::prepare(&path, desired.as_bytes())?;
            if read_optional(&path)? != previous {
                return Err("SSH config changed outside msh; retry repair".into());
            }
            super::persist(pending, &path)?;
        }
        if repair && enabled && matches!(choice, None | Some("requested")) {
            atomic_write(&choice_file, b"enabled\n")?;
            return Ok(Some("REPAIRED OpenSSH Include metadata"));
        }
        Ok(Some(if changed {
            "REPAIRED OpenSSH Include"
        } else if enabled {
            "OK OpenSSH Include"
        } else {
            "OK OpenSSH integration disabled"
        }))
    }
}
