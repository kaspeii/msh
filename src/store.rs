use crate::{
    Result, integration, keys,
    keys::{KeyKind, PreparedKey},
    model::State,
    permissions,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

mod health;

pub(crate) struct Store {
    root: PathBuf,
    ssh_directory: Option<PathBuf>,
}

#[cfg(windows)]
pub(crate) fn account_home() -> Result<PathBuf> {
    Ok(directories::BaseDirs::new()
        .ok_or("could not locate the home directory")?
        .home_dir()
        .to_owned())
}

#[cfg(unix)]
pub(crate) fn account_home() -> Result<PathBuf> {
    use std::{
        ffi::{CStr, OsStr},
        mem::MaybeUninit,
        os::unix::ffi::OsStrExt,
        ptr,
    };

    let uid = rustix::process::geteuid().as_raw();
    let mut buffer = vec![0u8; 4096];
    loop {
        let mut entry = MaybeUninit::<libc::passwd>::uninit();
        let mut found = ptr::null_mut();
        // getpwuid_r writes the record and its strings into caller-owned storage.
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status).into());
        }
        // A successful lookup with a non-null result supplies a NUL-terminated
        // pw_dir. Copy it before releasing the buffer, preserving non-UTF8 paths.
        if !found.is_null() {
            let dir = unsafe { (*found).pw_dir };
            if !dir.is_null() {
                let path =
                    PathBuf::from(OsStr::from_bytes(unsafe { CStr::from_ptr(dir) }.to_bytes()));
                if path.is_absolute() {
                    return Ok(path);
                }
            }
        }
        return Err(format!("no absolute home directory for effective UID {uid}").into());
    }
}

/// Filesystem changes committed alongside canonical state by a store transaction.
#[derive(Default)]
pub(crate) struct Changes {
    installs: Vec<(String, PreparedKey)>,
    retire: Vec<Cleanup>,
}

impl Changes {
    /// Registers a staged pair by digest. Publication waits for a durable journal.
    pub(crate) fn install(&mut self, state: &mut State, key: PreparedKey) -> Result<String> {
        let id = crate::access::key_id(&key.kind.read_public(key.dir.path())?)?;
        if state.keys.contains_key(&id) {
            return Err(format!("key {id} already exists").into());
        }
        state.keys.insert(id.clone(), key.kind);
        self.installs.push((id.clone(), key));
        Ok(id)
    }

    /// Removes a validated local ID, scheduling cleanup of its actual directory.
    pub(crate) fn remove(&mut self, state: &mut State, id: String, kind: KeyKind) {
        state.keys.remove(&id);
        let (name, number) = state.legacy.remove(&id).unwrap_or((id, 1));
        self.retire(name, number, kind);
    }

    /// Retires a pair only after canonical state no longer refers to it.
    fn retire(&mut self, name: String, number: u32, kind: KeyKind) {
        self.retire.push(Cleanup { name, number, kind });
    }
}

/// Pair eligible for cleanup if it is absent from canonical state.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cleanup {
    name: String,
    number: u32,
    kind: KeyKind,
}

/// Durable rollback and cleanup information, including journals from version 1.
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    cleanup: BTreeMap<String, KeyKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    generations: Vec<Cleanup>,
}

impl Store {
    pub(crate) fn open() -> Result<Self> {
        let override_root = override_path("MSH_STATE_DIR")?;
        let override_ssh = override_path("MSH_SSH_DIR")?;
        let default_ssh = account_home().map(|home| home.join(".ssh"));
        let (root, ssh_directory) = if let Some(root) = override_root {
            (root, override_ssh)
        } else {
            let ssh_dir = match override_ssh {
                Some(dir) => dir,
                None => default_ssh
                    .as_ref()
                    .map_err(|error| error.to_string())?
                    .clone(),
            };
            (ssh_dir.join("msh"), Some(ssh_dir))
        };
        for directory in ssh_directory.iter().chain(default_ssh.iter()) {
            if resolved_path(&root)? == resolved_path(directory)? {
                return Err("state directory must differ from the SSH profile directory".into());
            }
        }
        #[cfg(unix)]
        {
            for directory in ssh_directory.iter().chain(std::iter::once(&root)) {
                permissions::parents(directory)?;
                if metadata(directory)?.is_some() {
                    permissions::managed(directory, true, false)?;
                }
            }
            if let Some(directory) = &ssh_directory {
                let config = directory.join("config");
                if metadata(&config)?.is_some() {
                    permissions::managed(&config, false, false)?;
                }
            }
            // Sudo metadata is only a hint for diagnostics, never an identity source.
            if std::env::var("SUDO_UID")
                .ok()
                .and_then(|value| value.parse::<u32>().ok())
                .is_some_and(|uid| uid != rustix::process::geteuid().as_raw())
            {
                eprintln!(
                    "Warning: sudo changed the effective user. Using msh profile {}.",
                    root.display()
                );
            }
        }
        Ok(Self {
            root,
            ssh_directory,
        })
    }

    pub(crate) fn ssh_dir(&self) -> Result<&Path> {
        self.ssh_directory.as_deref().ok_or_else(|| {
            "set MSH_SSH_DIR to use SSH files with an overridden MSH_STATE_DIR".into()
        })
    }

    pub(crate) fn completion_choice(&self, shell: crate::completion::Shell) -> PathBuf {
        self.root.join(format!("completion-{shell:?}-choice"))
    }

    pub(crate) fn key_root(&self) -> PathBuf {
        self.root.join("keys")
    }

    /// Resolves legacy paths used in pending cleanup and migration.
    fn generation_dir(&self, name: &str, number: u32) -> PathBuf {
        keys::directory(&self.key_root(), name, number)
    }

    pub(crate) fn pairing_root(&self) -> PathBuf {
        self.root.join("pairings")
    }

    pub(crate) fn private_tempdir(&self) -> Result<tempfile::TempDir> {
        permissions::parents(&self.root)?;
        permissions::managed(&self.root, true, false)?;
        let directory = tempfile::Builder::new()
            .prefix(".msh-tmp-")
            .tempdir_in(&self.root)?;
        keys::protect_staging(directory.path())?;
        Ok(directory)
    }

    pub(crate) fn read(&self) -> Result<State> {
        Ok(self.snapshot()?.0)
    }

    /// Treats a missing state as a fresh profile only when no managed data survives.
    /// Recovery must never use an empty key set to interpret an existing journal.
    fn snapshot(&self) -> Result<(State, Option<String>)> {
        if metadata(&self.root)?.is_none() {
            return Ok((State::default(), None));
        }
        permissions::parents(&self.root)?;
        permissions::managed(&self.root, true, false)?;
        for name in ["config", "recovery.toml", "state.lock"] {
            let path = self.root.join(name);
            if metadata(&path)?.is_some() {
                permissions::managed(&path, false, false)?;
            }
        }
        let state_path = self.root.join("state.toml");
        if metadata(&state_path)?.is_none() {
            let empty = State::default();
            let mut remains = metadata(&self.root.join("recovery.toml"))?.is_some();
            for path in [self.key_root(), self.pairing_root()] {
                if metadata(&path)?.is_some() {
                    permissions::managed(&path, true, false)?;
                    remains |= fs::read_dir(path)?.next().transpose()?.is_some();
                }
            }
            if let Some(config) = read_optional(&self.root.join("config"))? {
                remains |= config != integration::render(&empty, &self.root)?;
            }
            if remains {
                return Err(
                    "state.toml is missing but managed data remains; restore state from a backup"
                        .into(),
                );
            }
            return Ok((empty, None));
        }
        permissions::managed(&state_path, false, false)?;
        let text = fs::read_to_string(&state_path)?;
        let state = State::parse(&text, &self.key_root())
            .map_err(|error| format!("cannot read {}: {error}", state_path.display()))?;
        Ok((state, Some(text)))
    }

    pub(crate) fn update<T>(&self, change: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        self.transact(|state, _| change(state))
    }

    /// Stages state and projection, records cleanup, and publishes prepared
    /// pairs before the state that references them. The journal spans crashes.
    pub(crate) fn transact<T>(
        &self,
        change: impl FnOnce(&mut State, &mut Changes) -> Result<T>,
    ) -> Result<T> {
        let _lock = self.lock()?;
        self.transact_locked(change)
    }

    /// Commits under an existing exclusive profile lock, including config repair.
    fn transact_locked<T>(
        &self,
        change: impl FnOnce(&mut State, &mut Changes) -> Result<T>,
    ) -> Result<T> {
        let (mut state, previous) = self.snapshot()?;
        self.recover(&state)?;
        let state_path = self.root.join("state.toml");
        // The callback may stage private files before the journal exists. Establish
        // a durable empty rollback state first, without replacing an external edit.
        let previous = match previous {
            Some(text) => text,
            None => {
                let initial = toml::to_string_pretty(&state)?;
                prepare(&state_path, initial.as_bytes())?.persist_noclobber(&state_path)?;
                sync_directory(&self.root)?;
                initial
            }
        };
        let mut changes = Changes::default();
        let result = change(&mut state, &mut changes)?;
        state.validate()?;
        // Stage legacy copies only after the operation has read its original inputs.
        // Journal both paths so rollback always follows the durable state version.
        for (id, (name, number)) in std::mem::take(&mut state.legacy) {
            let Some(&kind) = state.keys.get(&id) else {
                continue;
            };
            if id == name && number == 1 {
                continue;
            }
            let source = self.generation_dir(&name, number);
            let staged = PreparedKey::duplicate(&self.key_root(), &source, kind)?;
            staged.kind.check_pair(staged.dir.path(), &id, false)?;
            changes.installs.push((id, staged));
            changes.retire(name, number, kind);
        }
        self.check_active_config_conflicts(&state)?;
        let projection = integration::render(&state, &self.root)?;
        let config_path = self.root.join("config");
        let recovery_path = self.root.join("recovery.toml");
        let pending_state = prepare(&state_path, toml::to_string_pretty(&state)?.as_bytes())?;
        let pending_config = prepare(&config_path, projection.as_bytes())?;
        let mut recovery = Recovery {
            generations: changes.retire,
            ..Recovery::default()
        };
        for entry in &recovery.generations {
            let directory = self.generation_dir(&entry.name, entry.number);
            if metadata(&directory)?.is_some() {
                keys::check_removal(&directory, entry.kind)?;
            }
        }
        for (name, key) in &changes.installs {
            if metadata(&self.key_root().join(name))?.is_some() {
                return Err(format!("key directory '{name}' already exists").into());
            }
            recovery.generations.push(Cleanup {
                name: name.clone(),
                number: 1,
                kind: key.kind,
            });
            OpenOptions::new()
                .write(true)
                .open(key.kind.private_file(key.dir.path()))?
                .sync_all()?;
            OpenOptions::new()
                .write(true)
                .open(key.kind.public_file(key.dir.path()))?
                .sync_all()?;
            sync_directory(key.dir.path())?;
        }
        if read_optional(&state_path)?.as_ref() != Some(&previous) {
            return Err("state changed outside msh; retry the operation".into());
        }
        atomic_write(&recovery_path, toml::to_string(&recovery)?.as_bytes())?;
        for (name, key) in changes.installs {
            fs::rename(key.dir.path(), self.key_root().join(name))?;
            sync_directory(&self.key_root())?;
        }
        persist(pending_state, &state_path)?;
        persist(pending_config, &config_path)?;
        self.prune_pairings(&state)?;
        self.finish_recovery(&state, recovery)?;
        Ok(result)
    }

    /// Restores the derived config and reconciles a pending journal with state.
    fn recover(&self, state: &State) -> Result<()> {
        let recovery = read_optional(&self.root.join("recovery.toml"))?
            .map(|text| toml::from_str::<Recovery>(&text))
            .transpose()?;
        if let Some(recovery) = &recovery {
            // Before retiring legacy originals, validate published replacements.
            for entry in &recovery.generations {
                if entry.number == 1
                    && let Some(kind) = state.keys.get(&entry.name)
                    && !state.legacy.contains_key(&entry.name)
                {
                    kind.check_pair(&self.key_root().join(&entry.name), &entry.name, false)?;
                }
            }
            for (name, number) in recovery.cleanup.keys().map(|name| (name, 1)).chain(
                recovery
                    .generations
                    .iter()
                    .map(|entry| (&entry.name, entry.number)),
            ) {
                if crate::model::entity_name(name)? != *name || number == 0 {
                    return Err("invalid key directory in recovery record".into());
                }
            }
        }
        // The journal protects cleanup, while the canonical state also repairs outside edits.
        if recovery.is_some() || metadata(&self.root.join("state.toml"))?.is_some() {
            let path = self.root.join("config");
            let projection = integration::render(state, &self.root)?;
            if read_optional(&path)?.as_deref() != Some(&projection) {
                atomic_write(&path, projection.as_bytes())?;
            }
        }
        if let Some(recovery) = recovery {
            self.finish_recovery(state, recovery)?;
        }
        self.prune_pairings(state)?;
        Ok(())
    }

    // Call while holding the store lock, before changing a managed resource.
    pub(crate) fn read_for_write(&self) -> Result<State> {
        let state = self.read()?;
        self.recover(&state)?;
        Ok(state)
    }

    fn prune_pairings(&self, state: &State) -> Result<()> {
        let root = self.pairing_root();
        if metadata(&root)?.is_none() {
            return Ok(());
        }
        permissions::managed(&root, true, true)?;
        let active: BTreeSet<_> = state
            .hosts
            .values()
            .flat_map(|host| {
                host.users
                    .iter()
                    .map(|user| crate::session::pairing_id(&host.hostname, host.port, user))
            })
            .collect();
        let mut obsolete = Vec::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|id| msh::clipboard_protocol::valid_id(id, 32))
            {
                let path = entry.path();
                permissions::managed(&path, false, true)?;
                if entry.metadata()?.len() != 32 {
                    return Err(format!("invalid managed pairing at {}", path.display()).into());
                }
                if name.to_str().is_some_and(|id| !active.contains(id)) {
                    obsolete.push(path);
                }
            }
        }
        for path in obsolete {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Removes only known pair files from directories unreferenced by state.
    fn finish_recovery(&self, state: &State, recovery: Recovery) -> Result<()> {
        for Cleanup { name, number, kind } in
            recovery
                .generations
                .into_iter()
                .chain(recovery.cleanup.into_iter().map(|(name, kind)| Cleanup {
                    name,
                    number: 1,
                    kind,
                }))
        {
            let directory = self.generation_dir(&name, number);
            if !state
                .keys
                .keys()
                .any(|id| state.directory(&self.key_root(), id) == directory)
                && metadata(&directory)?.is_some()
            {
                keys::remove_pair(&directory, kind)?;
                sync_directory(&self.key_root())?;
            }
        }
        fs::remove_file(self.root.join("recovery.toml"))?;
        sync_directory(&self.root)
    }

    fn check_active_config_conflicts(&self, state: &State) -> Result<()> {
        // A detached state has no effect on user aliases. Enabling integration checks it separately.
        if let Some(directory) = &self.ssh_directory {
            let path = directory.join("config");
            let config = read_optional(&path)?.unwrap_or_default();
            if integration::enabled(&config)? {
                integration::check_conflicts(&path, &config, &self.root.join("config"), state)?;
            }
        }
        Ok(())
    }

    pub(crate) fn preview_config(&self) -> Result<String> {
        integration::render(&self.read()?, &self.root)
    }

    pub(crate) fn set_integration(&self, enabled: bool) -> Result<()> {
        let _lock = self.lock()?;
        self.configure_integration(enabled)
    }

    pub(crate) fn offer_integration(&self, ask: impl FnOnce(&Path) -> Result<bool>) -> Result<()> {
        let Some(directory) = &self.ssh_directory else {
            return Ok(());
        };
        let _lock = self.lock()?;
        let choice = self.root.join("openssh-choice");
        if metadata(&choice)?.is_some() {
            permissions::managed(&choice, false, false)?;
            return Ok(());
        }
        let config = directory.join("config");
        if integration::enabled(&read_optional(&config)?.unwrap_or_default())? {
            return atomic_write(&choice, b"enabled\n");
        }
        if ask(&config)? {
            atomic_write(&choice, b"requested\n")?;
            self.configure_integration(true)
        } else {
            atomic_write(&choice, b"declined\n")
        }
    }

    // Caller holds the profile lock. The Include remains the source of truth.
    fn configure_integration(&self, enabled: bool) -> Result<()> {
        let state = self.read_for_write()?;
        let directory = self.ssh_dir()?;
        let user_config = directory.join("config");
        let previous = read_optional(&user_config)?;
        let content = previous.as_deref().unwrap_or_default();
        let fragment = self.root.join("config");
        let changed = integration::altered(content, &fragment, enabled)?;
        if enabled {
            integration::check_conflicts(&user_config, content, &fragment, &state)?;
            atomic_write(
                &fragment,
                integration::render(&state, &self.root)?.as_bytes(),
            )?;
        }
        if changed != content {
            ensure_directory(directory)?;
            let pending = prepare(&user_config, changed.as_bytes())?;
            if read_optional(&user_config)? != previous {
                return Err("SSH config changed outside msh; retry the operation".into());
            }
            persist(pending, &user_config)?;
        }
        atomic_write(
            &self.root.join("openssh-choice"),
            if enabled { b"enabled\n" } else { b"disabled\n" },
        )
    }

    /// Serializes local transactions. Never wait for an endpoint lock while holding this.
    pub(crate) fn lock(&self) -> Result<File> {
        self.named_lock("state.lock")
    }

    /// Serializes remote edits to one login without blocking unrelated profile changes.
    pub(crate) fn endpoint_lock(&self, target: &crate::ssh::Target) -> Result<File> {
        let id = crate::session::pairing_id(&target.hostname, target.port, &target.user);
        self.named_lock(&format!("remote-{id}.lock"))
    }

    /// Opens a persistent private lock file, checking existing ownership before use.
    fn named_lock(&self, name: &str) -> Result<File> {
        permissions::parents(&self.root)?;
        #[cfg(windows)]
        if create_directory(&self.root)? {
            keys::protect_staging(&self.root)?;
        }
        #[cfg(not(windows))]
        ensure_directory(&self.root)?;
        permissions::managed(&self.root, true, false)?;
        let path = self.root.join(name);
        #[cfg(not(windows))]
        if metadata(&path)?.is_some() {
            permissions::managed(&path, false, false)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(windows)]
        let lock = match options.create_new(true).open(&path) {
            Ok(file) => {
                permissions::own_new(&path, false)?;
                file
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                permissions::managed(&path, false, false)?;
                options.create_new(false).create(false).open(&path)?
            }
            Err(e) => return Err(e.into()),
        };
        #[cfg(not(windows))]
        let lock = options.open(&path)?;
        lock.lock()?;
        Ok(lock)
    }
}

// Resolve existing aliases and retain the suffix of a not-yet-created directory.
fn resolved_path(path: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(existing) => Ok(existing),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or(error)?;
            let resolved = resolved_path(parent)?;
            if path.ends_with("..") {
                Ok(resolved.parent().unwrap_or(&resolved).to_owned())
            } else {
                Ok(resolved.join(
                    path.file_name()
                        .ok_or_else(|| io::Error::other("invalid directory"))?,
                ))
            }
        }
        Err(error) => Err(error),
    }
}

fn override_path(variable: &str) -> Result<Option<PathBuf>> {
    std::env::var_os(variable)
        .map(|value| {
            let path = PathBuf::from(value);
            if !path.is_absolute() {
                return Err(format!("{variable} must be an absolute path").into());
            }
            Ok(path)
        })
        .transpose()
}

#[cfg(windows)]
fn create_directory(path: &Path) -> Result<bool> {
    if metadata(path)?.is_none() {
        fs::create_dir_all(path.parent().ok_or("missing parent directory")?)?;
        match fs::create_dir(path) {
            Ok(()) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
    }
    check_type(path, true)?;
    Ok(false)
}

pub(crate) fn ensure_directory(path: &Path) -> Result<()> {
    #[cfg(windows)]
    if create_directory(path)? {
        permissions::own_new(path, true)?;
    }
    #[cfg(not(windows))]
    if metadata(path)?.is_none() {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(path)?;
    }
    check_type(path, true)
}

pub(crate) fn read_optional(path: &Path) -> Result<Option<String>> {
    if metadata(path)?.is_none() {
        return Ok(None);
    }
    check_type(path, false)?;
    Ok(Some(fs::read_to_string(path)?))
}

pub(crate) fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    persist(prepare(path, data)?, path)
}

pub(crate) fn prepare(path: &Path, data: &[u8]) -> Result<tempfile::NamedTempFile> {
    if metadata(path)?.is_some() {
        check_type(path, false)?;
    }
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("missing parent directory")?)?;
    #[cfg(windows)]
    permissions::own_new(file.path(), false)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    Ok(file)
}

fn persist(file: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    file.persist(path)?;
    sync_directory(path.parent().ok_or("missing parent directory")?)
}

pub(crate) fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(crate) fn metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn check_type(path: &Path, directory: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & REPARSE_POINT != 0 {
            return Err(format!("refusing redirected path {}", path.display()).into());
        }
    }
    if (directory && !metadata.is_dir()) || (!directory && !metadata.is_file()) {
        return Err(format!("unexpected file type at {}", path.display()).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integration_offer_remembers_choice_and_explicit_disable() -> Result<()> {
        #[cfg(windows)]
        let profile = tempfile::tempdir_in(directories::BaseDirs::new().unwrap().data_local_dir())?;
        #[cfg(unix)]
        let profile = tempfile::tempdir()?;
        for choice in ["yes", "no", "disable"] {
            let ssh = profile.path().join(choice);
            let store = Store {
                root: ssh.join("msh"),
                ssh_directory: Some(ssh.clone()),
            };
            store.update(|_| Ok(()))?;
            if choice == "disable" {
                store.set_integration(false)?;
            } else {
                store.offer_integration(|_| Ok(choice == "yes"))?;
            }
            store.offer_integration(|_| panic!("repeated offer"))?;
            assert_eq!(ssh.join("config").exists(), choice == "yes");
            store.set_integration(true)?;
            assert!(integration::enabled(&fs::read_to_string(
                ssh.join("config")
            )?)?);
            store.set_integration(false)?;
            store.offer_integration(|_| panic!("disabled"))?;
        }
        Ok(())
    }

    #[test]
    fn external_edit_survives_transaction() {
        #[cfg(windows)]
        let directory =
            tempfile::tempdir_in(directories::BaseDirs::new().unwrap().data_local_dir()).unwrap();
        #[cfg(unix)]
        let directory = tempfile::tempdir().unwrap();
        let store = Store {
            root: directory.path().join("state"),
            ssh_directory: None,
        };
        store.update(|_| Ok(())).unwrap();
        let path = store.root.join("state.toml");
        let edited = format!("# external edit\n{}", fs::read_to_string(&path).unwrap());
        let result = store.update(|_| {
            fs::write(&path, &edited)?;
            Ok(())
        });
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("state changed outside msh")
        );
        assert_eq!(fs::read_to_string(path).unwrap(), edited);
    }
}
