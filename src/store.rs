use crate::{
    Result, integration, keys,
    keys::{KeyKind, PreparedKey},
    model::State,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub(crate) struct Store {
    root: PathBuf,
    ssh_directory: Option<PathBuf>,
}

#[derive(Default)]
pub(crate) struct Changes {
    pub(crate) install: Option<(String, PreparedKey)>,
    pub(crate) retire: Option<(String, KeyKind)>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    cleanup: BTreeMap<String, KeyKind>,
}

impl Store {
    pub(crate) fn open() -> Result<Self> {
        let override_root = override_path("MSH_STATE_DIR")?;
        let override_ssh = override_path("MSH_SSH_DIR")?;
        let (root, ssh_directory) = if let Some(root) = override_root {
            (root, override_ssh)
        } else {
            let ssh_dir = match override_ssh {
                Some(dir) => dir,
                None => directories::BaseDirs::new()
                    .ok_or("could not locate the home directory")?
                    .home_dir()
                    .join(".ssh"),
            };
            (ssh_dir.join("msh"), Some(ssh_dir))
        };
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

    pub(crate) fn key_root(&self) -> PathBuf {
        self.root.join("keys")
    }

    pub(crate) fn key_dir(&self, name: &str) -> PathBuf {
        self.key_root().join(name)
    }

    pub(crate) fn pairing_root(&self) -> PathBuf {
        self.root.join("pairings")
    }

    pub(crate) fn read(&self) -> Result<State> {
        if metadata(&self.root)?.is_none() {
            return Ok(State::default());
        }
        check_type(&self.root, true)?;
        let state_path = self.root.join("state.toml");
        if metadata(&state_path)?.is_none() {
            return Ok(State::default());
        }
        check_type(&state_path, false)?;
        let text = fs::read_to_string(&state_path)?;
        let state: State = toml::from_str(&text)
            .map_err(|error| format!("cannot read {}: {error}", state_path.display()))?;
        state.validate()?;
        Ok(state)
    }

    pub(crate) fn update<T>(&self, change: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        self.transact(|state, _| change(state))
    }

    pub(crate) fn transact<T>(
        &self,
        change: impl FnOnce(&mut State, &mut Changes) -> Result<T>,
    ) -> Result<T> {
        let _lock = self.lock()?;
        let mut state = self.read()?;
        self.recover(&state)?;
        let state_path = self.root.join("state.toml");
        let previous = read_optional(&state_path)?;
        let mut changes = Changes::default();
        let result = change(&mut state, &mut changes)?;
        state.validate()?;
        self.check_active_config_conflicts(&state)?;
        let projection = integration::render(&state, &self.root)?;
        let config_path = self.root.join("config");
        let recovery_path = self.root.join("recovery.toml");
        let pending_state = prepare(&state_path, toml::to_string_pretty(&state)?.as_bytes())?;
        let pending_config = prepare(&config_path, projection.as_bytes())?;
        let mut recovery = Recovery::default();
        if let Some((name, key)) = &changes.install {
            if metadata(&self.key_dir(name))?.is_some() {
                return Err(format!("key directory '{name}' already exists").into());
            }
            recovery.cleanup.insert(name.clone(), key.kind);
        }
        if let Some((name, kind)) = changes.retire {
            recovery.cleanup.insert(name, kind);
        }
        if read_optional(&state_path)? != previous {
            return Err("state changed outside msh; retry the operation".into());
        }
        atomic_write(&recovery_path, toml::to_string(&recovery)?.as_bytes())?;
        if let Some((name, key)) = changes.install {
            sync_directory(key.dir.path())?;
            fs::rename(key.dir.path(), self.key_dir(&name))?;
            sync_directory(&self.key_root())?;
        }
        persist(pending_state, &state_path)?;
        persist(pending_config, &config_path)?;
        self.finish_recovery(&state, recovery)?;
        Ok(result)
    }

    fn recover(&self, state: &State) -> Result<()> {
        if let Some(text) = read_optional(&self.root.join("recovery.toml"))? {
            let recovery: Recovery = toml::from_str(&text)?;
            for name in recovery.cleanup.keys() {
                if crate::model::entity_name(name)? != *name {
                    return Err("invalid key directory in recovery record".into());
                }
            }
            atomic_write(
                &self.root.join("config"),
                integration::render(state, &self.root)?.as_bytes(),
            )?;
            self.finish_recovery(state, recovery)?;
        }
        Ok(())
    }

    fn finish_recovery(&self, state: &State, recovery: Recovery) -> Result<()> {
        for (name, kind) in recovery.cleanup {
            let directory = self.key_dir(&name);
            if !state.keys.contains_key(&name) && metadata(&directory)?.is_some() {
                keys::remove_pair(&directory, kind)?;
                sync_directory(&self.key_root())?;
            }
        }
        fs::remove_file(self.root.join("recovery.toml"))?;
        sync_directory(&self.root)
    }

    fn check_active_config_conflicts(&self, state: &State) -> Result<()> {
        if let Some(directory) = &self.ssh_directory {
            let config = read_optional(&directory.join("config"))?.unwrap_or_default();
            if integration::enabled(&config)? {
                integration::check_conflicts(&config, state)?;
            }
        }
        Ok(())
    }

    pub(crate) fn preview_config(&self) -> Result<String> {
        integration::render(&self.read()?, &self.root)
    }

    pub(crate) fn set_integration(&self, enabled: bool) -> Result<()> {
        let _lock = self.lock()?;
        let state = self.read()?;
        self.recover(&state)?;
        let directory = self.ssh_dir()?;
        let user_config = directory.join("config");
        let previous = read_optional(&user_config)?;
        let content = previous.as_deref().unwrap_or_default();
        let fragment = self.root.join("config");
        let changed = integration::altered(content, &fragment, enabled)?;
        if enabled {
            integration::check_conflicts(content, &state)?;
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
        Ok(())
    }

    pub(crate) fn lock(&self) -> Result<File> {
        ensure_directory(&self.root)?;
        #[cfg(windows)]
        crate::keys::protect_staging(&self.root)?;
        let path = self.root.join("state.lock");
        if metadata(&path)?.is_some() {
            check_type(&path, false)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(&path)?;
        lock.lock()?;
        Ok(lock)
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

pub(crate) fn ensure_directory(path: &Path) -> Result<()> {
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

fn prepare(path: &Path, data: &[u8]) -> Result<tempfile::NamedTempFile> {
    if metadata(path)?.is_some() {
        check_type(path, false)?;
    }
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("missing parent directory")?)?;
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
