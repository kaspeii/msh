use crate::{Result, model::State};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub(crate) struct Store {
    root: PathBuf,
}

impl Store {
    pub(crate) fn open() -> Result<Self> {
        let root = if let Some(path) = std::env::var_os("MSH_STATE_DIR") {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err("MSH_STATE_DIR must be an absolute path".into());
            }
            path
        } else {
            directories::BaseDirs::new()
                .ok_or("could not locate the home directory")?
                .home_dir()
                .join(".ssh")
                .join("msh")
        };
        Ok(Self { root })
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
        let _lock = self.lock()?;
        let mut state = self.read()?;
        let result = change(&mut state)?;
        state.validate()?;
        let mut pending = tempfile::NamedTempFile::new_in(&self.root)?;
        pending.write_all(toml::to_string_pretty(&state)?.as_bytes())?;
        pending.as_file().sync_all()?;
        pending.persist(self.root.join("state.toml"))?;
        #[cfg(unix)]
        File::open(&self.root)?.sync_all()?;
        Ok(result)
    }

    fn lock(&self) -> Result<File> {
        if metadata(&self.root)?.is_none() {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.recursive(true).create(&self.root)?;
        }
        check_type(&self.root, true)?;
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

fn metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn check_type(path: &Path, directory: bool) -> Result<()> {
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
