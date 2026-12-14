use crate::{Result, permissions, store};
use serde::{Deserialize, Serialize};
use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Resolves paths in old state and recovery journals. Current IDs have no suffix.
pub(crate) fn directory(root: &Path, name: &str, number: u32) -> PathBuf {
    if number == 1 {
        root.join(name)
    } else {
        root.join(format!("{name}@{number}"))
    }
}

/// Formats the public identity without a mutable comment.
pub(crate) fn public_identity(public: &PublicKey) -> Result<String> {
    Ok(PublicKey::new(public.key_data().clone(), "").to_openssh()?)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum KeyKind {
    Ed25519,
    Rsa,
    Ecdsa,
}

impl KeyKind {
    fn from_public(key: &PublicKey) -> Result<Self> {
        match key.algorithm() {
            Algorithm::Ed25519 => Ok(Self::Ed25519),
            Algorithm::Rsa { .. } => Ok(Self::Rsa),
            Algorithm::Ecdsa { .. } => Ok(Self::Ecdsa),
            algorithm => Err(format!("unsupported key algorithm: {algorithm}").into()),
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Rsa => "rsa",
            Self::Ecdsa => "ecdsa",
        }
    }

    fn file_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "id_ed25519",
            Self::Rsa => "id_rsa",
            Self::Ecdsa => "id_ecdsa",
        }
    }

    pub(crate) fn private_file(self, directory: &Path) -> PathBuf {
        directory.join(self.file_name())
    }

    /// Returns the public half's path for this algorithm and pair directory.
    pub(crate) fn public_file(self, directory: &Path) -> PathBuf {
        directory.join(format!("{}.pub", self.file_name()))
    }

    pub(crate) fn read_public(self, directory: &Path) -> Result<PublicKey> {
        let public_path = self.public_file(directory);
        permissions::parents(directory)?;
        permissions::managed(directory, true, false)?;
        permissions::managed(&public_path, false, false)?;
        let public = PublicKey::read_openssh_file(&public_path)?;
        if Self::from_public(&public)? != self {
            return Err("public key algorithm differs from stored metadata".into());
        }
        Ok(public)
    }

    pub(crate) fn read_info(self, directory: &Path) -> Result<KeyInfo> {
        let public = self.read_public(directory)?;
        let private_path = self.private_file(directory);
        permissions::managed(&private_path, false, true)?;
        let protected = PrivateKey::read_openssh_file(&private_path)
            .ok()
            .map(|private| private.is_encrypted());
        Ok(KeyInfo {
            fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
            comment: public.comment().to_owned(),
            private_path,
            public_path: self.public_file(directory),
            protected,
        })
    }

    /// Reads the public identity without prompting. For encrypted OpenSSH files
    /// this checks the public header only, never the encrypted private payload.
    pub(crate) fn derive_public(self, directory: &Path) -> Result<PublicKey> {
        permissions::parents(directory)?;
        permissions::managed(directory, true, false)?;
        let private_path = self.private_file(directory);
        permissions::managed(&private_path, false, true)?;
        let actual = if let Ok(private) = PrivateKey::read_openssh_file(&private_path) {
            private.public_key().clone()
        } else {
            let mut command = Command::new("ssh-keygen");
            command
                .args(["-y", "-P", "", "-f"])
                .arg(&private_path)
                .env("SSH_ASKPASS_REQUIRE", "never");
            let result =
                crate::process::capture(&mut command, std::time::Duration::from_secs(8), false)?;
            if result.timed_out || !result.status.success() {
                return Err("cannot derive the public key without reading the private key; check its format or passphrase".into());
            }
            PublicKey::from_openssh(result.stdout.trim_end())?
        };
        if Self::from_public(&actual)? != self {
            return Err("private key algorithm differs from stored metadata".into());
        }
        Ok(actual)
    }

    /// Repairs a missing public file only when the private header matches its ID.
    pub(crate) fn check_pair(self, directory: &Path, id: &str, repair: bool) -> Result<bool> {
        let actual = self.derive_public(directory)?;
        if crate::access::key_id(&actual)? != id {
            return Err("private key does not match stored ID".into());
        }
        let public_path = self.public_file(directory);
        if repair && store::metadata(&public_path)?.is_none() {
            let public = format!("{}\n", actual.to_openssh()?);
            let pending = store::prepare(&public_path, public.as_bytes())?;
            pending.persist_noclobber(&public_path)?;
            store::sync_directory(directory)?;
            return Ok(true);
        }
        let expected = self.read_public(directory)?;
        if actual.key_data() != expected.key_data() {
            return Err("public key does not match the private key".into());
        }
        Ok(false)
    }
}

pub(crate) struct KeyInfo {
    pub(crate) fingerprint: String,
    pub(crate) comment: String,
    pub(crate) private_path: PathBuf,
    pub(crate) public_path: PathBuf,
    pub(crate) protected: Option<bool>,
}

pub(crate) struct PreparedKey {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) kind: KeyKind,
}

impl PreparedKey {
    pub(crate) fn generate(root: &Path, name: &str, no_passphrase: bool) -> Result<Self> {
        let dir = staging(root)?;
        let kind = KeyKind::Ed25519;
        let mut command = Command::new("ssh-keygen");
        command.args(["-q", "-t", "ed25519", "-C", name, "-f"]);
        command.arg(kind.private_file(dir.path()));
        if no_passphrase {
            command.args(["-N", ""]);
        }
        if !command.stdout(Stdio::inherit()).status()?.success() {
            return Err("ssh-keygen did not generate a key".into());
        }
        #[cfg(windows)]
        for path in [kind.private_file(dir.path()), kind.public_file(dir.path())] {
            permissions::own_new(&path, false)?;
        }
        validate_pair(dir.path(), kind, false, true)?;
        Ok(Self { dir, kind })
    }

    pub(crate) fn import(
        root: &Path,
        private: &Path,
        public: &Path,
        interactive: bool,
    ) -> Result<Self> {
        store::check_type(private, false)?;
        store::check_type(public, false)?;
        let parsed = PublicKey::read_openssh_file(public)?;
        let kind = KeyKind::from_public(&parsed)?;
        let dir = staging(root)?;
        copy_file(private, &kind.private_file(dir.path()))?;
        write_new(
            &kind.public_file(dir.path()),
            parsed.to_openssh()?.as_bytes(),
        )?;
        validate_pair(dir.path(), kind, interactive, false)?;
        Ok(Self { dir, kind })
    }

    pub(crate) fn duplicate(root: &Path, source: &Path, kind: KeyKind) -> Result<Self> {
        permissions::parents(source)?;
        permissions::managed(source, true, false)?;
        permissions::managed(&kind.private_file(source), false, true)?;
        permissions::managed(&kind.public_file(source), false, false)?;
        let dir = staging(root)?;
        copy_file(&kind.private_file(source), &kind.private_file(dir.path()))?;
        copy_file(&kind.public_file(source), &kind.public_file(dir.path()))?;
        Ok(Self { dir, kind })
    }
}

pub(crate) fn change_passphrase(root: &Path, source: &Path, kind: KeyKind) -> Result<()> {
    let prepared = PreparedKey::duplicate(root, source, kind)?;
    let temporary = kind.private_file(prepared.dir.path());
    if !Command::new("ssh-keygen")
        .args(["-p", "-f"])
        .arg(&temporary)
        .status()?
        .success()
    {
        return Err("ssh-keygen did not change the passphrase".into());
    }
    #[cfg(windows)]
    permissions::own_new(&temporary, false)?;
    validate_pair(prepared.dir.path(), kind, false, true)?;
    let installed = kind.private_file(source);
    let mut pending = tempfile::NamedTempFile::new_in(source)?;
    #[cfg(windows)]
    permissions::own_new(pending.path(), false)?;
    io::copy(&mut fs::File::open(temporary)?, &mut pending)?;
    pending.as_file().sync_all()?;
    pending.persist(installed)?;
    store::sync_directory(source)?;
    Ok(())
}

fn validate_pair(
    directory: &Path,
    kind: KeyKind,
    interactive: bool,
    generated_locally: bool,
) -> Result<()> {
    let expected = kind.read_public(directory)?;
    let private_path = kind.private_file(directory);
    permissions::managed(&private_path, false, true)?;
    let private = PrivateKey::read_openssh_file(&private_path);
    if let Ok(parsed) = &private {
        if parsed.public_key().key_data() != expected.key_data() {
            return Err("public key does not match the private key".into());
        }
        if !parsed.is_encrypted() || generated_locally {
            return Ok(());
        }
        if !interactive {
            return Err(
                "verifying an encrypted private key requires an interactive terminal".into(),
            );
        }
    }
    let mut command = Command::new("ssh-keygen");
    command.args(["-y", "-f"]).arg(&private_path);
    if !interactive {
        command.env("SSH_ASKPASS_REQUIRE", "never");
    }
    let output = command
        .stdin(if interactive {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::inherit())
        .output()?;
    if !output.status.success() {
        return Err(
            "could not verify the private key; encrypted keys may require a terminal".into(),
        );
    }
    let actual = PublicKey::from_openssh(std::str::from_utf8(&output.stdout)?.trim_end())?;
    if actual.key_data() != expected.key_data() {
        return Err("public key does not match the private key".into());
    }
    Ok(())
}

fn staging(root: &Path) -> Result<tempfile::TempDir> {
    permissions::parents(root)?;
    store::ensure_directory(root)?;
    permissions::managed(root, true, false)?;
    let directory = tempfile::Builder::new()
        .prefix(".msh-key-")
        .tempdir_in(root)?;
    protect_staging(directory.path())?;
    Ok(directory)
}

fn copy_file(from: &Path, to: &Path) -> Result<()> {
    store::check_type(from, false)?;
    let mut file = new_private_file(to)?;
    io::copy(&mut fs::File::open(from)?, &mut file)?;
    file.sync_all()?;
    Ok(())
}

fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = new_private_file(path)?;
    file.write_all(data)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn new_private_file(path: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    permissions::own_new(path, false)?;
    Ok(file)
}

#[cfg(unix)]
pub(crate) fn protect_staging(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn protect_staging(path: &Path) -> Result<()> {
    let system = PathBuf::from(std::env::var_os("SystemRoot").ok_or("SystemRoot is missing")?)
        .join("System32");
    let sid = permissions::current_user_sid()?;
    permissions::own_new(path, true)?;
    let status = Command::new(system.join("icacls.exe"))
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("*{sid}:(OI)(CI)F"))
        .stdout(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("could not protect the key directory ACL".into());
    }
    Ok(())
}

/// Checks that retiring this directory can only remove the two managed files.
pub(crate) fn check_removal(directory: &Path, kind: KeyKind) -> Result<()> {
    permissions::parents(directory)?;
    permissions::managed(directory, true, false)?;
    let private = kind.private_file(directory);
    let public = kind.public_file(directory);
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path != private && path != public {
            return Err(format!(
                "unexpected file in managed key directory: {}",
                path.display()
            )
            .into());
        }
        permissions::managed(&path, false, path == private)?;
    }
    Ok(())
}

/// Removes a managed pair, tolerating a previous interrupted partial removal.
pub(crate) fn remove_pair(directory: &Path, kind: KeyKind) -> Result<()> {
    check_removal(directory, kind)?;
    for path in [kind.private_file(directory), kind.public_file(directory)] {
        if store::metadata(&path)?.is_some() {
            fs::remove_file(path)?;
        }
    }
    fs::remove_dir(directory)?;
    Ok(())
}
