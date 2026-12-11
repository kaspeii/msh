use crate::{
    Result, integration,
    model::{Host, State},
    store,
};
use ssh_key::{HashAlg, PublicKey};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) struct Target {
    alias: String,
    pub(crate) hostname: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    identities: Vec<PathBuf>,
    ssh_dir: Option<PathBuf>,
    pub(crate) batch: bool,
}

impl Target {
    pub(crate) fn new(
        store: &store::Store,
        state: &State,
        alias: String,
        user: String,
        batch: bool,
    ) -> Result<Self> {
        let host = state.host(&alias)?;
        host.require_user(&user)?;
        let identities = host
            .bindings
            .get(&user)
            .into_iter()
            .flatten()
            .map(|name| {
                state
                    .require_key(name)
                    .map(|kind| kind.private_file(&store.key_dir(name)))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            alias,
            hostname: host.hostname.clone(),
            port: host.port,
            user,
            identities,
            ssh_dir: store.ssh_dir().ok().map(Path::to_owned),
            batch,
        })
    }

    fn basic(&self) -> Result<Command> {
        let mut ssh = Command::new("ssh");
        ssh.args(["-l", &self.user, "-p", &self.port.to_string()]);
        option(&mut ssh, "HostName", &self.hostname);
        // A pre-existing master can use a different key or trust decision.
        option(&mut ssh, "ControlPath", "none");
        if self.batch {
            option(&mut ssh, "BatchMode", "yes");
        }
        if std::env::var_os("MSH_SSH_DIR").is_some() {
            let directory = self.ssh_dir.as_ref().ok_or("missing SSH directory")?;
            let config = directory.join("config");
            if store::metadata(&config)?.is_some() {
                store::check_type(&config, false)?;
                ssh.arg("-F").arg(config);
            } else {
                ssh.args(["-F", "none"]);
            }
            option(
                &mut ssh,
                "UserKnownHostsFile",
                &integration::quoted_option(&directory.join("known_hosts"))?,
            );
        }
        Ok(ssh)
    }

    pub(crate) fn command(&self) -> Result<Command> {
        let effective = self.effective(false)?;
        let mut command = self.basic()?;
        option(
            &mut command,
            "StrictHostKeyChecking",
            strict_policy(&effective),
        );
        for key in &self.identities {
            command.arg("-i").arg(key);
        }
        Ok(command)
    }

    pub(crate) fn destination(&self, command: &mut Command) {
        command.arg("--").arg(&self.alias);
    }

    fn effective(&self, include_identities: bool) -> Result<BTreeMap<String, Vec<String>>> {
        let mut command = self.basic()?;
        if include_identities {
            for path in &self.identities {
                command.arg("-i").arg(path);
            }
        }
        command.args(["-G", "-T"]);
        self.destination(&mut command);
        let output = command.output()?;
        if !output.status.success() {
            return Err(format!(
                "OpenSSH configuration error: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into());
        }
        let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for line in std::str::from_utf8(&output.stdout)?.lines() {
            if let Some((key, value)) = line.split_once(' ') {
                values
                    .entry(key.to_owned())
                    .or_default()
                    .push(value.to_owned());
            }
        }
        Ok(values)
    }

    pub(crate) fn test_key(&self, identity: &Path) -> Result<()> {
        store::check_type(identity, false)?;
        let effective = self.effective(false)?;
        let directory = tempfile::tempdir()?;
        crate::keys::protect_staging(directory.path())?;
        let config_path = directory.path().join("config");
        let mut config = std::fs::File::create(&config_path)?;
        writeln!(config, "Host *")?;
        writeln!(
            config,
            "    StrictHostKeyChecking {}",
            strict_policy(&effective)
        )?;
        for setting in [
            "globalknownhostsfile",
            "userknownhostsfile",
            "hostkeyalias",
            "revokedhostkeys",
            "proxycommand",
            "proxyjump",
            "knownhostscommand",
            "checkhostip",
            "verifyhostkeydns",
            "hostkeyalgorithms",
            "kexalgorithms",
            "ciphers",
            "macs",
            "requiredrsasize",
            "pubkeyacceptedalgorithms",
        ] {
            let Some(values) = effective.get(setting) else {
                continue;
            };
            for value in values {
                if matches!(setting, "userknownhostsfile" | "globalknownhostsfile") {
                    if setting == "userknownhostsfile" && std::env::var_os("MSH_SSH_DIR").is_some()
                    {
                        let directory = self.ssh_dir.as_ref().ok_or("missing SSH directory")?;
                        writeln!(
                            config,
                            "    {setting} {}",
                            integration::quoted_option(&directory.join("known_hosts"))?
                        )?;
                    } else {
                        if value.contains('"') || value.contains('#') {
                            return Err(
                                "unsupported characters in effective known_hosts paths".into()
                            );
                        }
                        writeln!(config, "    {setting} {value}")?;
                    }
                } else {
                    writeln!(config, "    {setting} {value}")?;
                }
            }
        }
        config.flush()?;
        drop(config);
        let mut command = Command::new("ssh");
        command.arg("-F").arg(&config_path).args([
            "-T",
            "-l",
            &self.user,
            "-p",
            &self.port.to_string(),
        ]);
        option(&mut command, "HostName", &self.hostname);
        for (key, value) in [
            ("ControlPath", "none"),
            ("IdentitiesOnly", "yes"),
            ("IdentityAgent", "none"),
            ("CertificateFile", "none"),
            ("PreferredAuthentications", "publickey"),
            ("UpdateHostKeys", "no"),
        ] {
            option(&mut command, key, value);
        }
        if self.batch {
            option(&mut command, "BatchMode", "yes");
        }
        command.arg("-i").arg(identity);
        self.destination(&mut command);
        let status = command.arg("true").status()?;
        require_success(status)
    }
}

fn strict_policy(values: &BTreeMap<String, Vec<String>>) -> &'static str {
    if values.get("stricthostkeychecking").is_some_and(|values| {
        values
            .iter()
            .any(|value| matches!(value.as_str(), "true" | "yes"))
    }) {
        "yes"
    } else {
        "ask"
    }
}

pub(crate) fn option(command: &mut Command, name: &str, value: &str) {
    let mut option = OsString::from(name);
    option.push("=");
    option.push(value);
    command.arg("-o").arg(option);
}

pub(crate) fn require_success(status: std::process::ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(format!("OpenSSH operation ended with {status}").into())
    }
}

pub(crate) fn known_fingerprints(store: &store::Store, host: &Host) -> Result<Vec<String>> {
    // A standalone overridden profile has no user known_hosts until one is supplied.
    let Ok(directory) = store.ssh_dir() else {
        return Ok(Vec::new());
    };
    let path = directory.join("known_hosts");
    let Some(text) = store::read_optional(&path)? else {
        return Ok(Vec::new());
    };
    let mut fingerprints = Vec::new();
    for (number, _) in known_lines(&path, &endpoint(host))? {
        if let Some(line) = text.lines().nth(number - 1) {
            let mut fields = line.split_ascii_whitespace();
            if fields.next().is_some_and(|name| name.starts_with('@')) {
                continue;
            }
            if let (Some(kind), Some(data)) = (fields.next(), fields.next()) {
                let key = PublicKey::from_openssh(&format!("{kind} {data}"))?;
                fingerprints.push(key.fingerprint(HashAlg::Sha256).to_string());
            }
        }
    }
    Ok(fingerprints)
}

pub(crate) fn trust_host(store: &store::Store, host: &Host, expected: &str) -> Result<()> {
    let output = Command::new("ssh-keyscan")
        .args(["-T", "8", "-p", &host.port.to_string(), &host.hostname])
        .output()?;
    let destination = endpoint(host);
    let candidate = String::from_utf8(output.stdout)?
        .lines()
        .filter_map(|line| {
            let (_, key) = line.split_once(' ')?;
            PublicKey::from_openssh(key).ok()
        })
        .find(|key| key.fingerprint(HashAlg::Sha256).to_string() == expected);
    let candidate = match candidate {
        Some(key) => key,
        None => probe_with_ssh(host, expected)?
            .ok_or("server did not present a key matching the supplied SHA256 fingerprint")?,
    };
    let _lock = store.lock()?;
    let dir = store.ssh_dir()?;
    store::ensure_directory(dir)?;
    let path = dir.join("known_hosts");
    let previous = store::read_optional(&path)?;
    let text = previous.as_deref().unwrap_or_default();
    let mut remove = Vec::new();
    if previous.is_some() {
        for (number, name) in known_lines(&path, &destination)? {
            let line = text
                .lines()
                .nth(number - 1)
                .ok_or("known_hosts changed during lookup")?;
            let mut fields = line.split_ascii_whitespace();
            let first = fields.next().ok_or("invalid known_hosts line")?;
            if first.starts_with('@') {
                return Err(
                    "marked entry matches this host; use OpenSSH administration tools".into(),
                );
            }
            if fields.next() != Some(candidate.algorithm().as_str()) {
                continue;
            }
            if name != destination && !name.starts_with("|1|") {
                return Err(
                    "a shared known_hosts pattern matches this host; update it explicitly".into(),
                );
            }
            remove.push(number);
        }
    }
    let mut updated = String::new();
    for (index, line) in text.split_inclusive('\n').enumerate() {
        if !remove.contains(&(index + 1)) {
            updated.push_str(line);
        }
    }
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&format!("{destination} {}\n", candidate.to_openssh()?));
    if store::read_optional(&path)? != previous {
        return Err("known_hosts changed; retry the operation".into());
    }
    store::atomic_write(&path, updated.as_bytes())
}

fn probe_with_ssh(host: &Host, expected: &str) -> Result<Option<PublicKey>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("known_hosts");
    let destination = endpoint(host);
    for algorithms in [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521",
        "rsa-sha2-512,rsa-sha2-256",
    ] {
        std::fs::write(&path, "")?;
        let mut ssh = Command::new("ssh");
        ssh.args(["-F", "none", "-N", "-T", "-p", &host.port.to_string()]);
        // This handshake writes only to the temporary file and offers no credentials or session.
        for (name, value) in [
            ("BatchMode", "yes"),
            ("ConnectTimeout", "5"),
            ("ControlPath", "none"),
            ("GlobalKnownHostsFile", "none"),
            ("StrictHostKeyChecking", "accept-new"),
            ("UpdateHostKeys", "no"),
            ("PreferredAuthentications", "none"),
            ("PubkeyAuthentication", "no"),
            ("PasswordAuthentication", "no"),
            ("KbdInteractiveAuthentication", "no"),
            ("GSSAPIAuthentication", "no"),
            ("HostbasedAuthentication", "no"),
            ("HostKeyAlgorithms", algorithms),
        ] {
            option(&mut ssh, name, value);
        }
        option(
            &mut ssh,
            "UserKnownHostsFile",
            &integration::quoted_option(&path)?,
        );
        let mut child = ssh
            .args(["--", &host.hostname])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(6);
        while child.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                child.wait()?;
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
        if let Some(key) = std::fs::read_to_string(&path)?
            .lines()
            .filter_map(|line| {
                let (names, data) = line.split_once(' ')?;
                (names == destination)
                    .then(|| PublicKey::from_openssh(data).ok())
                    .flatten()
            })
            .find(|key| key.fingerprint(HashAlg::Sha256).to_string() == expected)
        {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

fn endpoint(host: &Host) -> String {
    if host.port == 22 {
        host.hostname.clone()
    } else {
        format!("[{}]:{}", host.hostname, host.port)
    }
}

fn known_lines(path: &Path, endpoint: &str) -> Result<Vec<(usize, String)>> {
    let output = Command::new("ssh-keygen")
        .args(["-F", endpoint, "-f"])
        .arg(path)
        .output()?;
    if !output.status.success() && !(output.status.code() == Some(1) && output.stderr.is_empty()) {
        return Err(format!(
            "known_hosts lookup failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    let lines = String::from_utf8(output.stdout)?;
    let mut entries = Vec::new();
    let mut number = None;
    for line in lines.lines() {
        if let Some(found) = line
            .strip_prefix("# Host ")
            .and_then(|line| line.rsplit_once(" found: line "))
        {
            let line_number = found
                .1
                .split_ascii_whitespace()
                .next()
                .ok_or("missing known_hosts line number")?;
            number = Some(
                line_number
                    .parse()
                    .map_err(|_| "invalid known_hosts line number")?,
            );
        } else if let Some(number) = number.take()
            && let Some(name) = line.split_ascii_whitespace().next()
        {
            entries.push((number, name.to_owned()));
        }
    }
    Ok(entries)
}
