use crate::{
    Result, integration,
    model::{Host, State},
    permissions, store,
};
use ssh_key::{HashAlg, PublicKey};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn ssh_command() -> Result<Command> {
    #[cfg(windows)]
    return Ok(Command::new("ssh"));
    #[cfg(unix)]
    {
        let mut command = Command::new("ssh");
        command.env("HOME", store::account_home()?);
        Ok(command)
    }
}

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
        let mut ssh = ssh_command()?;
        if !self.user.is_empty() {
            ssh.args(["-l", &self.user]);
        }
        ssh.args(["-p", &self.port.to_string()]);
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
            permissions::parents(key)?;
            permissions::managed(key, false, true)?;
            command.arg("-i").arg(key);
        }
        Ok(command)
    }

    pub(crate) fn destination(&self, command: &mut Command) {
        command.arg("--").arg(&self.alias);
    }

    pub(crate) fn ensure_current(&self, state: &State) -> Result<()> {
        let host = state.host(&self.alias)?;
        host.require_user(&self.user)?;
        if host.hostname != self.hostname || host.port != self.port {
            return Err("host endpoint changed; retry the operation".into());
        }
        Ok(())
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

    pub(crate) fn test_key(
        &self,
        store: &store::Store,
        identity: &Path,
        expected: &PublicKey,
    ) -> Result<()> {
        permissions::parents(identity)?;
        permissions::managed(identity, false, true)?;
        let effective = self.effective(false)?;
        let directory = store.private_tempdir()?;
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
        let mut command = ssh_command()?;
        let log = directory.path().join("authentication.log");
        command.args(["-v", "-E"]).arg(&log);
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
            ("PasswordAuthentication", "no"),
            ("KbdInteractiveAuthentication", "no"),
            ("HostbasedAuthentication", "no"),
            ("GSSAPIAuthentication", "no"),
            ("FingerprintHash", "sha256"),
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
        let diagnostics = std::fs::read_to_string(&log).unwrap_or_default();
        if !status.success() {
            for line in diagnostics
                .lines()
                .filter(|line| !line.starts_with("debug"))
            {
                eprintln!("{line}");
            }
            return require_success(status);
        }
        let fingerprint = expected.fingerprint(HashAlg::Sha256).to_string();
        let key_type = match expected.algorithm() {
            ssh_key::Algorithm::Ed25519 => "ED25519",
            ssh_key::Algorithm::Ecdsa { .. } => "ECDSA",
            ssh_key::Algorithm::Rsa { .. } => "RSA",
            _ => return Err("unsupported key type for strict authentication testing".into()),
        };
        if !confirmed_publickey(&diagnostics, key_type, &fingerprint) {
            return Err("OpenSSH did not confirm authentication with the requested key".into());
        }
        Ok(())
    }
}

fn confirmed_publickey(log: &str, key_type: &str, fingerprint: &str) -> bool {
    let mut accepted_requested = false;
    for line in log.lines() {
        if let Some(entry) = line.strip_prefix("debug1: Server accepts key: ") {
            let identity = entry.trim_end();
            let mut fields = identity
                .strip_suffix(" explicit")
                .unwrap_or(identity)
                .split_ascii_whitespace()
                .rev();
            // Read from the end: the identity filename can itself contain spaces.
            accepted_requested = fields.next() == Some(fingerprint)
                && fields.next() == Some(key_type)
                && fields.next().is_some();
        }
        if line.starts_with("Authenticated to ") {
            return accepted_requested && line.ends_with(" using \"publickey\".");
        }
    }
    false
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

struct KnownHosts {
    primary: PathBuf,
    others: BTreeSet<PathBuf>,
    algorithms: Vec<String>,
    hash: bool,
}

fn incompatible(setting: &str) -> Box<dyn std::error::Error> {
    format!("effective OpenSSH {setting} is not managed by msh; use OpenSSH to manage server trust")
        .into()
}

fn global_known_hosts() -> Option<[PathBuf; 2]> {
    #[cfg(windows)]
    let root = PathBuf::from(std::env::var_os("PROGRAMDATA")?).join("ssh");
    #[cfg(not(windows))]
    let root = PathBuf::from("/etc/ssh");
    Some([root.join("ssh_known_hosts"), root.join("ssh_known_hosts2")])
}

fn known_hosts(store: &store::Store, alias: &str, host: &Host) -> Result<KnownHosts> {
    // Trust updates must use the destination and file selected by the user's SSH config.
    // This is a network command; OpenSSH may evaluate Match exec while resolving its options.
    let directory = store.ssh_dir()?;
    let primary = directory.join("known_hosts");
    let secondary = directory.join("known_hosts2");
    let path_format = |path: &Path| path.to_string_lossy().replace('\\', "/");
    let primary_name = path_format(&primary);
    let secondary_name = path_format(&secondary);
    let mut others = BTreeSet::new();
    let mut algorithms = Vec::new();
    let mut hash = false;
    let numeric_host = host.hostname.parse::<std::net::IpAddr>().is_ok();
    let users = if host.users.is_empty() {
        vec![""]
    } else {
        host.users.iter().map(String::as_str).collect()
    };
    for user in users {
        let target = Target {
            alias: alias.to_owned(),
            hostname: host.hostname.clone(),
            port: host.port,
            user: user.to_owned(),
            identities: Vec::new(),
            ssh_dir: Some(directory.to_owned()),
            batch: true,
        };
        let effective = target.effective(false)?;
        for setting in ["hostkeyalias", "revokedhostkeys"] {
            if effective.contains_key(setting) {
                return Err(incompatible(setting));
            }
        }
        for setting in ["proxycommand", "proxyjump", "knownhostscommand"] {
            if effective
                .get(setting)
                .is_some_and(|options| options.iter().any(|option| option != "none"))
            {
                return Err(incompatible(setting));
            }
        }
        for setting in ["canonicalizehostname", "verifyhostkeydns", "checkhostip"] {
            if effective.get(setting).is_some_and(|options| {
                options.iter().any(|option| {
                    !numeric_host
                        && !matches!(option.as_str(), "no" | "false")
                        && !(setting == "verifyhostkeydns" && option == "ask")
                })
            }) {
                return Err(incompatible(setting));
            }
        }
        hash |= effective.get("hashknownhosts").is_some_and(|options| {
            options
                .iter()
                .any(|option| matches!(option.as_str(), "yes" | "true"))
        });
        let files = effective
            .get("userknownhostsfile")
            .and_then(|values| values.first())
            .ok_or_else(|| incompatible("UserKnownHostsFile"))?;
        let files = files.replace('\\', "/");
        let files = files.trim().trim_matches('"');
        if files == format!("{primary_name} {secondary_name}") {
            others.insert(secondary.clone());
        } else if files != primary_name {
            return Err(incompatible("UserKnownHostsFile"));
        }
        if let Some(paths) = effective.get("globalknownhostsfile") {
            let prefix = if cfg!(windows) {
                "__PROGRAMDATA__/ssh"
            } else {
                "/etc/ssh"
            };
            for path in paths.iter().flat_map(|line| line.split_ascii_whitespace()) {
                let path = path.replace('\\', "/");
                if path == "none" {
                    continue;
                }
                let filename = path
                    .strip_prefix(prefix)
                    .and_then(|path| path.strip_prefix('/'));
                let Some(filename @ ("ssh_known_hosts" | "ssh_known_hosts2")) = filename else {
                    return Err(incompatible("GlobalKnownHostsFile"));
                };
                let [first, second] = global_known_hosts().ok_or("PROGRAMDATA is missing")?;
                others.insert(if filename == "ssh_known_hosts" {
                    first
                } else {
                    second
                });
            }
        }
        if let Some(values) = effective.get("hostkeyalgorithms") {
            algorithms.extend(values.iter().cloned());
        }
    }
    Ok(KnownHosts {
        primary,
        others,
        algorithms,
        hash,
    })
}

pub(crate) fn known_fingerprints(store: &store::Store, host: &Host) -> Vec<String> {
    let Ok(directory) = store.ssh_dir() else {
        return Vec::new();
    };
    // ssh -G can execute user-defined Match exec commands. Read local standard sources directly.
    let mut fingerprints = BTreeSet::new();
    let paths = [
        directory.join("known_hosts"),
        directory.join("known_hosts2"),
    ];
    for path in paths
        .into_iter()
        .chain(global_known_hosts().into_iter().flatten())
    {
        let entries = match store::metadata(&path)
            .map_err(Into::into)
            .and_then(|entry| {
                if entry.is_none() {
                    return Ok(Vec::new());
                }
                store::check_type(&path, false)?;
                known_lines(&path, &endpoint(host))
            }) {
            Ok(entries) => entries,
            Err(error) => {
                eprintln!(
                    "msh: could not read fingerprints from {}: {error}",
                    path.display()
                );
                continue;
            }
        };
        for line in entries {
            let mut fields = line.split_ascii_whitespace();
            if fields.next().is_some_and(|name| name.starts_with('@')) {
                eprintln!(
                    "msh: marked known_hosts record in {}; inspect it with OpenSSH",
                    path.display()
                );
                continue;
            }
            if let (Some(kind), Some(data)) = (fields.next(), fields.next()) {
                match PublicKey::from_openssh(&format!("{kind} {data}")) {
                    Ok(key) => {
                        fingerprints.insert(key.fingerprint(HashAlg::Sha256).to_string());
                    }
                    Err(error) => eprintln!(
                        "msh: could not parse server key in {}: {error}",
                        path.display()
                    ),
                }
            }
        }
    }
    fingerprints.into_iter().collect()
}

pub(crate) fn trust_host(
    store: &store::Store,
    alias: &str,
    host: &Host,
    expected: &str,
) -> Result<()> {
    let _lock = store.lock()?;
    let state = store.read_for_write()?;
    let current = state.host(alias)?;
    if current.hostname != host.hostname || current.port != host.port {
        return Err("host endpoint changed; verify its fingerprint again".into());
    }
    let paths = known_hosts(store, alias, current)?;
    let destination = endpoint(host);
    for path in &paths.others {
        if store::read_optional(path)?.is_some() && !known_lines(path, &destination)?.is_empty() {
            return Err(incompatible(&format!(
                "additional known_hosts source {}",
                path.display()
            )));
        }
    }
    let output = Command::new("ssh-keyscan")
        .args(["-T", "8", "-p", &host.port.to_string(), &host.hostname])
        .output()?;
    let candidate = String::from_utf8(output.stdout)?
        .lines()
        .filter_map(|line| {
            let (_, key) = line.split_once(' ')?;
            PublicKey::from_openssh(key).ok()
        })
        .find(|key| key.fingerprint(HashAlg::Sha256).to_string() == expected);
    let candidate = match candidate {
        Some(key) => key,
        None => probe_with_ssh(store, host, expected)?
            .ok_or("server did not present a key matching the supplied SHA256 fingerprint")?,
    };
    let supported = |set: &String| {
        set.split(',').any(|algorithm| {
            let key = candidate.algorithm();
            algorithm == key.as_str()
                || key.is_rsa() && matches!(algorithm, "rsa-sha2-256" | "rsa-sha2-512")
        })
    };
    if !paths.algorithms.iter().all(supported) {
        return Err(incompatible("HostKeyAlgorithms"));
    }
    let dir = store.ssh_dir()?;
    permissions::parents(&paths.primary)?;
    store::ensure_directory(dir)?;
    let path = paths.primary;
    if store::metadata(&path)?.is_some() {
        permissions::managed(&path, false, false)?;
    }
    let previous = store::read_optional(&path)?;
    let text = previous.as_deref().unwrap_or_default();
    let mut remove = BTreeSet::new();
    let mut hash = paths.hash;
    if previous.is_some() {
        let source: BTreeSet<_> = text.lines().collect();
        for line in known_lines(&path, &destination)? {
            if !source.contains(line.as_str()) {
                return Err("known_hosts changed during lookup".into());
            }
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
            if first != destination && !first.starts_with("|1|") {
                return Err(
                    "a shared known_hosts pattern matches this host; update it explicitly".into(),
                );
            }
            hash |= first.starts_with("|1|");
            remove.insert(line);
        }
    }
    let mut updated = String::new();
    for line in text.split_inclusive('\n') {
        let record = line
            .strip_suffix('\n')
            .map_or(line, |line| line.strip_suffix('\r').unwrap_or(line));
        if !remove.contains(record) {
            updated.push_str(line);
        }
    }
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    let new_line = format!("{destination} {}\n", candidate.to_openssh()?);
    if hash {
        let temporary = store.private_tempdir()?;
        let path = temporary.path().join("known_hosts");
        std::fs::write(&path, &new_line)?;
        let output = Command::new("ssh-keygen")
            .args(["-H", "-f"])
            .arg(&path)
            .output()?;
        require_success(output.status)?;
        let hashed = std::fs::read_to_string(&path)?;
        if !hashed.starts_with("|1|")
            || hashed.lines().count() != 1
            || known_lines(&path, &destination)?.len() != 1
        {
            return Err("OpenSSH did not produce a hashed known_hosts entry".into());
        }
        updated.push_str(&hashed);
    } else {
        updated.push_str(&new_line);
    }
    if store::read_optional(&path)? != previous {
        return Err("known_hosts changed; retry the operation".into());
    }
    store::atomic_write(&path, updated.as_bytes())
}

fn probe_with_ssh(store: &store::Store, host: &Host, expected: &str) -> Result<Option<PublicKey>> {
    let directory = store.private_tempdir()?;
    let path = directory.path().join("known_hosts");
    let destination = endpoint(host);
    for algorithms in [
        "ssh-ed25519",
        "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521",
        "rsa-sha2-512,rsa-sha2-256",
    ] {
        std::fs::write(&path, "")?;
        let mut ssh = ssh_command()?;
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

fn known_lines(path: &Path, endpoint: &str) -> Result<Vec<String>> {
    // Quiet mode emits known_hosts records without the human-readable line-number headings.
    let output = Command::new("ssh-keygen")
        .args(["-q", "-F", endpoint, "-f"])
        .arg(path)
        .output()?;
    if output.status.code() == Some(1) && output.stderr.is_empty() && output.stdout.is_empty() {
        return Ok(Vec::new());
    }
    if !output.status.success() || !output.stderr.is_empty() {
        return Err(format!(
            "known_hosts lookup failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    parse_known_records(&String::from_utf8(output.stdout)?)
}

fn parse_known_records(output: &str) -> Result<Vec<String>> {
    let mut records = Vec::new();
    for line in output.lines() {
        let mut fields = line.split_ascii_whitespace();
        if matches!(fields.clone().next(), Some("@cert-authority" | "@revoked")) {
            fields.next();
        }
        let valid = fields
            .next()
            .is_some_and(|host| !host.starts_with(['#', '@']))
            && fields.next().is_some_and(|algorithm| {
                ["ssh-", "ecdsa-", "sk-"]
                    .iter()
                    .any(|prefix| algorithm.starts_with(prefix))
            })
            && fields.next().is_some_and(|key| {
                key.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
            });
        if !valid {
            return Err("unexpected record from ssh-keygen -q -F".into());
        }
        records.push(line.to_owned());
    }
    if records.is_empty() {
        return Err("ssh-keygen -q -F reported success without any matching records".into());
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_authentication_requires_supported_diagnostics() {
        let accepted = "debug1: Server accepts key: C:\\Fixture Path\\key ED25519 SHA256:expected explicit\r\n";
        let success = "Authenticated to fixture ([127.0.0.1]:2222) using \"publickey\".\r\n";
        let confirm = |log: &str| confirmed_publickey(log, "ED25519", "SHA256:expected");
        assert!(confirm(&format!("{accepted}{success}")));
        assert!(!confirm(success));
        assert!(!confirm(&format!(
            "{accepted}Authenticated to fixture using \"none\"."
        )));
        assert!(!confirm(&format!(
            "debug1: Server accepts key: /path ED25519 SHA256:expected/key ED25519 SHA256:other explicit\n{success}"
        )));
        assert!(!confirm(&format!(
            "debug1: Server accepts key: /path ED25519 SHA256:expected /key ED25519-CERT SHA256:expected explicit\n{success}"
        )));
        assert!(!confirm(&format!(
            "{accepted}debug1: Server accepts key: /path ED25519 SHA256:other explicit\n{success}"
        )));
    }

    #[test]
    fn quiet_known_hosts_lookup_requires_records() {
        let record = "@revoked [fixture]:2222 ssh-ed25519 YWJj";
        assert_eq!(
            parse_known_records(&format!("{record}\r\n")).unwrap(),
            [record]
        );
        assert!(parse_known_records("").is_err());
        assert!(parse_known_records("Host fixture found at position 1\n").is_err());
        assert!(parse_known_records(&format!("# Host fixture found: line 1\n{record}\n")).is_err());
    }
}
