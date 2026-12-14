use crate::{
    Result, integration,
    model::{Host, State},
    permissions, process, store,
};
use ssh_key::{HashAlg, PublicKey};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn ssh_command() -> Result<Command> {
    #[cfg(windows)]
    return Ok(Command::new("ssh"));
    #[cfg(unix)]
    {
        let mut command = Command::new("ssh");
        command.env("HOME", store::account_home()?);
        #[cfg(target_os = "linux")]
        process::follow_parent(&mut command);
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
    /// Keeps one isolated known_hosts alive through probe, upload and shell.
    temporary_trust: Option<tempfile::TempDir>,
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
        let identities = state
            .identities(&alias, &user)?
            .into_iter()
            .map(|(name, pair)| pair.private_file(&state.directory(&store.key_root(), name)))
            .collect();
        Ok(Self {
            alias,
            hostname: host.hostname.clone(),
            port: host.port,
            user,
            identities,
            ssh_dir: store.ssh_dir().ok().map(Path::to_owned),
            batch,
            temporary_trust: None,
        })
    }

    /// Builds common SSH options, skipping all config files for isolated execution. A temporary trust file must replace the profile
    /// option at its source because OpenSSH keeps the first option it reads.
    fn basic(&self, isolated: bool) -> Result<Command> {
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
        if isolated {
            ssh.args(["-F", "none"]);
        } else if std::env::var_os("MSH_SSH_DIR").is_some() {
            let directory = self.ssh_dir.as_ref().ok_or("missing SSH directory")?;
            let config = directory.join("config");
            if store::metadata(&config)?.is_some() {
                store::check_type(&config, false)?;
                ssh.arg("-F").arg(config);
            } else {
                ssh.args(["-F", "none"]);
            }
            if !self.temporary() {
                option(
                    &mut ssh,
                    "UserKnownHostsFile",
                    &integration::quoted_option(&directory.join("known_hosts"))?,
                );
            }
        }
        if let Some(directory) = &self.temporary_trust {
            let path = directory.path().join("known_hosts");
            option(
                &mut ssh,
                "UserKnownHostsFile",
                &integration::quoted_option(&path)?,
            );
            for (name, value) in [
                ("GlobalKnownHostsFile", "none"),
                ("KnownHostsCommand", "none"),
                ("VerifyHostKeyDNS", "no"),
                ("UpdateHostKeys", "no"),
                ("FingerprintHash", "sha256"),
                ("ControlMaster", "no"),
                ("ControlPersist", "no"),
                ("ForwardAgent", "no"),
                ("ForwardX11", "no"),
                ("PermitLocalCommand", "no"),
            ] {
                option(&mut ssh, name, value);
            }
        }
        Ok(ssh)
    }

    /// Enables isolated, interactive host verification only for this invocation.
    pub(crate) fn use_temporary_trust(&mut self, store: &store::Store) -> Result<()> {
        if self.batch {
            return Err(
                "--force requires an interactive terminal to confirm the server fingerprint".into(),
            );
        }
        self.temporary_trust = Some(store.private_tempdir()?);
        eprintln!(
            "msh: ignoring saved host keys for {}:{}. Verify the SHA256 fingerprint independently before accepting.\nAny host key added by SSH goes only to a temporary known_hosts file.",
            self.hostname, self.port
        );
        Ok(())
    }

    /// Whether this target is isolated from permanent trust and pairing data.
    pub(crate) fn temporary(&self) -> bool {
        self.temporary_trust.is_some()
    }

    /// Only the first handshake (plain login or shell probe) may enroll a key.
    pub(crate) fn initial_command(&self) -> Result<Command> {
        if self.temporary() {
            let mut command = self.command_with(&self.effective(true)?, "ask")?;
            option(&mut command, "BatchMode", "no");
            option(&mut command, "ClearAllForwardings", "yes");
            Ok(command)
        } else {
            self.command()
        }
    }

    /// Follow-up requests fail closed if the confirmed key changed or was lost.
    pub(crate) fn command(&self) -> Result<Command> {
        let effective = self.effective(self.temporary())?;
        let policy = if self.temporary() {
            "yes"
        } else {
            strict_policy(&effective)
        };
        self.command_with(&effective, policy)
    }

    /// Runs OpenSSH directly without checking for a clipboard or remote helper.
    pub(crate) fn plain_session(&self) -> Result<()> {
        let mut command = self.initial_command()?;
        self.destination(&mut command);
        require_success(process::session_status(&mut command)?)
    }

    /// Adds the ordered profile identities without duplicating configured paths.
    pub(crate) fn command_with(
        &self,
        effective: &BTreeMap<String, Vec<String>>,
        policy: &str,
    ) -> Result<Command> {
        let mut command = self.basic(self.temporary())?;
        if self.temporary() {
            temporary_options(&mut command, effective)?;
        }
        option(&mut command, "StrictHostKeyChecking", policy);
        for key in &self.identities {
            permissions::parents(key)?;
            permissions::managed(key, false, true)?;
            let configured = effective
                .get("identityfile")
                .into_iter()
                .flatten()
                .any(|value| {
                    let identity = value
                        .strip_prefix("~/")
                        .and_then(|path| store::account_home().ok().map(|home| home.join(path)))
                        .unwrap_or_else(|| PathBuf::from(value));
                    identity == *key
                });
            if !configured {
                command.arg("-i").arg(key);
            }
        }
        Ok(command)
    }

    pub(crate) fn destination(&self, command: &mut Command) {
        command.arg("--").arg(&self.alias);
    }

    /// Returns the profile alias used for this SSH invocation.
    pub(crate) fn alias(&self) -> &str {
        &self.alias
    }

    /// Revalidates a saved destination after waiting for a lock or an SSH response.
    pub(crate) fn ensure_current(&self, state: &State) -> Result<()> {
        let host = state.host(&self.alias)?;
        host.require_user(&self.user)?;
        if host.hostname != self.hostname || host.port != self.port {
            return Err("host endpoint changed; retry the operation".into());
        }
        Ok(())
    }

    /// Evaluates OpenSSH configuration under a bounded local subprocess.
    pub(crate) fn effective(
        &self,
        include_identities: bool,
    ) -> Result<BTreeMap<String, Vec<String>>> {
        let mut command = self.basic(false)?;
        if include_identities {
            for path in &self.identities {
                command.arg("-i").arg(path);
            }
        }
        command.args(["-G", "-T"]);
        self.destination(&mut command);
        let output = process::capture(&mut command, Duration::from_secs(8), false)?;
        if output.timed_out {
            return Err("OpenSSH configuration evaluation timed out".into());
        }
        if !output.status.success() {
            return Err(format!("OpenSSH configuration error: {}", output.stderr.trim()).into());
        }
        let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for line in output.stdout.lines() {
            if let Some((key, value)) = line.split_once(' ') {
                values
                    .entry(key.to_owned())
                    .or_default()
                    .push(value.to_owned());
            }
        }
        Ok(values)
    }

    /// Creates a command restricted to one key, retaining trust and proxy settings.
    /// The caller keeps the temporary config alive for the lifetime of the command.
    pub(crate) fn strict_command(
        &self,
        directory: &Path,
        effective: &BTreeMap<String, Vec<String>>,
        identity: &Path,
    ) -> Result<Command> {
        permissions::parents(identity)?;
        permissions::managed(identity, false, true)?;
        let config_path = directory.join("config");
        let mut config = std::fs::File::create(&config_path)?;
        writeln!(config, "Host *")?;
        writeln!(config, "    StrictHostKeyChecking yes")?;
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
        Ok(command)
    }
}

/// Replays only connection and authentication settings for temporary sessions.
/// Clearing all forwarding would also erase the private clipboard reverse tunnel.
/// Each option is a separate argument, so paths cannot introduce new directives.
fn temporary_options(
    command: &mut Command,
    effective: &BTreeMap<String, Vec<String>>,
) -> Result<()> {
    for name in [
        "proxycommand",
        "proxyjump",
        "proxyusefdpass",
        "hostkeyalias",
        "checkhostip",
        "hostkeyalgorithms",
        "kexalgorithms",
        "ciphers",
        "macs",
        "requiredrsasize",
        "pubkeyacceptedalgorithms",
        "identitiesonly",
        "identityfile",
        "identityagent",
        "certificatefile",
        "revokedhostkeys",
        "preferredauthentications",
        "pubkeyauthentication",
        "passwordauthentication",
        "kbdinteractiveauthentication",
        "numberofpasswordprompts",
        "serveraliveinterval",
        "serveralivecountmax",
        "connecttimeout",
        "addressfamily",
        "bindaddress",
        "bindinterface",
        "compression",
    ] {
        for value in effective.get(name).into_iter().flatten() {
            if matches!(name, "connecttimeout" | "revokedhostkeys") && value == "none" {
                continue;
            }
            if matches!(
                name,
                "identityfile" | "certificatefile" | "identityagent" | "revokedhostkeys"
            ) {
                if value.contains(['"', '\r', '\n']) {
                    return Err("unsupported characters in SSH option path".into());
                }
                option(
                    command,
                    name,
                    &format!("\"{}\"", value.replace('\\', "\\\\")),
                );
            } else {
                option(command, name, value);
            }
        }
    }
    Ok(())
}

/// Confirms public-key authentication using OpenSSH's accepted fingerprint.
pub(crate) fn confirmed_publickey(log: &str, key_type: &str, fingerprint: &str) -> bool {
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
        let line = line.strip_prefix("debug1: ").unwrap_or(line);
        if line.starts_with("Authenticated to ") {
            return accepted_requested && line.ends_with(" using \"publickey\".");
        }
        if line.starts_with("Authentication succeeded (") {
            return accepted_requested && line.ends_with("(publickey).");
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

/// Resolves trust inputs before taking the write lock because Match exec may block.
fn known_hosts(store: &store::Store, alias: &str, host: &Host) -> Result<KnownHosts> {
    // Trust updates must use the destination and file selected by the user's SSH config.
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
            temporary_trust: None,
        };
        let effective = target.effective(false)?;
        // HostKeyAlias is a literal lookup name, even when its value is "none".
        if effective.contains_key("hostkeyalias") {
            return Err(incompatible("hostkeyalias"));
        }
        for setting in [
            "revokedhostkeys",
            "proxycommand",
            "proxyjump",
            "knownhostscommand",
        ] {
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

/// Checks the fingerprint outside the profile lock, then validates the destination
/// and local trust inputs once more before publication.
pub(crate) fn trust_host(
    store: &store::Store,
    alias: &str,
    host: &Host,
    expected: &str,
) -> Result<()> {
    let current = store.read()?;
    let saved = current.host(alias)?;
    if saved.hostname != host.hostname || saved.port != host.port {
        return Err("host endpoint changed; verify its fingerprint again".into());
    }
    let config = store.ssh_dir()?.join("config");
    let original_config = store::read_optional(&config)?;
    let paths = known_hosts(store, alias, saved)?;
    let previous = store::read_optional(&paths.primary)?;
    let output = process::capture(
        Command::new("ssh-keyscan").args(["-T", "8", "-p", &host.port.to_string(), &host.hostname]),
        Duration::from_secs(12),
        false,
    )?;
    if output.timed_out {
        return Err("host key scan timed out".into());
    }
    let candidate = output
        .stdout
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
    let _lock = store.lock()?;
    let state = store.read_for_write()?;
    let current = state.host(alias)?;
    if current.hostname != host.hostname || current.port != host.port {
        return Err("host endpoint changed; verify its fingerprint again".into());
    }
    if current.users != saved.users || store::read_optional(&config)? != original_config {
        return Err("SSH configuration changed during verification; retry".into());
    }
    let destination = endpoint(host);
    for path in &paths.others {
        if store::read_optional(path)?.is_some() && !known_lines(path, &destination)?.is_empty() {
            return Err(incompatible(&format!(
                "additional known_hosts source {}",
                path.display()
            )));
        }
    }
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
        // A server accepting "none" can leave -N open after writing the key.
        // Only the independently supplied fingerprint below decides trust.
        process::capture(
            ssh.args(["--", &host.hostname]),
            Duration::from_secs(6),
            false,
        )?;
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

    /// Enrollment and all later SSH commands share exactly one isolated path.
    /// Even a missing temporary file must never trigger a second enrollment.
    #[test]
    fn temporary_trust_is_strict_after_the_initial_handshake() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("known_hosts");
        let target = Target {
            alias: "fixture".into(),
            hostname: "127.0.0.1".into(),
            port: 2222,
            user: "test".into(),
            identities: vec![],
            ssh_dir: Some(directory.path().to_owned()),
            batch: false,
            temporary_trust: Some(directory),
        };
        let mut settings = BTreeMap::new();
        for name in [
            "localforward",
            "remoteforward",
            "dynamicforward",
            "controlpath",
            "clearallforwardings",
        ] {
            settings.insert(name.to_owned(), vec!["unwanted".to_owned()]);
        }
        let mut shell = target.command_with(&settings, "yes")?;
        shell.args(["-R", "127.0.0.1:50001:127.0.0.1:50000", "-G", "-T"]);
        target.destination(&mut shell);
        let output = shell.output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let effective = String::from_utf8(output.stdout)?;
        assert!(!effective.contains("unwanted"));
        assert_eq!(
            effective
                .lines()
                .filter(|line| line.starts_with("remoteforward "))
                .count(),
            1
        );
        assert!(effective.contains("50001"));
        let expected = format!("UserKnownHostsFile={}", integration::quoted_option(&path)?);
        for (command, policy) in [
            (target.initial_command()?, "ask"),
            (target.command()?, "yes"),
        ] {
            let args = command
                .get_args()
                .map(|arg| arg.to_string_lossy())
                .collect::<Vec<_>>();
            assert_eq!(
                args.iter()
                    .filter(|a| a.starts_with("UserKnownHostsFile="))
                    .count(),
                1
            );
            assert!(args.iter().any(|a| a == &expected));
            assert!(
                args.iter()
                    .any(|a| *a == format!("StrictHostKeyChecking={policy}"))
            );
            assert!(args.iter().any(|a| a == "ControlPath=none"));
            assert!(args.windows(2).any(|a| a == ["-F", "none"]));
            assert!(args.iter().any(|a| a == "UpdateHostKeys=no"));
            assert!(args.iter().any(|a| a == "ForwardAgent=no"));
        }
        Ok(())
    }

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
