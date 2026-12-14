//! Evidence-based diagnostics for OpenSSH connections and remote shell support.

use crate::{
    Result,
    cli::table,
    keys::KeyKind,
    model::State,
    process,
    ssh::{self, Target},
    store::Store,
};
use ssh_key::{Algorithm, HashAlg};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

/// Correlates stdout with this particular exec request, independently of authentication.
fn challenge(command: &mut std::process::Command) -> Result<String> {
    use msh::clipboard_protocol::{hex, random};
    let token = format!("msh-probe-{}", hex(&random::<16>()?));
    command.arg(format!("printf '%s\\n' {token}"));
    Ok(token)
}

const SSH_LIMIT: Duration = Duration::from_secs(25);
const MAX_PARALLEL: usize = 4;
const STAGES: [&str; 7] = [
    "Configuration",
    "DNS",
    "TCP",
    "SSH handshake",
    "Host verification",
    "Authentication",
    "Command execution",
];

/// The result of one independently evidenced diagnostic stage.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Ok,
    Fail,
    Unknown,
    Skipped,
    NotApplicable,
}

impl Outcome {
    /// Returns the label shared by the detailed report and batch output.
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Fail => "FAIL",
            Self::Unknown => "UNKNOWN",
            Self::Skipped => "-",
            Self::NotApplicable => "N/A",
        }
    }
}

/// A completed diagnostic with bounded, display-safe details.
struct Report {
    stages: [Outcome; 7],
    address: String,
    identity: String,
    detail: String,
    elapsed: Duration,
}

impl Report {
    /// An error before OpenSSH reaches the network leaves later stages skipped.
    fn configuration_error(error: impl std::fmt::Display) -> Self {
        Self {
            stages: [
                Outcome::Fail,
                Outcome::Skipped,
                Outcome::Skipped,
                Outcome::Skipped,
                Outcome::Skipped,
                Outcome::Skipped,
                Outcome::Skipped,
            ],
            address: String::new(),
            identity: String::new(),
            detail: error.to_string(),
            elapsed: Duration::ZERO,
        }
    }

    /// Requires authentication and a verified exec result or recognized shellless service.
    /// A contradictory failed stage overrides later success evidence.
    fn succeeded(&self) -> bool {
        !self.stages.contains(&Outcome::Fail)
            && self.stages[5] == Outcome::Ok
            && matches!(self.stages[6], Outcome::Ok | Outcome::NotApplicable)
    }
}

/// Runs one detailed check, optionally restricting OpenSSH to the specified pair.
pub(crate) fn one(
    store: &Store,
    state: &State,
    target: &Target,
    key: Option<(&str, KeyKind, PathBuf)>,
) -> Result<()> {
    let report = inspect(store, state, target, key);
    let mut out = io::stdout().lock();
    for (index, (name, status)) in STAGES.into_iter().zip(report.stages).enumerate() {
        let detail = match index {
            1 => &report.address,
            5 => &report.identity,
            _ => "",
        };
        crate::output::checked(writeln!(out, "{name:<18} {:<7} {detail}", status.label()))?;
    }
    crate::output::checked(writeln!(out, "Total: {} ms", report.elapsed.as_millis()))?;
    if !report.succeeded() {
        return Err(if report.detail.is_empty() {
            "SSH diagnostic did not confirm access".to_owned()
        } else {
            report.detail
        }
        .into());
    }
    Ok(())
}

/// Tests saved accounts with bounded concurrency, including skipped rows for empty hosts.
pub(crate) fn all(store: &Store) -> Result<()> {
    let state = store.read()?;
    let accounts: Vec<_> = state
        .hosts
        .iter()
        .flat_map(|(name, host)| host.users.iter().map(move |user| (name, user)))
        .collect();
    let next = AtomicUsize::new(0);
    let reports = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..MAX_PARALLEL.min(accounts.len()) {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some((host, user)) = accounts.get(index) else {
                        break;
                    };
                    let report =
                        match Target::new(store, &state, (*host).clone(), (*user).clone(), true) {
                            Ok(target) => inspect(store, &state, &target, None),
                            Err(error) => Report::configuration_error(error),
                        };
                    reports.lock().expect("report lock").push((index, report));
                }
            });
        }
    });
    let mut reports = reports.into_inner().expect("report lock");
    reports.sort_by_key(|(index, _)| *index);
    let failures = reports
        .iter()
        .filter(|(_, report)| !report.succeeded())
        .count();
    let mut rows = Vec::new();
    for (name, host) in &state.hosts {
        if host.users.is_empty() {
            eprintln!("{name}: skipped (no saved users)");
            let mut row = std::array::from_fn(|_| "-".to_owned());
            row[0] = name.clone();
            rows.push(row);
        }
    }
    let skipped = rows.len();
    let passed = reports.len() - failures;
    rows.extend(reports.into_iter().map(|(index, report)| {
        let (host, user) = accounts[index];
        let [cfg, dns, tcp, ssh, trust, auth, exec] =
            report.stages.map(|stage| stage.label().to_owned());
        [
            host.clone(),
            user.clone(),
            cfg,
            dns,
            tcp,
            ssh,
            trust,
            auth,
            exec,
            report.elapsed.as_millis().to_string(),
        ]
    }));
    rows.sort_by(|a, b| a[0].cmp(&b[0]));
    table(
        [
            "HOST", "USER", "CFG", "DNS", "TCP", "SSH", "TRUST", "AUTH", "EXEC", "MS",
        ],
        rows,
    )?;
    eprintln!("{passed} passed, {failures} failed, {skipped} skipped");
    if failures > 0 {
        return Err(format!("{failures} SSH diagnostic(s) did not confirm access").into());
    }
    Ok(())
}

/// Evaluates local options and runs a single SSH connection with separate
/// protocol and remote-output streams. The trace refers to the actual connection.
fn inspect(
    store: &Store,
    state: &State,
    target: &Target,
    strict: Option<(&str, KeyKind, PathBuf)>,
) -> Report {
    let started = Instant::now();
    let mut report = match probe(store, state, target, strict) {
        Ok(report) => report,
        Err(error) => Report::configuration_error(error),
    };
    report.elapsed = started.elapsed();
    report
}

/// Constructs the appropriate SSH command, then interprets its trace.
fn probe(
    store: &Store,
    state: &State,
    target: &Target,
    strict: Option<(&str, KeyKind, PathBuf)>,
) -> Result<Report> {
    let effective = target.effective(false)?;
    let private = if strict.is_some() {
        Some(store.private_tempdir()?)
    } else {
        None
    };
    let command = if let Some((_, pair, directory)) = &strict {
        target.strict_command(
            private.as_ref().expect("strict config directory").path(),
            &effective,
            &pair.private_file(directory),
        )?
    } else {
        target.command_with(&effective, "yes")?
    };
    let expected = strict
        .as_ref()
        .map(|(id, pair, directory)| -> Result<_> {
            let key = pair.read_public(directory)?;
            if crate::access::key_id(&key)? != *id {
                return Err("strict key ID does not match public file".into());
            }
            Ok(key)
        })
        .transpose()?;
    let (mut report, trace) = run_probe(command, target)?;
    if let Some(expected) = expected {
        let kind = match expected.algorithm() {
            Algorithm::Ed25519 => "ED25519",
            Algorithm::Ecdsa { .. } => "ECDSA",
            Algorithm::Rsa { .. } => "RSA",
            _ => return Err("unsupported key type for strict authentication testing".into()),
        };
        if ssh::confirmed_publickey(
            &trace,
            kind,
            &expected.fingerprint(HashAlg::Sha256).to_string(),
        ) {
            let (name, _, _) = strict.expect("strict pair");
            report.stages[5] = Outcome::Ok;
            report.identity = state.display_id(name).to_owned();
        } else if report.stages[5] == Outcome::Ok {
            report.stages[5] = Outcome::Fail;
            report.detail =
                "OpenSSH did not confirm authentication with the requested key".to_owned();
        }
    } else if let Some(fingerprint) = accepted_fingerprint(&trace) {
        report.identity = state
            .identities(target.alias(), &target.user)?
            .into_iter()
            .find_map(|(name, pair)| {
                let public = pair
                    .read_public(&state.directory(&store.key_root(), name))
                    .ok()?;
                (crate::access::key_id(&public).ok()? == name
                    && public.fingerprint(HashAlg::Sha256).to_string() == fingerprint)
                    .then(|| state.display_id(name).to_owned())
            })
            .unwrap_or_else(|| fingerprint.to_owned());
    }
    Ok(report)
}

/// Reads a fingerprint only when the server accepted that key and SSH reports
/// successful public-key authentication. It deliberately omits ambiguous methods.
fn accepted_fingerprint(trace: &str) -> Option<&str> {
    let mut accepted = None;
    for line in trace.lines() {
        if let Some(value) = line.strip_prefix("debug1: Server accepts key: ") {
            accepted = value
                .split_ascii_whitespace()
                .find(|field| field.starts_with("SHA256:"));
        }
        let line = line.strip_prefix("debug1: ").unwrap_or(line);
        if line.starts_with("Authenticated to ") && line.ends_with(" using \"publickey\".") {
            return accepted;
        }
    }
    None
}

/// Recognizes explicit denials of remote command execution, including Git hosting and SFTP services.
fn no_shell(output: &str) -> bool {
    let output = output.to_ascii_lowercase();
    [
        "does not provide shell access",
        "shell access is disabled",
        "shell access is not supported",
        "this service allows sftp connections only",
        "exec request failed on channel",
        "shell request failed on channel",
    ]
    .iter()
    .any(|message| output.contains(message))
}

/// Returns true only for the exact marker emitted by the requested command.
fn has_marker(stdout: &str, token: &str) -> bool {
    stdout
        .lines()
        .any(|line| line.trim_end_matches('\r') == token)
}

/// Interprets observed stages. Proxy routing, unfamiliar diagnostics, and
/// timeouts without a conclusive trace leave stages UNKNOWN.
fn interpret(trace: &str, output: &process::Captured, hostname: &str, token: &str) -> Report {
    let lower = trace.to_ascii_lowercase();
    let mut stages = [Outcome::Unknown; 7];
    stages[0] = Outcome::Ok;
    let address = trace
        .lines()
        .find(|line| line.starts_with("debug1: Connecting to "))
        .and_then(|line| line.rsplit_once("] port "))
        .and_then(|(left, _)| left.rsplit_once('['))
        .map_or_else(String::new, |(_, ip)| {
            ip.parse::<std::net::IpAddr>()
                .map_or_else(|_| String::new(), |ip| ip.to_string())
        });
    if hostname.parse::<std::net::IpAddr>().is_ok() {
        stages[1] = Outcome::NotApplicable;
    } else if !address.is_empty() {
        stages[1] = Outcome::Ok;
    } else if lower.contains("could not resolve hostname") {
        stages[1] = Outcome::Fail;
        stages[2..].fill(Outcome::Skipped);
    }
    if lower.contains("connection established.") {
        stages[2] = Outcome::Ok;
    } else if [
        "connection refused",
        "connection timed out",
        "no route to host",
        "network is unreachable",
    ]
    .iter()
    .any(|reason| lower.contains(reason))
        && !address.is_empty()
        && !lower.contains("remote protocol version")
    {
        stages[2] = Outcome::Fail;
        stages[3..].fill(Outcome::Skipped);
    }
    if lower.contains("ssh2_msg_newkeys received") {
        stages[3] = Outcome::Ok;
    } else if [
        "no matching key exchange method",
        "no matching host key type",
        "protocol version mismatch",
        "kex_exchange_identification:",
        "banner exchange:",
    ]
    .iter()
    .any(|reason| lower.contains(reason))
    {
        stages[3] = Outcome::Fail;
    }
    if lower.contains("is known and matches") {
        stages[4] = Outcome::Ok;
    } else if lower.contains("host key verification failed")
        || lower.contains("remote host identification has changed")
    {
        stages[4] = Outcome::Fail;
        stages[5..].fill(Outcome::Skipped);
    }
    let marker = has_marker(&output.stdout, token);
    let authenticated = trace.lines().any(|line| {
        let line = line.strip_prefix("debug1: ").unwrap_or(line);
        line.starts_with("Authenticated to ") || line.starts_with("Authentication succeeded (")
    });
    if authenticated {
        stages[5] = Outcome::Ok;
    } else if lower.contains("permission denied (")
        || lower.contains("no more authentication methods")
    {
        stages[5] = Outcome::Fail;
        stages[6] = Outcome::Skipped;
    }
    if output.timed_out && authenticated {
        stages[6] = Outcome::Fail;
    } else if authenticated && marker && output.status.success() {
        stages[6] = Outcome::Ok;
    } else if authenticated {
        if no_shell(trace)
            || no_shell(&output.stdout)
            || no_shell(&output.stderr)
            || github_no_shell(hostname, output)
        {
            stages[6] = Outcome::NotApplicable;
        } else if output
            .status
            .code()
            .is_some_and(|code| code != 0 && code != 255)
        {
            stages[6] = Outcome::Fail;
        }
    }
    let detail = trace
        .lines()
        .chain(output.stderr.lines())
        .filter(|line| !line.trim().is_empty() && !line.starts_with("debug"))
        .take(3)
        .map(|line| {
            line.chars()
                .take(240)
                .collect::<String>()
                .escape_debug()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("; ");
    let detail = if output.timed_out {
        "SSH diagnostic timed out".to_owned()
    } else if stages[4] == Outcome::Fail {
        format!(
            "Host key verification failed. Verify the server fingerprint independently before trusting it. {detail}"
        )
    } else if detail.is_empty() && !authenticated {
        "OpenSSH did not confirm authentication".to_owned()
    } else {
        detail
    };
    Report {
        stages,
        address,
        identity: String::new(),
        detail,
        elapsed: Duration::ZERO,
    }
}

/// GitHub rejects arbitrary commands after authentication with an invalid-command
/// response. Check the endpoint as that message alone does not imply a shellless account.
fn github_no_shell(hostname: &str, output: &process::Captured) -> bool {
    matches!(
        hostname.trim_end_matches('.').to_ascii_lowercase().as_str(),
        "github.com" | "ssh.github.com"
    ) && [&output.stdout, &output.stderr]
        .into_iter()
        .any(|text| text.to_ascii_lowercase().contains("invalid command"))
}

/// Runs an exec challenge and reads evidence from the separate OpenSSH log.
/// Helper enrollment and diagnostics both require the same authentication event.
fn run_probe(mut command: std::process::Command, target: &Target) -> Result<(Report, String)> {
    let log_file = tempfile::NamedTempFile::new()?;
    command.args(["-vv", "-T", "-E"]).arg(log_file.path());
    for (name, value) in [
        ("ConnectTimeout", "8"),
        ("ConnectionAttempts", "1"),
        ("UpdateHostKeys", "no"),
        ("FingerprintHash", "sha256"),
        ("ClearAllForwardings", "yes"),
        ("PermitLocalCommand", "no"),
    ] {
        ssh::option(&mut command, name, value);
    }
    if target.batch {
        command.env("SSH_ASKPASS_REQUIRE", "never");
    }
    target.destination(&mut command);
    let token = challenge(&mut command)?;
    let result = process::capture_logged(
        &mut command,
        SSH_LIMIT,
        !target.batch,
        Some(log_file.as_file()),
    )?;
    let mut trace = Vec::new();
    log_file
        .reopen()?
        .take(4 * 1024 * 1024)
        .read_to_end(&mut trace)?;
    let trace = String::from_utf8_lossy(&trace);
    let report = interpret(&trace, &result, &target.hostname, &token);
    Ok((report, trace.into_owned()))
}

/// Requires both an authenticated connection and a working shell before upload.
pub(crate) fn require_shell(target: &Target) -> Result<()> {
    let (report, _) = run_probe(target.initial_command()?, target)?;
    if report.succeeded() {
        if report.stages[6] == Outcome::Ok {
            return Ok(());
        }
        return Err("remote account does not support shell commands required by msh-remote".into());
    }
    Err(format!("could not verify remote shell support: {}", report.detail).into())
}

/// Command output alone cannot establish authentication, or override earlier failures.
#[test]
fn requires_independent_auth_and_execution_evidence() {
    let mut command = std::process::Command::new("ssh");
    let token = challenge(&mut command).unwrap();
    let other = challenge(&mut command).unwrap();
    assert_ne!(token, other);
    let mut output = process::Captured {
        status: std::process::ExitStatus::default(),
        stdout: token.clone(),
        stderr: String::new(),
        timed_out: false,
    };
    let auth = "Authenticated to example using \"publickey\".";
    assert!(!interpret("", &output, "example", &token).succeeded());
    assert!(!interpret(auth, &output, "example", &other).succeeded());
    assert!(interpret(auth, &output, "example", &token).succeeded());
    assert!(
        !interpret(
            &format!("Host key verification failed.\n{auth}"),
            &output,
            "example",
            &token
        )
        .succeeded()
    );
    output.stdout = "Invalid command".into();
    assert!(interpret(auth, &output, "github.com", &token).succeeded());
    assert!(
        !interpret(
            "Permission denied (publickey).",
            &output,
            "github.com",
            &token
        )
        .succeeded()
    );
    output.timed_out = true;
    assert!(!interpret(auth, &output, "github.com", &token).succeeded());
}
