mod common;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_msh"))
        .env("MSH_SSH_DIR", root)
        .args(args)
        .output()
        .unwrap()
}

fn ok(root: &Path, args: &[&str]) -> String {
    let output = run(root, args);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn effective(root: &Path, target: &str) -> String {
    let output = Command::new("ssh")
        .args(["-T", "-G", "-F"])
        .arg(root.join("config"))
        .arg(target)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .replace("\r\n", "\n")
}

#[test]
fn v05_include_preserves_user_bytes_and_matches_explicit_login() {
    let profile = common::profile();
    let root = profile.path().join("профиль ssh");
    fs::create_dir(&root).unwrap();
    let original = "# User config\r\nHost other\r\n    HostName other.example\r\nHost *\r\n    User fallback\r\n";
    fs::write(root.join("config"), original).unwrap();
    ok(
        &root,
        &[
            "h",
            "add",
            "staging",
            "stage.example",
            "operator",
            "--default",
            "--no-passphrase",
        ],
    );
    let primary = ok(&root, &["k", "show", "staging"]).lines().next().unwrap()[4..].to_string();
    let deploy = ok(&root, &["k", "add", "--no-passphrase"]);
    let bad_key = run(
        &root,
        &["h", "u", "add", "staging", "deploy", "--key", "missing"],
    );
    assert!(!bad_key.status.success());
    ok(
        &root,
        &["h", "u", "add", "staging", "deploy", "--key", deploy.trim()],
    );
    ok(&root, &["config", "enable"]);
    ok(&root, &["config", "enable"]);
    let staged = effective(&root, "staging");
    assert!(staged.contains("user operator\n"));
    assert!(staged.contains(&format!("/keys/{primary}/id_ed25519")));
    let explicit = effective(&root, "deploy@staging");
    assert!(explicit.contains("user deploy\n"));
    assert!(explicit.contains(&format!("/keys/{}/id_ed25519", deploy.trim())));
    assert!(!explicit.contains(&format!("/keys/{primary}/id_ed25519")));
    ok(&root, &["h", "u", "default", "staging", "--clear"]);
    assert!(effective(&root, "staging").contains("user fallback\n"));
    ok(&root, &["config", "disable"]);
    assert_eq!(fs::read_to_string(root.join("config")).unwrap(), original);
    ok(&root, &["h", "show", "staging"]);
    ok(&root, &["k", "pub", "operator@staging"]);
    ok(&root, &["config", "enable"]);
    assert!(effective(&root, "deploy@staging").contains("hostname stage.example"));
}

#[test]
#[cfg(windows)]
fn v05_windows_openssh_and_git_resolve_the_same_identity() {
    let profile = common::profile();
    let root = profile.path().join("ssh test");
    ok(
        &root,
        &[
            "h",
            "add",
            "git-fixture",
            "git.example",
            "git",
            "--no-passphrase",
        ],
    );
    ok(&root, &["config", "enable"]);
    let config = root.join("config");
    let home = directories::BaseDirs::new().unwrap();
    if !root.starts_with(home.home_dir()) {
        eprintln!("LocalAppData is outside the home directory");
        return;
    }
    let generated = fs::read_to_string(&config).unwrap();
    assert!(generated.contains("Include \"~/"));
    let id = ok(&root, &["k", "show", "git-fixture"])
        .lines()
        .next()
        .unwrap()[4..]
        .to_string();
    let key = root.join("msh/keys").join(id).join("id_ed25519");
    let expected = format!(
        "identityfile ~/{}",
        key.strip_prefix(home.home_dir())
            .unwrap()
            .display()
            .to_string()
            .replace('\\', "/")
    );
    let git = std::path::PathBuf::from(std::env::var_os("ProgramFiles").unwrap())
        .join("Git/usr/bin/ssh.exe");
    for client in [std::path::PathBuf::from("ssh"), git] {
        if client.is_absolute() && !client.is_file() {
            eprintln!("Git for Windows not installed at {}", client.display());
            continue;
        }
        let result = Command::new(&client)
            .args(["-G", "-T", "-F"])
            .arg(&config)
            .arg("git-fixture")
            .output()
            .unwrap();
        let text = String::from_utf8(result.stdout).unwrap();
        for line in [
            "hostname git.example",
            "user git",
            "identitiesonly yes",
            &expected,
        ] {
            assert!(
                result.status.success() && text.lines().any(|s| s == line),
                "{}: missing {line}: {}",
                client.display(),
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }
}

#[test]
fn v05_existing_alias_conflict_leaves_config_untouched() {
    let root = common::profile();
    let original = "Host STAGING\n    HostName existing.example\n";
    fs::write(root.path().join("config"), original).unwrap();
    ok(
        root.path(),
        &["h", "add", "staging", "stage.example", "--no-key"],
    );
    let result = run(root.path(), &["config", "enable"]);
    assert!(!result.status.success());
    assert_eq!(
        fs::read_to_string(root.path().join("config")).unwrap(),
        original
    );
}

#[test]
fn v05_generated_include_handles_literal_percent_and_glob_characters() {
    let profile = common::profile();
    let root = profile.path().join("ssh %d [fixture]");
    fs::create_dir(&root).unwrap();
    let config = root.join("config");
    let original = "# User config\r\nHost *\r\n    User fallback\r\n";
    fs::write(&config, original).unwrap();
    ok(&root, &["h", "add", "staging", "stage.example", "--no-key"]);
    ok(&root, &["config", "enable"]);
    let generated = fs::read_to_string(&config).unwrap();
    assert!(generated.contains("ssh [%%]d [[]fixture[]]"));
    assert!(effective(&root, "staging").contains("hostname stage.example"));

    // Simulate the marker block previously emitted without literal glob encoding.
    let legacy = generated.replace("ssh [%%]d [[]fixture[]]", "ssh %d [fixture]");
    #[cfg(windows)]
    let legacy = legacy.replace(
        "Include \"~/",
        &format!(
            "Include \"{}/",
            directories::BaseDirs::new()
                .unwrap()
                .home_dir()
                .display()
                .to_string()
                .replace('\\', "/")
        ),
    );
    fs::write(&config, legacy).unwrap();
    ok(&root, &["config", "enable"]);
    assert_eq!(fs::read_to_string(&config).unwrap(), generated);
    ok(&root, &["config", "disable"]);
    assert_eq!(fs::read_to_string(config).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn v05_include_uses_openssh_rules_for_escaped_apostrophes() {
    let profile = common::profile();
    let root = profile.path();
    let include = root.join("O'Brien #notes.conf");
    fs::write(
        &include,
        "Host manual.example\n    HostName alternate.example\n",
    )
    .unwrap();
    let content = format!(
        "Include '{}' # user's config\n",
        include.to_str().unwrap().replace('\'', "\\'")
    );
    fs::write(root.join("config"), &content).unwrap();
    assert!(effective(root, "manual.example").contains("hostname alternate.example"));
    ok(root, &["h", "add", "staging", "stage.example", "--no-key"]);
    ok(root, &["config", "enable"]);
    assert!(effective(root, "manual.example").contains("hostname alternate.example"));
    fs::write(include, "Host staging\n    HostName alternate.example\n").unwrap();
    let conflict = run(root, &["h", "edit", "staging", "--port", "2022"]);
    assert!(!conflict.status.success());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("already defines host 'staging'"));
}

#[test]
fn v05_nested_includes_reject_conflicts_and_preserve_unrelated_hosts() {
    let profile = common::profile();
    let root = profile.path();
    let snippets = root.join("ssh snippets");
    fs::create_dir(&snippets).unwrap();
    let original = format!(
        "Include \"{}\"\nHost *\n    User fallback\n",
        snippets.join("*.conf").display()
    );
    fs::write(root.join("config"), &original).unwrap();
    let nested = snippets.join("targets.list");
    fs::write(
        snippets.join("level.conf"),
        format!("Include \"{}\"\n", nested.display()),
    )
    .unwrap();
    fs::write(
        &nested,
        "Host github.com\n    HostName ssh.github.com\n    IdentityFile ~/.ssh/github_key\nMatch originalhost staging\n    ProxyJump isolated-jump\n",
    ).unwrap();
    ok(
        root,
        &["h", "add", "staging", "stage.example", "--no-passphrase"],
    );
    let github_before = effective(root, "github.com");
    ok(root, &["config", "enable"]);
    let enabled = fs::read(root.join("config")).unwrap();
    assert_eq!(effective(root, "github.com"), github_before);
    let staging = effective(root, "staging");
    assert!(staging.contains("proxyjump isolated-jump"));
    let id = ok(root, &["k", "show", "staging"]).lines().next().unwrap()[4..].to_string();
    assert!(staging.contains(&format!("/keys/{id}/id_ed25519")));
    assert!(!staging.contains("github_key"));

    fs::write(
        &nested,
        "Host STAGING\n    HostName managed-elsewhere.example\n",
    )
    .unwrap();
    let state = fs::read(root.join("msh/state.toml")).unwrap();
    let conflict = run(root, &["h", "edit", "staging", "--port", "2022"]);
    assert!(!conflict.status.success());
    let diagnostic = String::from_utf8_lossy(&conflict.stderr);
    assert!(
        diagnostic.contains("targets.list")
            && diagnostic.contains("already defines host 'staging'")
    );
    assert_eq!(fs::read(root.join("msh/state.toml")).unwrap(), state);
    assert_eq!(fs::read(root.join("config")).unwrap(), enabled);

    ok(root, &["config", "disable"]);
    assert_eq!(fs::read_to_string(root.join("config")).unwrap(), original);
    fs::write(&nested, "Host *\n    IdentityFile ~/.ssh/extra\n").unwrap();
    let conflict = run(root, &["config", "enable"]);
    assert!(!conflict.status.success());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("adds an identity"));
    assert_eq!(fs::read_to_string(root.join("config")).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn v05_include_does_not_follow_inherited_home() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    let foreign = profile.path().join("foreign");
    fs::create_dir_all(foreign.join(".ssh")).unwrap();
    fs::create_dir(&ssh).unwrap();
    let name = format!(
        "msh-test-{}",
        profile.path().file_name().unwrap().to_string_lossy()
    );
    fs::write(ssh.join("config"), format!("Include {name} ~/{name}\n")).unwrap();
    for dir in [foreign.clone(), foreign.join(".ssh")] {
        fs::write(
            dir.join(&name),
            "Host staging\n    HostName wrong.example\n",
        )
        .unwrap();
    }
    ok(&ssh, &["h", "add", "staging", "stage.example", "--no-key"]);
    let output = Command::new(env!("CARGO_BIN_EXE_msh"))
        .env("MSH_SSH_DIR", &ssh)
        .env("HOME", foreign)
        .args(["config", "enable"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn v06_host_show_is_local_and_warns_when_a_source_is_unreadable() {
    let profile = common::profile();
    let root = profile.path();
    let marker = root.join("match-executed");
    fs::write(
        root.join("config"),
        format!(
            "Match exec \"touch {}\"\n    ServerAliveInterval 15\n",
            marker.display()
        ),
    )
    .unwrap();
    ok(root, &["h", "add", "staging", "stage.example", "--no-key"]);
    effective(root, "staging");
    assert!(marker.is_file());
    fs::remove_file(&marker).unwrap();
    std::os::unix::fs::symlink(root.join("config"), root.join("known_hosts")).unwrap();

    let show = run(root, &["h", "show", "staging"]);
    assert!(show.status.success());
    assert!(String::from_utf8_lossy(&show.stdout).contains("Hostname: stage.example"));
    assert!(String::from_utf8_lossy(&show.stderr).contains("could not read fingerprints"));
    ok(root, &["config", "enable"]);
    assert!(!marker.exists());
}

#[test]
fn coincident_profiles_preserve_user_config_before_any_write() {
    let root = common::profile();
    let original = b"# existing profile\r\nHost personal\r\n  HostName example.org\r\n";
    fs::write(root.path().join("config"), original).unwrap();
    fs::create_dir(root.path().join("nested")).unwrap();
    for state in [root.path().to_owned(), root.path().join("nested/..")] {
        let output = Command::new(env!("CARGO_BIN_EXE_msh"))
            .env("MSH_SSH_DIR", root.path())
            .env("MSH_STATE_DIR", state)
            .args(["h", "add", "lab", "example.org", "--no-key"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("must differ"));
        assert_eq!(fs::read(root.path().join("config")).unwrap(), original);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
    }
}

/// OpenSSH uses even the literal alias "none" as the known_hosts lookup name.
/// Refuse to manage the default endpoint before attempting a host key scan.
#[test]
fn trust_rejects_literal_none_host_key_alias() {
    let profile = common::profile();
    let root = profile.path();
    ok(
        root,
        &["h", "add", "lab", "127.0.0.1", "alice", "1", "--no-key"],
    );
    let known = root.join("known_hosts");
    let original = b"# existing trust records\n";
    fs::write(&known, original).unwrap();
    fs::write(root.join("config"), "Host lab\n    HostKeyAlias none\n").unwrap();
    let fingerprint = format!("SHA256:{}", "A".repeat(43));
    let output = run(
        root,
        &["h", "trust", "lab", "--fingerprint", &fingerprint, "--yes"],
    );
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(error.contains("hostkeyalias"), "{error}");
    assert_eq!(fs::read(known).unwrap(), original);
}
