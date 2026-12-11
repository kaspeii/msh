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

fn ok(root: &Path, args: &[&str]) {
    let output = run(root, args);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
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
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn v05_include_preserves_user_bytes_and_matches_explicit_login() {
    let profile = tempfile::tempdir().unwrap();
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
            "--no-passphrase",
        ],
    );
    ok(&root, &["u", "add", "staging", "deploy"]);
    ok(&root, &["k", "add", "deploy", "--no-passphrase"]);
    ok(&root, &["u", "bind", "staging", "deploy", "deploy"]);
    ok(&root, &["u", "default", "staging", "operator"]);
    ok(&root, &["config", "enable"]);
    ok(&root, &["config", "enable"]);
    let staged = effective(&root, "staging");
    assert!(staged.contains("user operator\n"));
    assert!(staged.contains("/keys/staging/id_ed25519"));
    let explicit = effective(&root, "deploy@staging");
    assert!(explicit.contains("user deploy\n"));
    assert!(explicit.contains("/keys/deploy/id_ed25519"));
    assert!(!explicit.contains("/keys/staging/id_ed25519"));
    ok(&root, &["u", "default", "staging", "--clear"]);
    assert!(effective(&root, "staging").contains("user fallback\n"));
    ok(&root, &["config", "disable"]);
    assert_eq!(fs::read_to_string(root.join("config")).unwrap(), original);
    ok(&root, &["h", "show", "staging"]);
    ok(&root, &["k", "pub", "staging"]);
    ok(&root, &["config", "enable"]);
    assert!(effective(&root, "deploy@staging").contains("hostname stage.example"));
}

#[test]
fn v05_existing_alias_conflict_leaves_config_untouched() {
    let root = tempfile::tempdir().unwrap();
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
    let profile = tempfile::tempdir().unwrap();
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
    fs::write(&config, legacy).unwrap();
    ok(&root, &["config", "enable"]);
    assert_eq!(fs::read_to_string(&config).unwrap(), generated);
    ok(&root, &["config", "disable"]);
    assert_eq!(fs::read_to_string(config).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn v05_include_uses_openssh_rules_for_escaped_apostrophes() {
    let profile = tempfile::tempdir().unwrap();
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
    let profile = tempfile::tempdir().unwrap();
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
    assert!(staging.contains("/keys/staging/id_ed25519"));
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
fn v06_host_show_is_local_and_warns_when_a_source_is_unreadable() {
    let profile = tempfile::tempdir().unwrap();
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
