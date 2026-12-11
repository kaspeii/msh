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
