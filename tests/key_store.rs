mod common;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn msh(profile: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_msh"))
        .env("MSH_STATE_DIR", profile)
        .args(args)
        .output()
        .unwrap()
}

fn ok(profile: &Path, args: &[&str]) -> String {
    let result = msh(profile, args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn v03_and_v14_create_bind_publish_rename_and_remove() {
    let profile = common::profile();
    let root = profile.path();
    ok(
        root,
        &["h", "add", "staging", "stage.example", "--no-passphrase"],
    );
    assert!(ok(root, &["h", "show", "staging"]).contains("root (only user)"));
    assert_eq!(
        ok(root, &["h", "u", "show", "staging"]),
        "USER\tDEFAULT\tKEYS\nroot\tonly user\tstaging\n"
    );
    let public = ok(root, &["k", "pub", "staging"]);
    assert!(public.starts_with("ssh-ed25519 "));
    assert_eq!(public.lines().count(), 1);
    let show = ok(root, &["k", "show", "staging"]);
    assert!(show.contains("Fingerprint: SHA256:"));
    assert!(show.contains("Account: staging/root"));
    ok(root, &["k", "rename", "staging", "work"]);
    assert!(!root.join("keys/staging").exists());
    assert_eq!(ok(root, &["k", "pub", "work"]), public);
    assert!(
        fs::read_to_string(root.join("config"))
            .unwrap()
            .contains("/keys/work/id_ed25519")
    );
    let result = msh(root, &["k", "rm", "work", "--yes"]);
    assert!(!result.status.success());
    ok(root, &["k", "unbind", "work", "staging"]);
    ok(root, &["k", "rm", "work", "--yes"]);
    assert!(!root.join("keys/work").exists());
    assert!(ok(root, &["h", "ls"]).contains("staging\tstage.example\troot\t22"));
}

/// Exercises automatic host and login selection for local bindings and checks
/// that all four key operations reject an ambiguous account without a terminal.
#[test]
fn key_operations_resolve_short_targets_consistently() {
    let profile = common::profile();
    let path = profile.path();
    ok(
        path,
        &[
            "h",
            "add",
            "prod",
            "prod.example",
            "alice",
            "--default",
            "--no-passphrase",
        ],
    );
    ok(path, &["h", "u", "add", "prod", "deploy"]);
    ok(path, &["k", "unbind", "PROD"]);
    assert!(!ok(path, &["k", "show", "prod"]).contains("Account:"));
    ok(path, &["k", "bind", "PROD"]);
    assert!(ok(path, &["k", "show", "prod"]).contains("Account: prod/alice"));
    ok(path, &["k", "add", "work", "--no-passphrase"]);
    ok(path, &["k", "bind", "work", "prod"]);
    assert!(ok(path, &["k", "show", "work"]).contains("Account: prod/alice"));
    assert!(ok(path, &["h", "show", "prod"]).contains("Users: alice, deploy\n"));
    ok(path, &["k", "unbind", "work", "prod"]);
    assert!(!ok(path, &["k", "show", "work"]).contains("Account:"));

    ok(path, &["h", "u", "default", "prod", "--clear"]);
    for action in ["bind", "unbind", "install", "revoke"] {
        let mut args = vec!["--non-interactive", "k", action, "prod"];
        if action == "revoke" {
            args.push("--yes");
        }
        let result = msh(path, &args);
        assert!(!result.status.success());
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            error.contains("missing required argument: user"),
            "{args:?}: {error}"
        );
    }
}

#[test]
fn v03_import_pair_and_reject_mismatch() {
    let profile = common::profile();
    let root = profile.path();
    ok(root, &["k", "add", "work", "--no-passphrase"]);
    ok(root, &["k", "add", "other", "--no-passphrase"]);
    let private = root.join("keys/work/id_ed25519");
    let public = root.join("keys/work/id_ed25519.pub");
    let other = root.join("keys/other/id_ed25519.pub");
    let bad = msh(
        root,
        &[
            "k",
            "import",
            "bad",
            private.to_str().unwrap(),
            other.to_str().unwrap(),
        ],
    );
    assert!(!bad.status.success());
    assert!(!root.join("keys/bad").exists());
    ok(
        root,
        &[
            "k",
            "import",
            "copy",
            private.to_str().unwrap(),
            public.to_str().unwrap(),
        ],
    );
    assert_eq!(
        ok(root, &["k", "pub", "copy"]),
        ok(root, &["k", "pub", "work"])
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(root.join("keys/copy/id_ed25519"))
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn v03_change_passphrase_preserves_public_key() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;

    let profile = common::profile();
    let root = profile.path();
    ok(root, &["k", "add", "work", "--no-passphrase"]);
    let public = ok(root, &["k", "pub", "work"]);
    let mut process = Command::new("timeout")
        .args([
            "15",
            "script",
            "-qe",
            "-c",
            "\"$MSH_TEST_BINARY\" k passphrase work",
            "/dev/null",
        ])
        .env("MSH_TEST_BINARY", env!("CARGO_BIN_EXE_msh"))
        .env("MSH_STATE_DIR", root)
        .env("TERM", "xterm")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    let mut console = BufReader::new(process.stdout.take().unwrap());
    let mut transcript = Vec::new();
    console.read_until(b':', &mut transcript).unwrap();
    assert!(String::from_utf8_lossy(&transcript).contains("Enter new passphrase"));
    input.write_all(b"fixture-passphrase\n").unwrap();
    console.read_until(b':', &mut transcript).unwrap();
    assert!(String::from_utf8_lossy(&transcript).contains("Enter same passphrase again"));
    input.write_all(b"fixture-passphrase\n").unwrap();
    drop(input);
    let output = process.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&transcript),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(ok(root, &["k", "pub", "work"]), public);
    assert!(ok(root, &["k", "show", "work"]).contains("Passphrase: protected"));
}

#[test]
fn v04_recovery_uses_the_canonical_state_and_known_stale_paths() {
    let profile = common::profile();
    let root = profile.path();
    ok(
        root,
        &["h", "add", "staging", "stage.example", "--no-passphrase"],
    );
    let old_config = fs::read_to_string(root.join("config")).unwrap();
    ok(root, &["k", "rename", "staging", "work"]);
    fs::create_dir(root.join("keys/staging")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.join("keys/staging"), fs::Permissions::from_mode(0o700)).unwrap();
    }
    for file in ["id_ed25519", "id_ed25519.pub"] {
        fs::copy(
            root.join("keys/work").join(file),
            root.join("keys/staging").join(file),
        )
        .unwrap();
    }
    fs::write(root.join("config"), old_config).unwrap();
    fs::write(
        root.join("recovery.toml"),
        "[cleanup]\nstaging = 'ed25519'\n",
    )
    .unwrap();
    fs::write(root.join("keys/user-notes"), "keep").unwrap();
    ok(root, &["h", "edit", "staging", "--port", "2222"]);
    let config = fs::read_to_string(root.join("config")).unwrap();
    assert!(config.contains("/keys/work/id_ed25519"));
    assert!(config.contains("Port 2222"));
    assert!(!root.join("keys/staging").exists());
    assert!(!root.join("recovery.toml").exists());
    assert_eq!(
        fs::read_to_string(root.join("keys/user-notes")).unwrap(),
        "keep"
    );
}

#[test]
fn v04_repairs_missing_and_modified_projection_without_recovery_record() {
    let profile = common::profile();
    let root = profile.path();
    ok(root, &["h", "add", "staging", "stage.example", "--no-key"]);
    let config = root.join("config");
    let state = root.join("state.toml");
    let original = fs::read(&config).unwrap();
    fs::remove_file(&config).unwrap();
    ok(root, &["h", "edit", "staging", "--port", "22"]);
    assert_eq!(fs::read(&config).unwrap(), original);
    fs::write(&config, "damaged").unwrap();
    let earlier_state = fs::read(&state).unwrap();
    let failed = msh(root, &["h", "u", "add", "staging", "root"]);
    assert!(!failed.status.success());
    assert_eq!(fs::read(&config).unwrap(), original);
    assert_eq!(fs::read(&state).unwrap(), earlier_state);
    assert!(!root.join("recovery.toml").exists());
}

#[cfg(unix)]
#[test]
fn v03_rejects_writable_parents_and_exposed_private_key() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = common::profile();
    let root = sandbox.path().join("profile");
    ok(&root, &["k", "add", "work", "--no-passphrase"]);
    let chmod =
        |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    chmod(sandbox.path(), 0o777);
    assert!(!msh(&root, &["k", "ls"]).status.success());
    chmod(sandbox.path(), 0o700);
    chmod(&root.join("config"), 0o666);
    assert!(!msh(&root, &["k", "ls"]).status.success());
    chmod(&root.join("config"), 0o600);
    chmod(&root.join("keys/work/id_ed25519"), 0o644);
    assert!(!msh(&root, &["k", "show", "work"]).status.success());
}

#[cfg(unix)]
#[test]
fn v13_pairing_follows_endpoint_and_last_account_reference() {
    use std::os::unix::fs::PermissionsExt;
    let profile = common::profile();
    let root = profile.path();
    for alias in ["primary", "secondary"] {
        ok(root, &["h", "add", alias, "server.example", "--no-key"]);
    }
    let pairs = root.join("pairings");
    fs::create_dir(&pairs).unwrap();
    fs::set_permissions(&pairs, fs::Permissions::from_mode(0o700)).unwrap();
    let id = msh::clipboard_protocol::identity(b"root:server.example:22");
    let path = pairs.join(id);
    fs::write(&path, [1; 32]).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(pairs.join("user-notes"), "keep").unwrap();

    ok(root, &["h", "rename", "primary", "renamed"]);
    assert!(path.exists());
    ok(root, &["h", "u", "rm", "secondary", "root", "--yes"]);
    assert!(path.exists());
    ok(root, &["h", "edit", "renamed", "--port", "2222"]);
    assert!(!path.exists());
    assert_eq!(
        fs::read_to_string(pairs.join("user-notes")).unwrap(),
        "keep"
    );
}
