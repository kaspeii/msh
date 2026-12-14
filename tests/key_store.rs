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

/// A comment and host rename leave the ID and physical path unchanged.
#[test]
fn stable_identity_and_explicit_removal() {
    let profile = common::profile();
    let root = profile.path();
    ok(
        root,
        &["h", "add", "staging", "stage.example", "--no-passphrase"],
    );
    let show = ok(root, &["k", "show", "staging"]);
    let id = show.lines().next().unwrap().strip_prefix("ID: ").unwrap();
    assert_eq!(id.len(), 64);
    assert!(show.contains("Fingerprint: SHA256:"));
    assert!(show.contains("Account: root@staging"));
    let short = &id[..8];
    assert!(ok(root, &["h", "u", "show", "staging"]).contains(short));
    let public = ok(root, &["k", "pub", "staging"]);
    assert_eq!(ok(root, &["k", "pub", short]), public);
    ok(root, &["k", "comment", short, "New comment"]);
    ok(root, &["h", "rename", "staging", "prod"]);
    assert!(ok(root, &["k", "pub", "prod"]).ends_with(" New comment\n"));
    assert!(
        fs::read_to_string(root.join("config"))
            .unwrap()
            .contains(&format!("/keys/{id}/id_ed25519"))
    );
    assert!(!msh(root, &["k", "rm", short, "--yes"]).status.success());
    ok(root, &["k", "unbind", "prod"]);
    ok(root, &["k", "rm", short, "--yes"]);
    assert!(!root.join("keys").join(id).exists());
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
    let id = ok(path, &["k", "ls"])
        .lines()
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    ok(path, &["k", "unbind", "PROD"]);
    assert!(!ok(path, &["k", "show", &id]).contains("Account:"));
    ok(path, &["k", "bind", "PROD", "--key", &id]);
    assert!(ok(path, &["k", "show", "prod"]).contains("Account: alice@prod"));
    let other = ok(path, &["k", "add", "--no-passphrase"]);
    ok(path, &["k", "bind", "prod", "--key", other.trim()]);
    assert!(ok(path, &["k", "show", other.trim()]).contains("Account: alice@prod"));
    ok(path, &["k", "unbind", "prod", "--key", other.trim()]);
    assert!(!ok(path, &["k", "show", other.trim()]).contains("Account:"));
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
    let source = common::profile();
    let id = ok(source.path(), &["k", "add", "--no-passphrase"]);
    let other = ok(source.path(), &["k", "add", "--no-passphrase"]);
    let base = source.path().join("keys").join(id.trim());
    let private = base.join("id_ed25519");
    let public = base.join("id_ed25519.pub");
    let wrong = source
        .path()
        .join("keys")
        .join(other.trim())
        .join("id_ed25519.pub");
    assert!(
        !msh(
            root,
            &[
                "k",
                "import",
                private.to_str().unwrap(),
                wrong.to_str().unwrap()
            ]
        )
        .status
        .success()
    );
    let args = [
        "k",
        "import",
        private.to_str().unwrap(),
        public.to_str().unwrap(),
    ];
    assert_eq!(ok(root, &args), id);
    assert!(!msh(root, &args).status.success());
    assert_eq!(
        ok(root, &["k", "pub", id.trim()]),
        ok(source.path(), &["k", "pub", id.trim()])
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(root.join("keys").join(id.trim()).join("id_ed25519"))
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
    let id = ok(root, &["k", "add", "--no-passphrase"]);
    let public = ok(root, &["k", "pub", id.trim()]);
    let mut process = Command::new("timeout")
        .args([
            "15",
            "script",
            "-qe",
            "-c",
            "\"$MSH_TEST_BINARY\" k passphrase $MSH_TEST_ID",
            "/dev/null",
        ])
        .env("MSH_TEST_BINARY", env!("CARGO_BIN_EXE_msh"))
        .env("MSH_STATE_DIR", root)
        .env("MSH_TEST_ID", id.trim())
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
    assert_eq!(ok(root, &["k", "pub", id.trim()]), public);
    assert!(ok(root, &["k", "show", id.trim()]).contains("Passphrase: protected"));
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
    let id = ok(root, &["k", "show", "staging"]).lines().next().unwrap()[4..].to_string();
    fs::create_dir(root.join("keys/staging")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.join("keys/staging"), fs::Permissions::from_mode(0o700)).unwrap();
    }
    for file in ["id_ed25519", "id_ed25519.pub"] {
        fs::copy(
            root.join("keys").join(&id).join(file),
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
    assert!(config.contains(&format!("/keys/{id}/id_ed25519")));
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
    let id = ok(&root, &["k", "add", "--no-passphrase"]);
    let chmod =
        |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    chmod(sandbox.path(), 0o777);
    assert!(!msh(&root, &["k", "ls"]).status.success());
    chmod(sandbox.path(), 0o700);
    chmod(&root.join("config"), 0o666);
    assert!(!msh(&root, &["k", "ls"]).status.success());
    chmod(&root.join("config"), 0o600);
    chmod(&root.join("keys").join(id.trim()).join("id_ed25519"), 0o644);
    assert!(!msh(&root, &["k", "show", id.trim()]).status.success());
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
