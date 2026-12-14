//! Regressions for legacy migration, installation retention, and local recovery.

mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// Runs the CLI on a disposable SSH profile and reports failed assertions verbosely.
fn msh(ssh: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_msh"));
    command
        .env_remove("MSH_STATE_DIR")
        .env("MSH_SSH_DIR", ssh)
        .arg("--non-interactive")
        .args(args);
    command
}

/// Asserts the command's status and returns both output streams.
fn result(ssh: &Path, args: &[&str], success: bool) -> String {
    let Output {
        status,
        stdout,
        stderr,
    } = msh(ssh, args).output().unwrap();
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(status.success(), success, "{args:?}: {output}");
    output.replace("\r\n", "\n")
}

/// Extracts the full ID printed for the primary account key.
fn primary(ssh: &Path, account: &str) -> String {
    result(ssh, &["k", "show", account], true)
        .lines()
        .next()
        .unwrap()[4..]
        .to_owned()
}

/// Both legacy formats remain readable until the journaled directory migration.
#[test]
fn legacy_profiles_migrate_on_write() {
    for version in [1, 2] {
        let profile = common::profile();
        let ssh = profile.path().join("ssh");
        let root = ssh.join("msh");
        let keys = root.join("keys");
        let id = result(&ssh, &["k", "add", "--no-passphrase"], true);
        let id = id.trim();
        let public = result(&ssh, &["k", "pub", id], true);
        fs::rename(keys.join(id), keys.join("work")).unwrap();
        let mut metadata = "[keys]\nwork='ed25519'".to_string();
        let mut current = id.to_owned();
        if version == 2 {
            let source = common::profile();
            let other = source.path().join("ssh");
            current = result(&other, &["k", "add", "--no-passphrase"], true)
                .trim()
                .to_owned();
            fs::rename(other.join("msh/keys").join(&current), keys.join("work@2")).unwrap();
            metadata = format!(
                "[keys.work]\ngenerations=[{{number=1,kind='ed25519'}},{{number=2,kind='ed25519'}}]\n[[installations]]\nkey='work'\nnumber=1\nhost='prod'\nuser='alice'\nsource='manual'\nrecorded_at=1\npublic_key='{}'",
                public.trim()
            );
        }
        let state = root.join("state.toml");
        let old = format!(
            "format_version={version}\n[hosts.prod]\nhostname='prod.example'\nport=22\nusers=['alice']\n[hosts.prod.bindings]\nalice=['work']\n{metadata}\n"
        );
        fs::write(&state, &old).unwrap();
        assert_eq!(primary(&ssh, "prod"), current);
        assert_eq!(fs::read_to_string(&state).unwrap(), old);
        if version == 1 {
            fs::remove_file(keys.join("work/id_ed25519.pub")).unwrap();
            result(&ssh, &["config", "check"], false);
            assert!(!keys.join("work/id_ed25519.pub").exists());
        }
        result(&ssh, &["config", "repair"], true);
        assert!(
            fs::read_to_string(&state)
                .unwrap()
                .contains("format_version = 3")
        );
        assert!(!keys.join("work").exists());
        assert_eq!(result(&ssh, &["k", "pub", id], true), public);
        let config = result(&ssh, &["config", "preview"], true);
        assert!(config.find(&current).unwrap() <= config.find(id).unwrap());
        result(&ssh, &["config", "check"], true);
    }
}

/// Rotation retains all fallback keys and leaves shared accounts unchanged.
#[test]
fn independent_rotation_and_retained_authorization() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    result(
        &ssh,
        &[
            "h",
            "add",
            "prod",
            "prod.example",
            "alice",
            "--no-passphrase",
        ],
        true,
    );
    result(
        &ssh,
        &["h", "add", "backup", "backup.example", "--no-key"],
        true,
    );
    result(&ssh, &["k", "bind", "backup", "--from", "alice@prod"], true);
    let old = primary(&ssh, "prod");
    let mut ids = vec![old.clone()];
    for _ in 0..3 {
        result(&ssh, &["k", "regen", "alice@prod", "--no-passphrase"], true);
        ids.insert(0, primary(&ssh, "prod"));
    }
    assert_eq!(primary(&ssh, "backup"), old);
    let config = result(&ssh, &["config", "preview"], true);
    let section = config.split("Host prod").nth(1).unwrap();
    assert!(
        ids.windows(2)
            .all(|pair| section.find(&pair[0]).unwrap() < section.find(&pair[1]).unwrap())
    );
    result(&ssh, &["k", "record", "prod", "--key", &old], true);
    result(&ssh, &["k", "unbind", "prod", "--key", &old], true);
    result(&ssh, &["k", "rm", &old, "--yes", "--force"], false);
    result(&ssh, &["k", "unbind", "backup"], true);
    result(&ssh, &["k", "rm", &old, "--yes"], false);
    result(&ssh, &["k", "rm", &old, "--yes", "--force"], true);
    assert!(result(&ssh, &["k", "installations", &old], true).contains("retained"));
    assert_eq!(primary(&ssh, "prod"), ids[0]);
}

/// Reusing a host alias must not erase the archive for the old endpoint.
#[test]
fn forget_requires_unambiguous_endpoint() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    let id = result(&ssh, &["k", "add", "--no-passphrase"], true);
    for addr in ["old.example", "new.example"] {
        result(&ssh, &["h", "add", "prod", addr, "--key", id.trim()], true);
        result(&ssh, &["k", "record", "prod"], true);
        if addr == "old.example" {
            result(&ssh, &["h", "rm", "prod", "--yes", "--force"], true);
        }
    }
    assert!(result(&ssh, &["k", "forget", "prod"], false).contains("ambiguous"));
    result(
        &ssh,
        &["k", "forget", "prod", "--endpoint", "[old.example]:22"],
        true,
    );
    let rows = result(&ssh, &["k", "installations"], true);
    assert!(rows.contains("active") && !rows.contains("retained"));
}

/// Verifies read-only checks, safe public-key repair, and opt-out preservation.
#[test]
fn config_repair_preserves_unmanaged_config_and_existing_public_keys() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    let config = ssh.join("config");
    let projection = ssh.join("msh/config");

    let id = result(&ssh, &["k", "add", "--no-passphrase"], true);
    let public = ssh.join("msh/keys").join(id.trim()).join("id_ed25519.pub");
    let original = "Host other\n    HostName other.example\n";
    fs::write(&config, original).unwrap();
    result(&ssh, &["config", "enable"], true);
    let enabled = fs::read_to_string(&config).unwrap();
    let damaged = enabled
        .lines()
        .map(|line| {
            if line.starts_with("Include ") {
                "Include incorrect"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&config, &damaged).unwrap();
    fs::write(&projection, "damaged\n").unwrap();
    fs::remove_file(&public).unwrap();
    let check = result(&ssh, &["config", "check"], false);
    assert!(
        check.contains("OpenSSH Include")
            && check.contains(&id[..8])
            && check.contains("differs from state")
    );
    assert_eq!(fs::read_to_string(&config).unwrap(), damaged);
    assert_eq!(fs::read_to_string(&projection).unwrap(), "damaged\n");
    assert!(!public.exists());
    result(&ssh, &["config", "repair"], true);
    assert_eq!(fs::read_to_string(&config).unwrap(), enabled);
    result(&ssh, &["config", "check"], true);
    result(&ssh, &["config", "disable"], true);
    fs::write(&public, "invalid existing public key\n").unwrap();
    result(&ssh, &["config", "repair"], false);
    assert_eq!(fs::read_to_string(&config).unwrap(), original);
    assert_eq!(
        fs::read_to_string(&public).unwrap(),
        "invalid existing public key\n"
    );
}

/// Failed SSH syncs retain manual records; forced removal of an account
/// preserves the authorization for later reconciliation on the same endpoint.
#[test]
fn unavailable_account_preserves_records_and_requires_explicit_force() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    drop(listener);
    result(
        &ssh,
        &[
            "h",
            "add",
            "local",
            "127.0.0.1",
            "alice",
            &port,
            "--no-passphrase",
        ],
        true,
    );
    let id = primary(&ssh, "local");
    result(&ssh, &["k", "record", "alice@local"], true);
    let before = result(&ssh, &["k", "installations", &id], true);
    assert!(result(&ssh, &["h", "test", "--all"], false).contains("local\talice"));
    result(&ssh, &["k", "sync", "--all"], false);
    assert_eq!(result(&ssh, &["k", "installations", &id], true), before);
    result(&ssh, &["h", "u", "rm", "alice@local", "--yes"], false);
    result(&ssh, &["h", "rm", "local", "--yes"], false);
    result(
        &ssh,
        &["h", "u", "rm", "alice@local", "--yes", "--force"],
        true,
    );
    assert!(result(&ssh, &["k", "installations", &id], true).contains("retained"));
    result(&ssh, &["h", "rm", "local", "--yes"], true);
    result(&ssh, &["k", "forget", "alice@local", "--key", &id], true);
    assert!(!result(&ssh, &["k", "installations", &id], true).contains("retained"));
}

/// Closing the reading end before msh writes should not produce a panic or error.
#[test]
fn closed_stdout_is_normal() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    let id = result(&ssh, &["k", "add", "--no-passphrase"], true);
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = msh(&ssh, &["k", "pub", id.trim()])
        .stdout(Stdio::from(writer))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
}

/// A journal written before a v1-to-v3 commit must preserve the original pair.
/// Simulate interruption after publication of the new directory, before state.
#[test]
fn migration_journal_rolls_back_uncommitted_copy() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    let id = result(&ssh, &["k", "add", "--no-passphrase"], true);
    let id = id.trim();
    let root = ssh.join("msh");
    let published = root.join("keys").join(id);
    let original = root.join("keys/work");
    fs::rename(&published, &original).unwrap();
    fs::create_dir(&published).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&published, fs::Permissions::from_mode(0o700)).unwrap();
    }
    for file in ["id_ed25519", "id_ed25519.pub"] {
        fs::copy(original.join(file), published.join(file)).unwrap();
    }
    fs::write(
        root.join("state.toml"),
        "format_version=1\n[keys]\nwork='ed25519'\n",
    )
    .unwrap();
    fs::write(root.join("recovery.toml"),format!("generations=[{{name='work',number=1,kind='ed25519'}},{{name='{id}',number=1,kind='ed25519'}}]\n")).unwrap();
    result(&ssh, &["k", "comment", id, "recovered"], true);
    assert!(original.join("id_ed25519").exists());
    assert!(!published.exists());
    assert!(!root.join("recovery.toml").exists());
    result(&ssh, &["config", "repair"], true);
    assert!(published.join("id_ed25519").exists());
    assert!(!original.exists());
    assert!(result(&ssh, &["k", "pub", id], true).contains("recovered"));
}

/// Losing state must never let a subsequent ordinary write interpret all keys as retired.
#[test]
fn missing_state_blocks_journal_cleanup() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    let root = ssh.join("msh");
    let id = result(&ssh, &["k", "add", "--no-passphrase"], true);
    let id = id.trim();
    let private = root.join("keys").join(id).join("id_ed25519");
    let original = fs::read(&private).unwrap();
    fs::remove_file(root.join("state.toml")).unwrap();
    let journal = root.join("recovery.toml");
    fs::write(
        &journal,
        format!("generations=[{{name='{id}',number=1,kind='ed25519'}}]\n"),
    )
    .unwrap();
    for args in [
        &["h", "add", "other", "example.org", "--no-user"][..],
        &["config", "repair"],
        &["k", "add", "--no-passphrase"],
    ] {
        assert!(result(&ssh, args, false).contains("state.toml is missing"));
        assert_eq!(original, fs::read(&private).unwrap());
        assert!(journal.exists());
    }
}

/// A committed migration can resume after any subset of the old files was retired.
#[test]
fn committed_migration_resumes_partial_cleanup() {
    for partial in [false, true] {
        let profile = common::profile();
        let ssh = profile.path().join("ssh");
        let root = ssh.join("msh");
        let id = result(&ssh, &["k", "add", "--no-passphrase"], true);
        let id = id.trim();
        let source = root.join("keys").join(id);
        let old = root.join("keys/work");
        fs::create_dir(&old).unwrap();
        for file in ["id_ed25519", "id_ed25519.pub"] {
            fs::copy(source.join(file), old.join(file)).unwrap();
        }
        let private = source.join("id_ed25519");
        let bytes = fs::read(&private).unwrap();
        fs::write(root.join("recovery.toml"),format!("generations=[{{name='work',number=1,kind='ed25519'}},{{name='{id}',number=1,kind='ed25519'}}]\n")).unwrap();
        if partial {
            fs::remove_file(old.join("id_ed25519")).unwrap();
        } else {
            fs::write(&private, "damaged").unwrap();
            result(
                &ssh,
                &["h", "add", "other", "example.org", "--no-user"],
                false,
            );
            assert!(old.join("id_ed25519").exists());
            fs::write(&private, &bytes).unwrap();
        }
        for _ in 0..2 {
            result(&ssh, &["config", "repair"], true);
        }
        assert!(!old.exists());
        assert_eq!(bytes, fs::read(&private).unwrap());
        assert!(!root.join("recovery.toml").exists());
    }
}

/// Reject duplicate identities, conflicting public material and occupied digest paths.
#[test]
fn migration_conflicts_preserve_originals() {
    for problem in ["duplicate", "mismatch", "collision"] {
        let profile = common::profile();
        let ssh = profile.path().join("ssh");
        let root = ssh.join("msh");
        let keys = root.join("keys");
        let first = result(&ssh, &["k", "add", "--no-passphrase"], true);
        let second = result(&ssh, &["k", "add", "--no-passphrase"], true);
        let third = result(&ssh, &["k", "add", "--no-passphrase"], true);
        let other = if problem == "collision" {
            first.trim()
        } else {
            "other"
        };
        let a = keys.join("work");
        let b = keys.join(other);
        fs::rename(keys.join(first.trim()), &a).unwrap();
        fs::rename(keys.join(second.trim()), &b).unwrap();
        if problem == "mismatch" {
            fs::copy(
                keys.join(third.trim()).join("id_ed25519.pub"),
                b.join("id_ed25519.pub"),
            )
            .unwrap();
        } else if problem == "duplicate" {
            fs::copy(a.join("id_ed25519.pub"), b.join("id_ed25519.pub")).unwrap();
            fs::copy(a.join("id_ed25519"), b.join("id_ed25519")).unwrap();
        }
        let old = format!("format_version=1\n[keys]\nwork='ed25519'\n{other}='ed25519'\n");
        fs::write(root.join("state.toml"), &old).unwrap();
        let files = [
            a.join("id_ed25519"),
            b.join("id_ed25519"),
            a.join("id_ed25519.pub"),
            b.join("id_ed25519.pub"),
        ];
        let before = files.each_ref().map(|path| fs::read(path).unwrap());
        let error = result(
            &ssh,
            &["h", "add", "other", "example.org", "--no-user"],
            false,
        );
        let expected = match problem {
            "collision" => "already exists",
            "duplicate" => "duplicate legacy key",
            _ => "does not match",
        };
        assert!(error.contains(expected), "{error}");
        assert_eq!(old, fs::read_to_string(root.join("state.toml")).unwrap());
        assert_eq!(before, files.each_ref().map(|path| fs::read(path).unwrap()));
    }
}

/// Sharing a passphrase-protected pair must preserve its exact encrypted representation.
#[test]
fn encrypted_shared_migration() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    let root = ssh.join("msh");
    let id = result(&ssh, &["k", "add", "--no-passphrase"], true);
    let id = id.trim();
    let work = root.join("keys/work");
    fs::rename(root.join("keys").join(id), &work).unwrap();
    let file = work.join("id_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-p", "-P", "", "-N", "fixture-only", "-f"])
            .arg(&file)
            .output()
            .unwrap()
            .status
            .success()
    );
    let bytes = fs::read(&file).unwrap();
    fs::write(root.join("state.toml"),"format_version=1\n[keys]\nwork='ed25519'\n[hosts.prod]\nhostname='example.org'\nport=22\nusers=['alice','bob']\n[hosts.prod.bindings]\nalice=['work']\nbob=['work']\n").unwrap();
    result(&ssh, &["config", "repair"], true);
    assert_eq!(
        bytes,
        fs::read(root.join("keys").join(id).join("id_ed25519")).unwrap()
    );
    for account in ["alice@prod", "bob@prod"] {
        assert_eq!(primary(&ssh, account), id);
    }
}

/// Contextual ID suggestions and stable scripted output follow the promoted key.
#[test]
fn primary_and_scoped_completions() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    for host in ["prod", "other"] {
        result(
            &ssh,
            &["h", "add", host, "example.org", "alice", "--no-passphrase"],
            true,
        );
    }
    let a = primary(&ssh, "prod");
    let b = primary(&ssh, "other");
    let complete = |op: &str| {
        result(
            &ssh,
            &["__complete", "--", "k", op, "prod", "--key", ""],
            true,
        )
    };
    assert_eq!(complete("unbind").trim(), &a[..8]);
    assert!(complete("bind").contains(&b[..8]));
    assert!(complete("install").contains(&b[..8]));
    assert!(complete("forget").is_empty());
    assert!(result(&ssh, &["k", "ls"], true).contains(&a));
    result(&ssh, &["k", "record", "prod", "--key", &b], true);
    assert!(result(&ssh, &["k", "installations"], true).contains(&b));
    assert_eq!(complete("forget").trim(), &b[..8]);
    assert!(complete("revoke").starts_with(&b[..8]));
    result(
        &ssh,
        &["k", "bind", "prod", "--from", "alice@other", "--primary"],
        true,
    );
    assert_eq!(primary(&ssh, "prod"), b);
    for _ in 0..2 {
        result(&ssh, &["k", "bind", "prod", "--key", &a, "--primary"], true);
    }
    assert_eq!(primary(&ssh, "prod"), a);
    result(&ssh, &["k", "unbind", "prod"], true);
    assert_eq!(primary(&ssh, "prod"), b);
    assert_eq!(
        result(
            &ssh,
            &["__complete", "--", "k", "unbind", "alice@prod", "--key="],
            true
        )
        .trim(),
        format!("--key={}", &b[..8])
    );
}

/// Saved hosts without accounts stay visible without starting an SSH connection.
#[test]
fn batch_reports_missing_users() {
    let profile = common::profile();
    let ssh = profile.path().join("ssh");
    result(
        &ssh,
        &["h", "add", "empty", "example.org", "--no-user"],
        true,
    );
    let report = result(&ssh, &["h", "test", "--all"], true);
    assert!(report.contains("empty\t-\t-") && report.contains("no saved users"));
}

/// A delayed SSH write must leave the profile writable and reject a stale commit.
/// An exit after reading the payload is ambiguous until a later sync confirms it.
#[cfg(unix)]
#[test]
fn registry_revalidates_after_network_io() {
    use std::{
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };
    for race in ["endpoint", "key", "account"] {
        let profile = common::profile();
        let dir = profile.path();
        let ssh = dir.join("client");
        result(
            &ssh,
            &[
                "h",
                "add",
                "prod",
                "old.example",
                "alice",
                "--no-passphrase",
            ],
            true,
        );
        let id = primary(&ssh, "prod");
        let fake = dir.join("ssh");
        fs::write(
            &fake,
            r#"#!/bin/sh
for arg do
    case "$arg" in
        -G) exit 0 ;;
        ControlPath=none) isolated=1 ;;
    esac
done
test "$isolated" = 1 || exit 9
if test -f "$LAB/sync"; then
    printf 'msh-keys-v1 %s\n' "$(wc -c < "$LAB/body")"
    cat "$LAB/body"
    exit 0
fi
printf 'msh-keys-v1 0\n'
read -r action length
cat > "$LAB/body"
touch "$LAB/ready"
for i in $(seq 1 200); do
    if test -f "$LAB/go"; then exit "$EXIT"; fi
    sleep 0.02
done
exit 8
"#,
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        let run = |op: &str, exit: &str| {
            let mut cmd = msh(&ssh, &["k", op, "prod"]);
            if op == "install" {
                cmd.args(["--key", &id]);
            }
            cmd.env("LAB", dir)
                .env("EXIT", exit)
                .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
                .stderr(Stdio::piped());
            cmd
        };
        if race == "key" {
            result(&ssh, &["k", "unbind", "prod"], true);
        }
        let pending = run("install", "0").spawn().unwrap();
        let start = Instant::now();
        while !dir.join("ready").exists() {
            assert!(start.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::File::open(ssh.join("msh/state.lock"))
            .unwrap()
            .try_lock()
            .unwrap();
        match race {
            "key" => result(&ssh, &["k", "rm", &id, "--yes"], true),
            "account" => result(&ssh, &["h", "rm", "prod", "--yes"], true),
            _ => result(
                &ssh,
                &["h", "edit", "prod", "--hostname", "new.example"],
                true,
            ),
        };
        fs::write(dir.join("go"), "").unwrap();
        let output = pending.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("remote change confirmed"));
        let archive = result(&ssh, &["k", "installations", &id], true);
        assert!(
            archive.contains("retained") && archive.contains("[old.example]:22"),
            "{archive}"
        );
        assert!(!archive.contains("active"));
        if race != "endpoint" {
            continue;
        }
        result(
            &ssh,
            &[
                "k",
                "forget",
                "alice@prod",
                "--key",
                &id,
                "--endpoint",
                "[old.example]:22",
            ],
            true,
        );
        assert!(!result(&ssh, &["k", "installations"], true).contains(&id));
        let lost = run("install", "255").output().unwrap();
        assert!(!lost.status.success());
        assert!(String::from_utf8_lossy(&lost.stderr).contains("remote result unconfirmed"));
        assert!(!result(&ssh, &["k", "installations"], true).contains(&id));
        fs::write(dir.join("sync"), "").unwrap();
        assert!(run("sync", "0").output().unwrap().status.success());
        assert!(result(&ssh, &["k", "installations"], true).contains(&id));
    }
}

/// SSH must be able to create its own log. Echoing the current challenge with
/// a successful exit cannot replace independent authentication evidence.
#[cfg(unix)]
#[test]
fn diagnostics_reject_stdout_without_authentication() {
    use std::os::unix::fs::PermissionsExt;
    let profile = common::profile();
    let dir = profile.path();
    let ssh = dir.join("client");
    result(
        &ssh,
        &[
            "h",
            "add",
            "prod",
            "example.org",
            "alice",
            "--no-passphrase",
        ],
        true,
    );
    let id = primary(&ssh, "prod");
    let fake = dir.join("ssh");
    fs::write(
        &fake,
        r#"#!/bin/sh
next_is_log=0
for arg do
    if [ "$next_is_log" = 1 ]; then
        log=$arg
        next_is_log=0
        continue
    fi
    case "$arg" in
        -G) echo 'controlpath /tmp/example'; exit 0 ;;
        -E) next_is_log=1 ;;
        ControlPath=none) isolated=1 ;;
    esac
done
test "$isolated" = 1 || exit 9
test -n "$log" || exit 9
(set -C; printf '%s' "${SSH_TEST_AUTH_LOG:-}" > "$log") || exit 9
printf '%s\n' "${arg##* }" | tee "$LAB/token"
"#,
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let mut previous = String::new();
    for args in [
        &["h", "test", "prod"][..],
        &["h", "test", "prod", "--key", &id],
    ] {
        let output = msh(&ssh, args)
            .env("LAB", dir)
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .output()
            .unwrap();
        assert!(!output.status.success());
        let token = fs::read_to_string(dir.join("token")).unwrap();
        assert!(token.starts_with("msh-probe-"));
        assert_ne!(token, previous);
        previous = token;
    }
    let output = msh(&ssh, &["h", "test", "prod"])
        .env("LAB", dir)
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env(
            "SSH_TEST_AUTH_LOG",
            "Authenticated to example using \"publickey\".\n",
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Kill the first writer while ssh-keygen owns a staging directory. A retry
/// must succeed without deleting the uncommitted material left by the child.
#[cfg(unix)]
#[test]
fn first_generation_survives_interrupted_staging() {
    use std::{
        os::unix::fs::PermissionsExt,
        time::{Duration, Instant},
    };
    let profile = common::profile();
    let dir = profile.path();
    let ssh = dir.join("ssh");
    let fake = dir.join("ssh-keygen");
    fs::write(
        &fake,
        r#"#!/bin/sh
while [ "$1" != -f ]; do shift; done
printf 'unfinished' > "$2"
printf '%s' "$2" > "$LAB/staged"
while read -r line; do :; done
"#,
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = msh(&ssh, &["k", "add", "--no-passphrase"])
        .env("PATH", dir)
        .env("LAB", dir)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !dir.join("staged").exists() {
        assert!(start.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(10));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(ssh.join("msh/state.toml").exists());
    assert!(!ssh.join("msh/recovery.toml").exists());
    result(&ssh, &["k", "add", "--no-passphrase"], true);
    let path = fs::read_to_string(dir.join("staged")).unwrap();
    assert_eq!(fs::read_to_string(path).unwrap(), "unfinished");
}
