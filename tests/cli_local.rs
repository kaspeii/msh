mod common;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn msh(profile: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_msh"));
    command.env("MSH_STATE_DIR", profile);
    command
}

fn output(profile: &Path, args: &[&str]) -> Output {
    msh(profile).args(args).output().unwrap()
}

fn ok(profile: &Path, args: &[&str]) -> String {
    let result = output(profile, args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

fn fails(profile: &Path, args: &[&str], diagnostic: &str) {
    let result = output(profile, args);
    assert!(!result.status.success(), "{args:?}");
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(stderr.contains(diagnostic), "{args:?}: {stderr}");
}

#[test]
fn completion_script_does_not_require_a_profile() {
    let result = output(
        Path::new("invalid-relative-profile"),
        &["completion", "fish"],
    );
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    assert!(result.stdout.starts_with(b"function __msh_complete"));
}

/// Batch helper updates skip unpaired accounts and reject a simultaneous target.
#[test]
fn remote_update_all_skips_unpaired_accounts() {
    let profile = common::profile();
    let path = profile.path();
    for alias in ["prod", "mirror"] {
        ok(
            path,
            &["h", "add", alias, "prod.example", "alice", "--no-key"],
        );
    }
    let args = [
        "h",
        "remote",
        "update",
        "--all",
        "--remote-package",
        "does-not-exist",
    ];
    assert_eq!(
        ok(path, &args),
        "Updated 0, skipped 1 unpaired, failed 0.\n"
    );
    fails(
        path,
        &["h", "remote", "update", "--all", "prod", "alice"],
        "cannot be used with",
    );
}

/// Exercises the same dynamic completion endpoint that Clink calls, including
/// a trailing empty word after the user types a space.
#[test]
fn clink_completion_uses_saved_hosts() {
    let profile = common::profile();
    let path = profile.path();
    ok(path, &["h", "add", "staging", "stage.example", "--no-key"]);
    ok(path, &["h", "u", "add", "staging", "deploy"]);
    let mut process = msh(path)
        .args(["__complete", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(b"connect\0staging\0\0")
        .unwrap();
    let result = process.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        String::from_utf8(result.stdout).unwrap(),
        ok(path, &["__complete", "--", "connect", "staging", ""])
    );
    assert_eq!(
        ok(path, &["__complete", "--", "completion", "print", "cm"]),
        "cmd\n"
    );
    assert_eq!(
        ok(path, &["completion", "cmd"]),
        ok(path, &["completion", "print", "cmd"])
    );
}

/// Verifies that the Windows commands manage the script in the selected Clink profile.
#[cfg(windows)]
#[test]
fn clink_completion_uses_configured_profile() {
    let profile = common::profile();
    let clink = profile.path().join("clink");
    let script = clink.join("msh-completion.lua");
    let completion = |action| {
        let output = msh(profile.path())
            .env("CLINK_PROFILE", &clink)
            .args(["completion", action, "cmd"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    assert!(completion("status").contains("completion: disabled"));
    completion("enable");
    assert!(completion("status").contains("completion: enabled"));
    assert!(
        std::fs::read_to_string(&script)
            .unwrap()
            .starts_with("-- >>> msh completion")
    );
    completion("disable");
    assert!(!script.exists());
}

#[test]
fn v01_required_arguments_and_conflicting_modes() {
    let profile = common::profile();
    fails(
        profile.path(),
        &["h", "add", "staging", "--no-key"],
        "hostname",
    );
    fails(
        profile.path(),
        &["--interactive", "--non-interactive", "h", "ls"],
        "cannot be used with",
    );
    assert!(!profile.path().join("state.toml").exists());
    ok(
        profile.path(),
        &["h", "add", "staging", "stage.example", "--no-key"],
    );
    let listing = ok(profile.path(), &["h", "ls"]);
    assert!(listing.starts_with("NAME\tHOSTNAME\tDEFAULT\tPORT\n"));
    assert!(listing.contains("staging\tstage.example\troot\t22"));
}

#[cfg(target_os = "linux")]
#[test]
fn v01_partial_input_prompts_on_a_terminal() {
    let profile = common::profile();
    let mut process = Command::new("script")
        .args([
            "-qe",
            "-c",
            "\"$MSH_TEST_BINARY\" h add staging --no-key",
            "/dev/null",
        ])
        .env("MSH_TEST_BINARY", env!("CARGO_BIN_EXE_msh"))
        .env("MSH_STATE_DIR", profile.path())
        .env("TERM", "xterm")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(b"stage.example\noperator\n2222\n")
        .unwrap();
    let result = process.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    let listing = ok(profile.path(), &["h", "ls"]);
    assert!(listing.contains("staging\tstage.example\toperator\t2222"));
}

#[test]
fn v02_default_user_tracks_explicit_assignment_and_current_accounts() {
    let profile = common::profile();
    let path = profile.path();
    ok(path, &["h", "add", "Staging", "stage.example", "--no-key"]);
    assert!(ok(path, &["h", "show", "STAGING"]).contains("root (only user)"));
    ok(path, &["h", "u", "add", "staging", "deploy"]);
    assert!(ok(path, &["h", "show", "staging"]).contains("Default user: -"));
    fails(
        path,
        &["h", "u", "default", "staging", "missing"],
        "unknown user",
    );
    fails(
        path,
        &["h", "u", "default", "staging"],
        "missing required argument: user",
    );
    ok(path, &["h", "u", "default", "staging", "deploy"]);
    assert!(ok(path, &["h", "show", "staging"]).contains("deploy (assigned)"));
    ok(path, &["h", "u", "default", "staging", "--clear"]);
    assert!(ok(path, &["h", "show", "staging"]).contains("Default user: -"));
    ok(path, &["h", "u", "default", "staging", "deploy"]);
    ok(path, &["h", "u", "rm", "staging", "deploy", "--yes"]);
    assert!(ok(path, &["h", "show", "staging"]).contains("root (only user)"));
    ok(path, &["h", "u", "add", "staging", "deploy"]);
    assert!(ok(path, &["h", "show", "staging"]).contains("Default user: -"));
}

/// Verifies that an explicitly assigned initial login stays selected when
/// another account is added, and that the account list belongs to the host.
#[test]
fn host_add_pins_default_and_host_user_show_lists_accounts() {
    let profile = common::profile();
    let path = profile.path();
    fails(
        path,
        &["h", "add", "prod", "prod.example", "--default"],
        "required arguments",
    );
    fails(
        path,
        &["h", "add", "prod", "prod.example", "--no-user", "--default"],
        "cannot be used with",
    );
    assert!(!path.join("state.toml").exists());
    ok(
        path,
        &[
            "h",
            "add",
            "prod",
            "prod.example",
            "operator",
            "2222",
            "--default",
            "--no-key",
        ],
    );
    ok(path, &["host", "user", "add", "prod", "deploy"]);
    let overview = ok(path, &["h", "show", "prod"]);
    assert!(overview.contains("Port: 2222\n"));
    assert!(overview.contains("Default user: operator (assigned)"));
    assert!(overview.contains("Users: deploy, operator\n"));
    assert_eq!(
        ok(path, &["h", "u", "show", "prod"]),
        "USER\tDEFAULT\tKEYS\ndeploy\t-\t-\noperator\tassigned\t-\n"
    );
    ok(path, &["h", "u", "remove", "prod", "deploy", "--yes"]);
    assert!(!ok(path, &["h", "u", "show", "prod"]).contains("deploy"));
    for legacy in ["user", "u"] {
        fails(
            path,
            &[legacy, "add", "prod", "deploy"],
            "unexpected argument",
        );
    }
}

#[test]
fn v02_host_updates_preserve_accounts_and_reject_invalid_names() {
    let profile = common::profile();
    let path = profile.path();
    ok(
        path,
        &["h", "add", "staging", "[::1]", "--port", "2222", "--no-key"],
    );
    fails(
        path,
        &["h", "add", "STAGING", "stage.example", "--no-key"],
        "already exists",
    );
    fails(
        path,
        &["h", "add", "nul.log", "stage.example", "--no-key"],
        "invalid name",
    );
    fails(path, &["h", "edit", "staging", "--port", "0"], "0");
    ok(path, &["h", "edit", "staging", "--hostname", "192.0.2.1"]);
    ok(path, &["h", "rename", "staging", "production"]);
    assert!(ok(path, &["h", "ls"]).contains("production\t192.0.2.1\troot\t2222"));
    fails(path, &["h", "rm", "production"], "--yes");
    ok(path, &["h", "rm", "production", "--yes"]);
    fails(path, &["h", "show", "production"], "unknown host");
}

#[test]
fn concurrent_mutations_preserve_both_hosts() {
    let profile = common::profile();
    let path = profile.path();
    let mut first = msh(path)
        .args(["h", "add", "first", "first.example", "--no-user"])
        .spawn()
        .unwrap();
    let mut second = msh(path)
        .args(["h", "add", "second", "second.example", "--no-user"])
        .spawn()
        .unwrap();
    assert!(first.wait().unwrap().success());
    assert!(second.wait().unwrap().success());
    let listing = ok(path, &["h", "ls"]);
    assert!(listing.contains("first\tfirst.example\t-\t22"));
    assert!(listing.contains("second\tsecond.example\t-\t22"));
}

/// Plain mode excludes the helper. Temporary trust supports the helper but
/// never permits clipboard reads or unattended fingerprint enrollment.
#[test]
fn plain_and_rescue_options_are_connection_scoped() {
    let profile = common::profile();
    let path = profile.path();
    ok(path, &["h", "add", "lab", "example.test", "--no-key"]);
    for flag in ["--ssh", "--force"] {
        fails(
            path,
            &["connect", "lab", flag, "--trust"],
            "cannot be used with",
        );
        assert!(
            ok(path, &["__complete", "--", "lab", "--"])
                .lines()
                .any(|v| v == flag)
        );
    }
    fails(
        path,
        &["lab", "--ssh", "--remote-package", "unused"],
        "cannot be used with",
    );
    for args in [
        &[
            "--non-interactive",
            "connect",
            "lab",
            "--force",
            "--remote-package",
            "unused",
        ][..],
        &["--non-interactive", "connect", "lab", "--force"][..],
        &["lab", "--force", "--ssh"][..],
    ] {
        fails(path, args, "confirm the server fingerprint");
    }
}
