use crate::{
    Result, permissions, process,
    remote::quote,
    ssh::{self, Target},
    store::{self, Store},
};
use msh::clipboard_protocol::{self as wire, INCOMPATIBLE, MAX_TEXT, MISSING, UNPAIRED, VERSION};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::Command;
use std::process::Stdio;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

const INSTALL: &str = r#"
set -efu
umask 077
home=$HOME/.msh-remote
if [ "$1" = temporary ]; then
    case "$2" in ''|*[!0-9a-f]*) exit 1 ;; esac
    [ "${#2}" -eq 32 ]
    home=$HOME/.msh-session-$2
    mkdir -- "$home"
    trap 'rm -rf -- "$home"' EXIT
fi
if [ "$1" != status ]; then
    exec 3<"$HOME"
    flock -x -w 10 3
fi
if [ -L "$home" ] || [ -L "$home/bin" ] || [ -L "$home/clients" ]; then
    echo "msh: refusing symbolic links in remote installation paths" >&2
    exit 1
fi
case "$1" in
    status)
        [ -x "$home/bin/msh-remote" ] || exit 90
        exec "$home/bin/msh-remote" --version
        ;;
    remove)
        if [ -e "$home/bin/msh-remote" ]; then
            case "$("$home/bin/msh-remote" --version)" in msh-remote/*/[12]) ;; *) exit 91 ;; esac
        fi
        for app in msh-copy msh-paste; do
            path=$home/bin/$app
            if [ -L "$path" ] && [ "$(readlink -- "$path")" = msh-remote ]; then rm -- "$path"; fi
        done
        rm -f -- "$home/bin/msh-remote"
        if [ -d "$home/clients" ]; then
            set +f
            for entry in "$home"/clients/*; do
                name=${entry##*/}
                case "$name" in ''|*[!0-9a-f]*) continue ;; esac
                if [ "${#name}" -eq 32 ] && [ -f "$entry" ] && [ ! -L "$entry" ] && [ "$(wc -c < "$entry")" -eq 32 ]; then
                    rm -- "$entry"
                fi
            done
        fi
        rmdir -- "$home/bin" "$home/clients" "$home" 2>/dev/null || true
        ;;
    install|temporary)
        case "$2" in ''|*[!0-9a-f]*) exit 1 ;; esac
        [ "${#2}" -eq 32 ]
        case "$4" in ''|*[!0-9]*) exit 1 ;; esac
        [ "$4" -gt 0 ] && [ "$4" -le 33554432 ]
        [ "$(uname -s):$(uname -m)" = Linux:x86_64 ] || {
            echo "msh: remote package requires Linux x86_64" >&2
            exit 1
        }
        mkdir -p -- "$home/bin" "$home/clients"
        chmod 700 -- "$home" "$home/bin" "$home/clients"
        tmp=$(mktemp -d "$home/.install.XXXXXXXX")
        created_links=
        temporary=no
        if [ "$1" = temporary ]; then temporary=yes; fi
        cleanup_install() {
            for app in $created_links; do
                path=$home/bin/$app
                if [ -L "$path" ] && [ "$(readlink -- "$path")" = msh-remote ]; then rm -- "$path"; fi
            done
            rm -rf -- "$tmp"
            if [ "$temporary" = yes ]; then rm -rf -- "$home"; fi
        }
        trap cleanup_install EXIT
        head -c 32 > "$tmp/token"
        [ "$(wc -c < "$tmp/token")" -eq 32 ]
        head -c "$4" > "$tmp/binary"
        [ "$(wc -c < "$tmp/binary")" -eq "$4" ]
        head -c 1 > "$tmp/extra"
        [ ! -s "$tmp/extra" ]
        chmod 700 -- "$tmp/binary"
        [ "$("$tmp/binary" --version)" = "$3" ] || exit 91
        binary=$home/bin/msh-remote
        [ ! -L "$binary" ]
        if [ -e "$binary" ]; then
            case "$("$binary" --version)" in msh-remote/*/[12]) ;; *) exit 91 ;; esac
        fi
        for app in msh-copy msh-paste; do
            path=$home/bin/$app
            if [ -e "$path" ] || [ -L "$path" ]; then
                [ -L "$path" ] && [ "$(readlink -- "$path")" = msh-remote ] || {
                    echo "msh: conflicting remote helper: $app" >&2
                    exit 1
                }
            fi
        done
        for app in msh-copy msh-paste; do
            path=$home/bin/$app
            if [ ! -L "$path" ]; then
                ln -sT msh-remote "$path"
                created_links="$created_links $app"
            fi
        done
        mv -Tf -- "$tmp/token" "$home/clients/$2"
        if ! cmp -s -- "$tmp/binary" "$binary"; then mv -Tf -- "$tmp/binary" "$binary"; fi
        created_links=
        temporary=no
        ;;
    *) exit 1 ;;
esac
"#;

/// Runs bounded helper maintenance, committing local changes only for the same pairing.
pub(crate) fn lifecycle(
    store: &Store,
    target: &Target,
    action: &str,
    package: Option<&Path>,
) -> Result<()> {
    match action {
        "install" | "update" => install(store, target, package).map(|_| ()),
        "status" => {
            let mut command = target.command()?;
            command.arg("-T");
            target.destination(&mut command);
            let output = process::capture(
                command.arg(lifecycle_command("status")),
                Duration::from_secs(30),
                !target.batch,
            )?;
            if output.timed_out {
                return Err("remote status timed out".into());
            }
            match output.status.code() {
                Some(MISSING) => crate::output::outln!("msh-remote is not installed")?,
                Some(0) if output.stdout.trim() == VERSION => crate::output::outln!("{VERSION}")?,
                Some(0) => {
                    crate::output::outln!(
                        "Incompatible msh-remote version: {}",
                        output.stdout.trim().escape_debug()
                    )?;
                }
                _ => {
                    io::stderr().write_all(output.stderr.as_bytes())?;
                    return ssh::require_success(output.status);
                }
            }
            Ok(())
        }
        "remove" => {
            let _endpoint = store.endpoint_lock(target)?;
            target.ensure_current(&store.read()?)?;
            let previous = read_pairing(store, target)?;
            let mut command = target.command()?;
            command.arg("-T");
            target.destination(&mut command);
            let (mut child, _, _) = process::Deadline::spawn(
                command.arg(lifecycle_command("remove")),
                Duration::from_secs(90),
                !target.batch,
            )?;
            ssh::require_success(child.wait()?)?;
            let _lock = store.lock()?;
            verify_pairing(store, target, previous)?;
            let local = pairing_path(store, target);
            if store::metadata(&local)?.is_some() {
                std::fs::remove_file(local)?;
            }
            Ok(())
        }
        _ => Err("invalid remote lifecycle operation".into()),
    }
}

fn lifecycle_command(action: &str) -> String {
    format!("sh -c {} msh-remote {action}", quote(INSTALL))
}

fn remote_binary(requested: Option<&Path>) -> Result<std::borrow::Cow<'static, [u8]>> {
    #[cfg(feature = "embedded-remote")]
    if requested.is_none() {
        return Ok(std::borrow::Cow::Borrowed(include_bytes!(env!(
            "MSH_REMOTE_BINARY"
        ))));
    }
    let sidecar;
    let path = match requested {
        Some(path) => path,
        None => {
            sidecar = std::env::current_exe()?.with_file_name("msh-remote-linux-x86_64");
            if store::metadata(&sidecar)?.is_none() {
                return Err(
                    "development build requires --remote-package or a release client".into(),
                );
            }
            &sidecar
        }
    };
    store::check_type(path, false)?;
    let mut binary = Vec::new();
    std::fs::File::open(path)?
        .take(33_554_433)
        .read_to_end(&mut binary)?;
    Ok(std::borrow::Cow::Owned(binary))
}

/// Loads the helper once and validates its executable format before any uploads.
fn checked_remote_binary(package: Option<&Path>) -> Result<std::borrow::Cow<'static, [u8]>> {
    let binary = remote_binary(package)?;
    if binary.len() > 33_554_432
        || binary.get(..6) != Some(b"\x7fELF\x02\x01")
        || binary.get(18..20) != Some(&[62, 0])
    {
        return Err("remote package must be a Linux x86-64 ELF binary up to 32 MiB".into());
    }
    Ok(binary)
}

pub(crate) fn pairing_id(hostname: &str, port: u16, user: &str) -> String {
    wire::identity(format!("{user}:{hostname}:{port}").as_bytes())
}

fn pairing_path(store: &Store, target: &Target) -> PathBuf {
    store
        .pairing_root()
        .join(pairing_id(&target.hostname, target.port, &target.user))
}

fn read_pairing(store: &Store, target: &Target) -> Result<Option<[u8; 32]>> {
    let path = pairing_path(store, target);
    if store::metadata(&path)?.is_none() {
        return Ok(None);
    }
    permissions::parents(&path)?;
    permissions::managed(&store.pairing_root(), true, true)?;
    permissions::managed(&path, false, true)?;
    Ok(Some(
        std::fs::read(path)?
            .try_into()
            .map_err(|_| "invalid local pairing")?,
    ))
}

/// Loads and installs the helper for an explicitly selected account.
fn install(store: &Store, target: &Target, package: Option<&Path>) -> Result<[u8; 32]> {
    let binary = checked_remote_binary(package)?;
    install_binary(store, target, &binary, false)
}

/// Probes the shell before upload and preserves the pairing if present. Batch
/// updates require an existing pairing under the endpoint lock. Temporary
/// sessions always use a fresh secret without touching persistent pairings.
fn install_binary(
    store: &Store,
    target: &Target,
    binary: &[u8],
    require_pairing: bool,
) -> Result<[u8; 32]> {
    if target.temporary() {
        crate::diagnostics::require_shell(store, target)?;
        target.ensure_current(&store.read()?)?;
        let secret = wire::random()?;
        upload(target, binary, &secret)?;
        return Ok(secret);
    }
    let _endpoint = store.endpoint_lock(target)?;
    target.ensure_current(&store.read()?)?;
    let previous = read_pairing(store, target)?;
    let secret = match previous {
        Some(secret) => secret,
        None if require_pairing => {
            return Err("local pairing was removed; connect again to re-pair".into());
        }
        None => wire::random()?,
    };
    crate::diagnostics::require_shell(store, target)?;
    upload(target, binary, &secret)?;
    let _lock = store.lock()?;
    verify_pairing(store, target, previous)?;
    let root = store.pairing_root();
    store::ensure_directory(&root)?;
    permissions::managed(&root, true, true)?;
    store::atomic_write(&pairing_path(store, target), &secret)?;
    Ok(secret)
}

/// Updates the helper once per paired endpoint in batch mode. Reports
/// individual failures and keeps processing the remaining saved accounts.
pub(crate) fn update_all(store: &Store, package: Option<&Path>) -> Result<()> {
    let state = store.read()?;
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    let mut skipped = 0;
    let mut failed = 0;
    for (alias, host) in &state.hosts {
        for user in &host.users {
            if !seen.insert((&host.hostname, host.port, user)) {
                continue;
            }
            let result = Target::new(store, &state, alias.clone(), user.clone(), true)
                .and_then(|target| Ok(read_pairing(store, &target)?.map(|_| target)));
            match result {
                Ok(Some(target)) => targets.push(target),
                Ok(None) => skipped += 1,
                Err(error) => {
                    failed += 1;
                    eprintln!("msh: {user}@{alias}: {}", error.to_string().escape_debug());
                }
            }
        }
    }
    let mut updated = Vec::new();
    if !targets.is_empty() {
        let binary = checked_remote_binary(package)?;
        for target in targets {
            match install_binary(store, &target, &binary, true) {
                Ok(_) => {
                    updated.push(format!("{}@{}", target.user, target.alias()));
                }
                Err(error) => {
                    failed += 1;
                    eprintln!(
                        "msh: {}@{}: {}",
                        target.user,
                        target.alias(),
                        error.to_string().escape_debug()
                    );
                }
            }
        }
    }
    let report = (|| {
        for account in &updated {
            crate::output::outln!("{account}: updated")?;
        }
        crate::output::outln!(
            "Updated {}, skipped {skipped} unpaired, failed {failed}.",
            updated.len()
        )
    })();
    if failed > 0 {
        return Err(format!("could not update msh-remote for {failed} account(s)").into());
    }
    report
}

/// Refuses to publish a stale local pairing after an acknowledged remote change.
fn verify_pairing(store: &Store, target: &Target, previous: Option<[u8; 32]>) -> Result<()> {
    target
        .ensure_current(&store.read_for_write()?)
        .map_err(|error| format!("remote helper changed but local target changed: {error}"))?;
    if read_pairing(store, target)? != previous {
        return Err(
            "remote helper changed but local pairing changed concurrently; check remote status"
                .into(),
        );
    }
    Ok(())
}

/// Transfers a helper and token over stdin, never through command arguments.
fn upload(target: &Target, binary: &[u8], secret: &[u8; 32]) -> Result<()> {
    let action = if target.temporary() {
        "temporary"
    } else {
        "install"
    };
    let client = wire::identity(secret);
    let mut command = target.command()?;
    if target.temporary() {
        ssh::option(&mut command, "ClearAllForwardings", "yes");
    }
    command.arg("-T").stdin(Stdio::piped());
    target.destination(&mut command);
    command.arg(format!(
        "{} {client} {VERSION} {}",
        lifecycle_command(action),
        binary.len()
    ));
    let (mut child, input, _) =
        process::Deadline::spawn(&mut command, Duration::from_secs(90), !target.batch)?;
    let mut input = input.ok_or("missing OpenSSH stdin")?;
    let secret = *secret;
    let binary = binary.to_vec();
    child.io(move || {
        input.write_all(&secret)?;
        input.write_all(&binary)
    })?;
    ssh::require_success(child.wait()?)
}

/// The temporary wrapper stays alive to remove only its own random directory
/// when the login shell exits. Persistent helpers run directly as before.
fn session_script(temporary: bool) -> String {
    if temporary {
        return r#"set -eu
dir=$HOME/.msh-session-$1
[ -d "$dir" ] && [ ! -L "$dir" ] || exit 1
trap 'rm -rf -- "$dir"' EXIT
"$dir/bin/msh-remote" run "$@""#
            .to_owned();
    }
    format!(
        r#"binary="$HOME/.msh-remote/bin/msh-remote"; [ -x "$binary" ] || exit {MISSING}; [ "$("$binary" --version)" = {VERSION} ] || exit {INCOMPATIBLE}; exec "$binary" run "$@""#
    )
}

/// Describes the helper maintenance for which an interactive session can ask.
#[derive(Clone, Copy)]
pub(crate) enum HelperSetup {
    Pair,
    Update,
    Temporary,
}

/// Opens a clipboard session and retries at most once after approved maintenance.
pub(crate) fn connect(
    store: &Store,
    target: &Target,
    trust: bool,
    package: Option<&Path>,
    offer_setup: impl Fn(HelperSetup) -> Result<bool>,
) -> Result<()> {
    if !io::IsTerminal::is_terminal(&io::stdin()) {
        return Err("msh connect requires an interactive terminal".into());
    }
    #[cfg(not(windows))]
    check_clipboard_backend(trust)?;
    let mut pairing = if target.temporary() {
        None
    } else {
        read_pairing(store, target)?
    };
    let mut installed = false;
    loop {
        let setup = if let Some(secret) = pairing {
            let client = wire::identity(&secret);
            let result = run_shell(target, secret, &client, trust);
            if target.temporary()
                && result
                    .as_ref()
                    .map_or(true, |status| matches!(status.code(), None | Some(255)))
                && cleanup_temporary(target, &client).is_err()
            {
                eprintln!(
                    "msh: could not confirm cleanup of ~/.msh-session-{client} on the temporary server"
                );
            }
            let status = result?;
            match status.code() {
                Some(MISSING | UNPAIRED) if !installed => HelperSetup::Pair,
                Some(INCOMPATIBLE) if !target.temporary() => HelperSetup::Update,
                _ => return ssh::require_success(status),
            }
        } else if target.temporary() {
            HelperSetup::Temporary
        } else {
            HelperSetup::Pair
        };
        if installed || !offer_setup(setup)? {
            if matches!(setup, HelperSetup::Update) {
                return Err(format!(
                    "msh-remote version mismatch; use msh host remote update {}@{}",
                    target.user,
                    target.alias()
                )
                .into());
            }
            return Err(format!(
                "msh-remote not paired. For ordinary SSH use msh connect {}@{} --ssh{}",
                target.user,
                target.alias(),
                if target.temporary() { " --force" } else { "" }
            )
            .into());
        }
        pairing = Some(install(store, target, package)?);
        installed = true;
    }
}

/// Holds the local bridge open until the interactive SSH command exits.
fn run_shell(
    target: &Target,
    secret: [u8; 32],
    client: &str,
    trust: bool,
) -> Result<std::process::ExitStatus> {
    let session = wire::hex(&wire::random::<16>()?);
    let bridge = Bridge::start(secret, session.clone(), trust)?;
    let mut command = target.command()?;
    #[cfg(windows)]
    let (endpoint, remote_argument) = {
        // Win32 OpenSSH cannot request remote stream-local forwarding.
        // Keep the bridge on server loopback; authenticated requests still share that port.
        let port = 49152 + u16::from_be_bytes(wire::random()?) % 16384;
        (format!("127.0.0.1:{port}"), format!(" {port}"))
    };
    #[cfg(not(windows))]
    // sshd binds this remote path before the helper can inspect the remote environment.
    let (endpoint, remote_argument) = (wire::socket_path(client, &session), "");
    command.args([
        "-tt",
        "-R",
        &format!("{endpoint}:127.0.0.1:{}", bridge.port),
    ]);
    ssh::option(&mut command, "ExitOnForwardFailure", "yes");
    ssh::option(&mut command, "ServerAliveInterval", "15");
    ssh::option(&mut command, "ServerAliveCountMax", "3");
    target.destination(&mut command);
    let script = session_script(target.temporary());
    command.arg(format!(
        "sh -c {} msh-remote {client} {session}{remote_argument}",
        quote(&script)
    ));
    let status = process::session_status(&mut command)?;
    drop(bridge);
    Ok(status)
}

/// Forwarding can fail before the remote EXIT trap starts. Retry cleanup only
/// with the pinned host key and unattended authentication, never another prompt.
fn cleanup_temporary(target: &Target, client: &str) -> Result<()> {
    if !wire::valid_id(client, 32) {
        return Err("invalid temporary client ID".into());
    }
    let mut command = target.command()?;
    ssh::option(&mut command, "BatchMode", "yes");
    ssh::option(&mut command, "ClearAllForwardings", "yes");
    command.arg("-T").stdin(Stdio::null());
    target.destination(&mut command);
    let script = r#"set -eu
dir=$HOME/.msh-session-$1
if [ -d "$dir" ] && [ ! -L "$dir" ]; then
    rm -f -- "$dir/bin/msh-remote" "$dir/bin/msh-copy" "$dir/bin/msh-paste" "$dir/clients/$1"
    rmdir -- "$dir/bin" "$dir/clients" "$dir"
fi"#;
    command.arg(format!("sh -c {} msh-cleanup {client}", quote(script)));
    let output = crate::process::capture(&mut command, Duration::from_secs(8), false)?;
    if output.timed_out {
        return Err("temporary helper cleanup timed out".into());
    }
    ssh::require_success(output.status)
}

struct Bridge {
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
    port: u16,
}

const MAX_REQUESTS: usize = 4;

impl Bridge {
    fn start(secret: [u8; 32], session: String, trusted: bool) -> Result<Self> {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let clipboard_lock = Arc::new(Mutex::new(()));
            let mut active: Vec<(TcpStream, thread::JoinHandle<()>)> = Vec::new();
            while !signal.load(Ordering::Acquire) {
                let mut index = 0;
                while index < active.len() {
                    if active[index].1.is_finished() {
                        let (_, worker) = active.swap_remove(index);
                        let _ = worker.join();
                    } else {
                        index += 1;
                    }
                }
                if active.len() == MAX_REQUESTS {
                    thread::sleep(Duration::from_millis(20));
                    continue;
                }
                match listener.accept() {
                    Ok((socket, _)) => {
                        let Ok(cancel) = socket.try_clone() else {
                            continue;
                        };
                        let session = session.clone();
                        let signal = Arc::clone(&signal);
                        let clipboard_lock = Arc::clone(&clipboard_lock);
                        let worker = thread::spawn(move || {
                            let _ =
                                serve(socket, &secret, &session, trusted, &signal, &clipboard_lock);
                        });
                        active.push((cancel, worker));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20))
                    }
                    Err(_) => break,
                }
            }
            for (socket, _) in &active {
                let _ = socket.shutdown(Shutdown::Both);
            }
            for (_, worker) in active {
                let _ = worker.join();
            }
        });
        Ok(Self {
            stop,
            worker: Some(worker),
            port,
        })
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Deadline<'a> {
    socket: &'a mut TcpStream,
    until: Instant,
    stop: &'a AtomicBool,
}

impl Read for Deadline<'_> {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.stop.load(Ordering::Acquire) {
                return Err(io::Error::other("clipboard session ended"));
            }
            let timeout = self
                .until
                .checked_duration_since(Instant::now())
                .filter(|time| !time.is_zero())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "clipboard request timed out")
                })?;
            self.socket
                .set_read_timeout(Some(timeout.min(Duration::from_millis(100))))?;
            match self.socket.read(data) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
    }
}

impl Write for Deadline<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.socket.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

fn read_request(
    mut stream: impl Read + Write,
    secret: &[u8; 32],
    session: &str,
    trusted: bool,
) -> Result<(bool, Vec<u8>)> {
    let paste = wire::authenticate_request(&mut stream, secret, session)?;
    let payload = wire::read_body(stream)?;
    if paste && !trusted {
        return Err("clipboard reading requires msh connect --trust".into());
    }
    if paste && !payload.is_empty() {
        return Err("paste request must not contain data".into());
    }
    Ok((paste, payload))
}

fn serve(
    mut stream: TcpStream,
    secret: &[u8; 32],
    session: &str,
    trusted: bool,
    stop: &AtomicBool,
    clipboard_lock: &Mutex<()>,
) -> Result<()> {
    // Winsock can inherit the listener's nonblocking mode on an accepted socket.
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let result = read_request(
        Deadline {
            socket: &mut stream,
            until: Instant::now() + Duration::from_secs(5),
            stop,
        },
        secret,
        session,
        trusted,
    )
    .and_then(|(paste, data)| {
        let _access = clipboard_lock.lock().map_err(|_| "clipboard lock failed")?;
        if stop.load(Ordering::Acquire) {
            return Err("clipboard session ended".into());
        }
        clipboard(paste, &data)
    });
    match result {
        Ok(bytes) => {
            stream.write_all(&[0])?;
            wire::write_body(stream, &bytes)?;
        }
        Err(error) => {
            stream.write_all(&[1])?;
            wire::write_body(stream, error.to_string().as_bytes())?;
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn check_clipboard_backend(trusted: bool) -> Result<()> {
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|display| !display.is_empty());
    if !wayland && !std::env::var_os("DISPLAY").is_some_and(|display| !display.is_empty()) {
        return Err("msh connect needs a Wayland or X11 desktop for the system clipboard".into());
    }
    let mut programs = vec![
        "timeout",
        "setsid",
        if wayland { "wl-copy" } else { "xclip" },
    ];
    if wayland && trusted {
        programs.push("wl-paste");
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for program in programs {
        if !std::env::split_paths(&path).any(|dir| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(dir.join(program))
                .is_ok_and(|info| info.is_file() && info.permissions().mode() & 0o111 != 0)
        }) {
            return Err(format!("missing clipboard utility '{program}'; install the clipboard backend before using msh connect").into());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn clipboard(paste: bool, data: &[u8]) -> Result<Vec<u8>> {
    let mut clipboard = arboard::Clipboard::new()?;
    if paste {
        let text = clipboard.get_text()?.into_bytes();
        if text.len() > MAX_TEXT {
            return Err("clipboard text exceeds 1 MiB".into());
        }
        return Ok(text);
    }
    clipboard.set_text(std::str::from_utf8(data)?)?;
    Ok(Vec::new())
}

#[cfg(not(windows))]
fn clipboard(paste: bool, data: &[u8]) -> Result<Vec<u8>> {
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|display| !display.is_empty());
    let mut command = if paste {
        let mut command = Command::new("timeout");
        command.args([
            "--foreground",
            "--kill-after=1s",
            "5s",
            if wayland { "wl-paste" } else { "xclip" },
        ]);
        command
    } else {
        // The system clipboard owner must survive the SSH terminal closing.
        let mut command = Command::new("setsid");
        command.args([
            "--fork",
            "--wait",
            "timeout",
            "--foreground",
            "--kill-after=1s",
            "5s",
            if wayland { "wl-copy" } else { "xclip" },
        ]);
        command
    };
    if wayland {
        if paste {
            command.args(["--no-newline", "--type", "text"]);
        } else {
            command.args(["--type", "text/plain;charset=utf-8"]);
        }
    } else {
        command.args([
            "-selection",
            "clipboard",
            "-target",
            "UTF8_STRING",
            if paste { "-out" } else { "-in" },
        ]);
    }
    if paste {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut result = Vec::new();
        child
            .stdout
            .take()
            .ok_or("missing clipboard stdout")?
            .take((MAX_TEXT + 1) as u64)
            .read_to_end(&mut result)?;
        if result.len() > MAX_TEXT {
            let _ = child.kill();
            let _ = child.wait();
            return Err("clipboard text exceeds 1 MiB".into());
        }
        if !child.wait()?.success() {
            return Err("could not read the system clipboard".into());
        }
        std::str::from_utf8(&result)?;
        return Ok(result);
    }
    std::str::from_utf8(data)?;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("missing clipboard stdin")?
        .write_all(data)?;
    if !child.wait()?.success() {
        return Err("could not write the system clipboard".into());
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_requests_can_wait_for_input_and_shutdown_interrupts_them() {
        let secret = [23; 32];
        let bridge = Bridge::start(secret, "session".to_owned(), false).unwrap();
        let connect = || {
            let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, bridge.port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
        };
        let mut active = Vec::new();
        for _ in 0..MAX_REQUESTS {
            let mut socket = connect();
            wire::challenge_bridge(&mut socket, &secret, "session").unwrap();
            active.push(socket);
        }
        let mut pending = connect();
        pending
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        pending.write_all(&[0; 16]).unwrap();
        assert!(pending.read_exact(&mut [0]).is_err());
        drop(active.pop());
        pending
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        pending.read_exact(&mut [0; 48]).unwrap();

        let closing = Instant::now();
        drop(bridge);
        assert!(closing.elapsed() < Duration::from_secs(2));
        for mut socket in active {
            assert!(!matches!(socket.read(&mut [0]), Ok(1..)));
        }
    }

    #[test]
    fn closing_one_session_does_not_grant_or_revoke_the_other_sessions_permissions() {
        let secret = [19; 32];
        let ordinary = Bridge::start(secret, "ordinary".to_owned(), false).unwrap();
        let trusted = Bridge::start(secret, "trusted".to_owned(), true).unwrap();
        let reject = |port: u16, nonce: &str| {
            let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let Ok(proof) = wire::challenge_bridge(&mut socket, &secret, nonce) else {
                return false;
            };
            wire::write_request(&mut socket, &proof, true, &[]).unwrap();
            let mut status = [0];
            socket.read_exact(&mut status).unwrap();
            assert_ne!(status[0], 0);
            assert!(!wire::read_body(socket).unwrap().is_empty());
            true
        };
        assert!(reject(ordinary.port, "ordinary"));
        assert!(!reject(ordinary.port, "trusted"));
        let closed = ordinary.port;
        drop(ordinary);
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, closed)).is_err());
        assert!(!reject(trusted.port, "ordinary"));
    }

    fn request(
        trusted: bool,
        send: impl FnOnce(&mut TcpStream, [u8; 32]),
    ) -> Option<(bool, Vec<u8>)> {
        let key = [42; 32];
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        for socket in [&client, &server] {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        let worker = thread::spawn(move || read_request(server, &key, "session", trusted).ok());
        let proof = wire::challenge_bridge(&mut client, &key, "session").unwrap();
        send(&mut client, proof);
        drop(client);
        worker.join().unwrap()
    }

    #[test]
    fn trusted_read_requires_valid_requester_proof_and_permissions() {
        let paste = |stream: &mut TcpStream, proof| {
            wire::write_request(stream, &proof, true, &[]).unwrap();
        };
        assert_eq!(request(true, paste), Some((true, Vec::new())));
        assert_eq!(request(false, paste), None);
        assert_eq!(request(true, |stream, _| paste(stream, [0; 32])), None);
        assert_eq!(
            request(true, |stream, _| stream.write_all(b"MS").unwrap()),
            None
        );
    }

    #[test]
    fn copy_preserves_unicode_and_enforces_size() {
        let text = "Русский текст\n".as_bytes();
        assert_eq!(
            request(false, |stream, proof| wire::write_request(
                stream, &proof, false, text
            )
            .unwrap()),
            Some((false, text.to_vec()))
        );
        assert!(wire::write_request(Vec::new(), &[0; 32], false, &vec![0; MAX_TEXT + 1]).is_err());
    }
}
