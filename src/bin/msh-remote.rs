#[cfg(unix)]
mod linux {
    use msh::clipboard_protocol::{self as wire, INCOMPATIBLE, MAX_TEXT, UNPAIRED, VERSION};
    use std::env;
    use std::ffi::OsString;
    use std::fs;
    use std::io::{self, IsTerminal, Read, Write};
    use std::net::{Ipv4Addr, TcpStream};
    use std::num::NonZeroU16;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitCode};
    use std::time::Duration;

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    /// Select the isolated helper root by executable location so the login
    /// shell keeps its real HOME, even if its startup files reset PATH.
    fn home(client: &str) -> Result<PathBuf> {
        let home = PathBuf::from(env::var_os("HOME").ok_or("HOME is unset")?);
        let temporary = home.join(format!(".msh-session-{client}"));
        if let Ok(exe) = env::current_exe()
            && let Some(root) = exe.parent().and_then(Path::parent)
            && root.file_name() == temporary.file_name()
        {
            return Ok(root.to_path_buf());
        }
        Ok(home.join(".msh-remote"))
    }

    fn print_motd(home: &Path, files: &[&Path], mut output: impl Write) {
        if home.join(".hushlogin").try_exists().unwrap_or(true) {
            return;
        }
        let mut seen = Vec::new();
        for path in files {
            let Ok(info) = path.metadata() else { continue };
            let id = (info.dev(), info.ino());
            if !info.is_file() || seen.contains(&id) {
                continue;
            }
            if let Ok(file) = fs::File::open(path) {
                seen.push(id);
                let _ = io::copy(&mut file.take(65536), &mut output);
            }
        }
        let _ = output.flush();
    }

    #[test]
    fn motd_respects_hushlogin_and_skips_duplicate_or_missing_files() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        fs::write(root.join("dynamic"), "updates\n").unwrap();
        fs::write(root.join("static"), "welcome\n").unwrap();
        std::os::unix::fs::symlink("dynamic", root.join("alias")).unwrap();
        let paths: [&Path; 4] = [
            &root.join("missing"),
            &root.join("dynamic"),
            &root.join("alias"),
            &root.join("static"),
        ];
        let mut bytes = Vec::new();
        print_motd(root, &paths, &mut bytes);
        assert_eq!(bytes, b"updates\nwelcome\n");
        fs::write(root.join(".hushlogin"), "").unwrap();
        bytes.clear();
        print_motd(root, &paths, &mut bytes);
        assert!(bytes.is_empty());
    }

    fn directory_is_private(path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|info| info.is_dir() && info.mode() & 0o077 == 0)
    }

    fn client_secret(client: &str) -> Result<[u8; 32]> {
        let home = home(client)?;
        let directory = home.join("clients");
        if !directory_is_private(&home) || !directory_is_private(&directory) {
            return Err("invalid permissions on msh-remote directories".into());
        }
        let path = directory.join(client);
        let info = fs::symlink_metadata(&path)?;
        if !info.is_file() || info.mode() & 0o077 != 0 || info.len() != 32 {
            return Err("invalid msh-remote pairing".into());
        }
        let secret: [u8; 32] = fs::read(path)?
            .try_into()
            .map_err(|_| "invalid pairing length")?;
        if wire::identity(&secret) != client {
            return Err("invalid msh-remote pairing".into());
        }
        Ok(secret)
    }

    fn private_socket(path: &Path, owner: u32) -> bool {
        fs::symlink_metadata(path).is_ok_and(|info| {
            info.file_type().is_socket() && info.mode() & 0o077 == 0 && info.uid() == owner
        })
    }

    fn remove_stale(client: &str, session: &str, owner: u32) {
        let path = wire::socket_path(client, session);
        let prefix = format!("msh-{client}-");
        let Ok(entries) = fs::read_dir("/tmp") else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(id) = name
                .strip_prefix(&prefix)
                .and_then(|name| name.strip_suffix(".sock"))
            else {
                continue;
            };
            let old = entry.path();
            if old == Path::new(&path) || !wire::valid_id(id, 32) || !private_socket(&old, owner) {
                continue;
            }
            if UnixStream::connect(&old)
                .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
            {
                let _ = fs::remove_file(old);
            }
        }
    }

    fn spawn_shell(client: &str, session: &str, port: Option<NonZeroU16>) -> Result<ExitCode> {
        if !wire::valid_id(client, 32) || !wire::valid_id(session, 32) {
            return Err("invalid msh session identifiers".into());
        }
        if client_secret(client).is_err() {
            return Ok(ExitCode::from(UNPAIRED as u8));
        }
        let home = home(client)?;
        let socket = wire::socket_path(client, session);
        let owner = fs::metadata(&home)?.uid();
        if port.is_none() {
            if !private_socket(Path::new(&socket), owner) {
                return Err("OpenSSH did not provide a private clipboard socket".into());
            }
            remove_stale(client, session, owner);
        }
        let bin = home.join("bin");
        let current_path = env::var_os("PATH").unwrap_or_default();
        let path =
            env::join_paths(std::iter::once(bin.clone()).chain(env::split_paths(&current_path)))?;
        let shell = env::var_os("SHELL").unwrap_or_else(|| "/bin/sh".into());
        let shell_name = Path::new(&shell)
            .file_name()
            .ok_or("invalid login shell path")?;
        // As with an SSH shell request, the PTY makes the shell interactive.
        let mut login_name = OsString::from("-");
        login_name.push(shell_name);
        let mut command = Command::new(&shell);
        command
            .arg0(login_name)
            .env("MSH_REMOTE_CLIENT", client)
            .env("MSH_REMOTE_SESSION", session)
            .env_remove("MSH_REMOTE_PORT")
            .envs(port.map(|port| ("MSH_REMOTE_PORT", port.to_string())))
            .env("MSH_REMOTE_BIN", &bin)
            .env("PATH", path);
        match shell_name.to_str() {
            Some("bash") => {
                // Login profiles can replace PATH. Import session functions that still find the helpers.
                command
                    .env(
                        "BASH_FUNC_msh-copy%%",
                        "() { command \"$MSH_REMOTE_BIN/msh-copy\" \"$@\"; }",
                    )
                    .env(
                        "BASH_FUNC_msh-paste%%",
                        "() { command \"$MSH_REMOTE_BIN/msh-paste\" \"$@\"; }",
                    );
            }
            Some("fish") => {
                command.args(["--init-command", "contains -- \"$MSH_REMOTE_BIN\" $PATH; or set -gx PATH \"$MSH_REMOTE_BIN\" $PATH"]);
            }
            _ => {}
        }
        if io::stdin().is_terminal() && io::stdout().is_terminal() {
            print_motd(
                home.parent().ok_or("missing home directory")?,
                &[Path::new("/run/motd.dynamic"), Path::new("/etc/motd")],
                io::stdout().lock(),
            );
        }
        let status = command.status();
        if port.is_none() && private_socket(Path::new(&socket), owner) {
            let _ = fs::remove_file(socket);
        }
        let status = status?;
        let code = status.code().unwrap_or(1);
        let code = if matches!(code, wire::MISSING | INCOMPATIBLE | UNPAIRED) {
            1
        } else {
            u8::try_from(code).unwrap_or(1)
        };
        Ok(ExitCode::from(code))
    }

    fn exchange(paste: bool) -> Result<ExitCode> {
        let client = env::var("MSH_REMOTE_CLIENT")
            .map_err(|_| "clipboard command requires an msh session")?;
        let session = env::var("MSH_REMOTE_SESSION")
            .map_err(|_| "clipboard command requires an msh session")?;
        if !wire::valid_id(&client, 32) || !wire::valid_id(&session, 32) {
            return Err("invalid msh session".into());
        }
        let secret = client_secret(&client)?;
        let mut bytes = Vec::new();
        if !paste {
            io::stdin()
                .take((MAX_TEXT + 1) as u64)
                .read_to_end(&mut bytes)?;
        }
        let read_timeout = Some(Duration::from_secs(8));
        let write_timeout = Some(Duration::from_secs(5));
        if let Some(port) = env::var_os("MSH_REMOTE_PORT") {
            let port = port
                .to_str()
                .ok_or("invalid clipboard port")?
                .parse::<NonZeroU16>()?;
            let stream = TcpStream::connect_timeout(
                &(Ipv4Addr::LOCALHOST, port.get()).into(),
                Duration::from_secs(5),
            )?;
            stream.set_read_timeout(read_timeout)?;
            stream.set_write_timeout(write_timeout)?;
            return send_request(stream, &secret, &session, paste, &bytes);
        }
        let path = wire::socket_path(&client, &session);
        let owner = fs::metadata(home(&client)?)?.uid();
        if !private_socket(Path::new(&path), owner) {
            return Err("msh clipboard session is no longer available".into());
        }
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(read_timeout)?;
        stream.set_write_timeout(write_timeout)?;
        send_request(stream, &secret, &session, paste, &bytes)
    }

    /// Exchanges a clipboard request and writes paste data to the local pipe.
    fn send_request(
        mut stream: impl Read + Write,
        secret: &[u8; 32],
        session: &str,
        paste: bool,
        bytes: &[u8],
    ) -> Result<ExitCode> {
        let proof = wire::challenge_bridge(&mut stream, secret, session)?;
        wire::write_request(&mut stream, &proof, paste, bytes)?;
        let mut status = [0];
        stream.read_exact(&mut status)?;
        let response = wire::read_body(stream)?;
        if status[0] != 0 {
            return Err(String::from_utf8_lossy(&response).into_owned().into());
        }
        if paste {
            write_stdout(&response)?;
        }
        Ok(ExitCode::SUCCESS)
    }

    /// Writes command output and treats a closed reading pipe as completion.
    fn write_stdout(bytes: &[u8]) -> io::Result<()> {
        match io::stdout().lock().write_all(bytes) {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            result => result,
        }
    }

    pub fn run() -> ExitCode {
        let result = {
            let mut args = env::args_os();
            let command = args.next().unwrap_or_default();
            match Path::new(&command)
                .file_name()
                .and_then(|name| name.to_str())
            {
                Some("msh-copy") => exchange(false),
                Some("msh-paste") => exchange(true),
                _ => match args.collect::<Vec<_>>().as_slice() {
                    [version] if version == "--version" => {
                        write_stdout(format!("{VERSION}\n").as_bytes())
                            .map(|()| ExitCode::SUCCESS)
                            .map_err(Into::into)
                    }
                    [run, client, session, port @ ..] if run == "run" => (|| {
                        let client = client.to_str().ok_or("invalid client identifier")?;
                        let session = session.to_str().ok_or("invalid session identifier")?;
                        let port = match port {
                            [] => None,
                            [port] => Some(port.to_str().ok_or("invalid clipboard port")?.parse()?),
                            _ => return Err("invalid msh session arguments".into()),
                        };
                        spawn_shell(client, session, port)
                    })(),
                    _ => Ok(ExitCode::from(INCOMPATIBLE as u8)),
                },
            }
        };
        match result {
            Ok(code) => code,
            Err(error) => {
                eprintln!("msh-remote: {error}");
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    linux::run()
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("msh-remote requires a Linux server");
    std::process::ExitCode::FAILURE
}
