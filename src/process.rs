//! Bounded OpenSSH subprocesses for configuration, file transfers and diagnostics.

use crate::Result;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Maximum bytes accepted from each diagnostic stream.
const LIMIT: usize = 4 * 1024 * 1024;

/// Owns the child until all protocol I/O completes or one absolute deadline expires.
pub(crate) struct Deadline {
    /// Kept unreaped during pipe operations so the process group ID cannot be reused.
    child: Child,
    /// Prevents signalling a recycled process group after status collection.
    reaped: bool,
    /// Shared by every operation, including the final exit status.
    end: Instant,
    /// Interactive SSH needs the foreground process group for password entry.
    #[cfg(unix)]
    grouped: bool,
    /// Closing the job terminates remaining proxy processes.
    #[cfg(windows)]
    _job: std::os::windows::io::OwnedHandle,
}

impl Deadline {
    /// Starts a bounded task and transfers ownership of any protocol pipes to the caller.
    pub(crate) fn spawn(
        command: &mut Command,
        limit: Duration,
        interactive: bool,
    ) -> Result<(
        Self,
        Option<std::process::ChildStdin>,
        Option<std::process::ChildStdout>,
    )> {
        let end = Instant::now() + limit;
        #[cfg(unix)]
        if !interactive {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        #[cfg(windows)]
        let (mut child, job) = {
            let _ = interactive;
            spawn_in_job(command)?
        };
        #[cfg(not(windows))]
        let mut child = command.spawn()?;
        let input = child.stdin.take();
        let output = child.stdout.take();
        Ok((
            Self {
                child,
                reaped: false,
                end,
                #[cfg(unix)]
                grouped: !interactive,
                #[cfg(windows)]
                _job: job,
            },
            input,
            output,
        ))
    }

    /// Moves blocking pipe I/O off the caller, including for foreground SSH where
    /// a surviving terminal helper may retain the descriptor after SSH exits.
    pub(crate) fn io<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let (send, recv) = mpsc::channel();
        thread::spawn(move || {
            let _ = send.send(work());
        });
        recv.recv_timeout(self.end.saturating_duration_since(Instant::now()))
            .map_err(|e| match e {
                mpsc::RecvTimeoutError::Timeout => timeout(),
                _ => io::Error::other("SSH I/O worker stopped"),
            })?
    }

    /// Collects status only after the pipes are finished.
    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        loop {
            if Instant::now() >= self.end {
                return Err(timeout());
            }
            if let Some(status) = self.poll()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Marks the numeric PID as unavailable immediately on successful collection.
    fn poll(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        self.reaped = status.is_some();
        Ok(status)
    }

    /// Signals the entire owned group before reaping even an already exited leader.
    fn stop(&mut self) -> io::Result<ExitStatus> {
        #[cfg(unix)]
        if self.grouped {
            // The unreaped child still owns its PID. Never signal after wait().
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGKILL);
            }
        }
        let _ = self.child.kill();
        self.reaped = true;
        self.child.wait()
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.stop();
        }
    }
}

/// Shared timeout error for pipe reads, writes and status collection.
fn timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "SSH subprocess timed out")
}

/// Waits for an interactive login without a deadline. The Windows job remains
/// owned until the session ends or the OS closes msh's handles on termination.
pub(crate) fn session_status(command: &mut Command) -> io::Result<ExitStatus> {
    #[cfg(windows)]
    {
        let (mut child, _job) = spawn_in_job(command)?;
        child.wait()
    }
    #[cfg(not(windows))]
    command.status()
}

/// Suspends the new process until its job is armed. Reap it if setup fails.
#[cfg(windows)]
fn spawn_in_job(command: &mut Command) -> io::Result<(Child, std::os::windows::io::OwnedHandle)> {
    use std::os::windows::process::CommandExt;
    command.creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);
    let mut child = command.spawn()?;
    let job = attach_job(&child).inspect_err(|_| {
        let _ = child.kill();
        let _ = child.wait();
    })?;
    Ok((child, job))
}

/// Assigns suspended SSH to a kill-on-close job before its first instruction.
/// Rust's Command exposes the process handle but closes the primary thread handle.
#[cfg(windows)]
fn attach_job(child: &Child) -> io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        System::{Diagnostics::ToolHelp::*, JobObjects::*, Threading::*},
    };
    // Each successful handle creation transfers ownership exactly once. The suspended
    // process cannot create descendants or exit normally during thread enumeration.
    unsafe {
        let raw = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(raw);
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            std::mem::size_of_val(&info) as u32,
        ) == 0
            || AssignProcessToJobObject(raw, child.as_raw_handle()) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let _snapshot = OwnedHandle::from_raw_handle(snapshot);
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        let mut ok = Thread32First(snapshot, &mut entry);
        while ok != 0 {
            if entry.th32OwnerProcessID == child.id() {
                let handle = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                if handle.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let _thread = OwnedHandle::from_raw_handle(handle);
                if ResumeThread(handle) == u32::MAX {
                    return Err(io::Error::last_os_error());
                }
                return Ok(job);
            }
            ok = Thread32Next(snapshot, &mut entry);
        }
        Err(io::Error::other("cannot resume SSH worker"))
    }
}

/// Captured diagnostic output, including partial evidence for timeouts.
pub(crate) struct Captured {
    /// Exit status, possibly from termination.
    pub(crate) status: ExitStatus,
    /// Bounded standard output.
    pub(crate) stdout: String,
    /// Bounded standard error.
    pub(crate) stderr: String,
    /// A timeout overrides any apparent protocol success.
    pub(crate) timed_out: bool,
}

/// Captures a command without a separate OpenSSH log.
pub(crate) fn capture(
    command: &mut Command,
    limit: Duration,
    interactive: bool,
) -> Result<Captured> {
    capture_logged(command, limit, interactive, None)
}

/// Drains both streams concurrently with bounded buffering. The optional -E log
/// stays separate from remote stderr. OpenSSH creates it after the subprocess starts.
pub(crate) fn capture_logged(
    command: &mut Command,
    limit: Duration,
    interactive: bool,
    log: Option<&Path>,
) -> Result<Captured> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if !interactive {
        command.stdin(Stdio::null());
    }
    let (mut child, _, stdout) = Deadline::spawn(command, limit, interactive)?;
    let pipes: [Box<dyn Read + Send>; 2] = [
        Box::new(stdout.unwrap()),
        Box::new(child.child.stderr.take().unwrap()),
    ];
    let (send, recv) = mpsc::sync_channel(4);
    for (index, mut pipe) in pipes.into_iter().enumerate() {
        let send = send.clone();
        thread::spawn(move || {
            loop {
                let mut chunk = vec![0; 16384];
                let message = match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        chunk.truncate(n);
                        Ok((index, chunk))
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => Err(error),
                };
                if send.send(message).is_err() {
                    break;
                }
            }
        });
    }
    drop(send);
    let mut streams = [Vec::new(), Vec::new()];
    let mut eof = false;
    let (status, timed_out) = loop {
        if let Some(path) = log {
            match path.metadata() {
                Ok(metadata) if metadata.len() > LIMIT as u64 => {
                    return Err("SSH log exceeds 4 MiB".into());
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        if Instant::now() >= child.end {
            break (child.stop()?, true);
        }
        if eof {
            if let Some(status) = child.poll()? {
                break (status, false);
            }
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        match recv.recv_timeout(Duration::from_millis(10)) {
            Ok(message) => {
                let (index, bytes) = message?;
                if streams[index].len() + bytes.len() > LIMIT {
                    return Err("SSH output exceeds 4 MiB".into());
                }
                streams[index].extend(bytes);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => eof = true,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    let [stdout, stderr] = streams.map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    Ok(Captured {
        status,
        stdout,
        stderr,
        timed_out,
    })
}

/// Reads the local OpenSSH log after exit without accepting an oversized trace.
/// A failed launcher can leave no log, in which case stderr still holds the error.
pub(crate) fn read_log(path: &Path) -> Result<String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        Err(error) => return Err(error.into()),
    };
    let mut trace = Vec::new();
    file.take(LIMIT as u64 + 1).read_to_end(&mut trace)?;
    if trace.len() > LIMIT {
        return Err("SSH log exceeds 4 MiB".into());
    }
    Ok(String::from_utf8_lossy(&trace).into_owned())
}

/// Asks Linux to terminate OpenSSH if msh's spawning thread dies, including
/// when an interactive shell remains alive and does not send a terminal hangup.
#[cfg(target_os = "linux")]
pub(crate) fn follow_parent(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    let parent = std::process::id() as libc::pid_t;
    // The pre-exec closure only calls libc and constructs OS errors. The PID
    // check covers a parent that exited before the kernel signal was armed.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}

/// Exercises the deadline even when a child produces no output and never exits.
#[cfg(all(test, unix))]
#[test]
fn capture_stops_a_stalled_child() {
    let result = capture(
        Command::new("sleep").arg("30"),
        Duration::from_millis(100),
        false,
    )
    .unwrap();
    assert!(result.timed_out);
    assert!(!result.status.success());
}

/// A proxy may keep both pipes open after the SSH leader has already exited.
#[cfg(all(test, unix))]
#[test]
fn inherited_pipes_do_not_extend_deadline() {
    let start = Instant::now();
    let result = capture(
        Command::new("sh").args(["-c", "printf ready; sleep 10 & exit 0"]),
        Duration::from_millis(250),
        false,
    )
    .unwrap();
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(result.timed_out);
    assert_eq!(result.stdout, "ready");
}

/// Reject runaway producers before waiting for their exit or filling a temp file.
#[cfg(all(test, unix))]
#[test]
fn oversized_stream_is_rejected() {
    let result = capture(&mut Command::new("yes"), Duration::from_secs(5), false);
    assert!(result.err().unwrap().to_string().contains("4 MiB"));
}
