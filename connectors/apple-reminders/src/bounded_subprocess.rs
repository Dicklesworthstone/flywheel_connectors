//! Run osascript within the shorter of its subprocess timeout and invocation budget.
//! Output capture and child completion share that deadline.

use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

/// Maximum bytes retained per output stream.
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
pub const POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug)]
pub(crate) struct InvocationBudget {
    start: Instant,
    limit: Duration,
}

impl InvocationBudget {
    pub(crate) const fn new(start: Instant, limit_ms: u64) -> Self {
        Self {
            start,
            limit: Duration::from_millis(limit_ms),
        }
    }

    pub(crate) fn remaining(self) -> Duration {
        self.remaining_at(Instant::now())
    }

    fn remaining_at(self, now: Instant) -> Duration {
        self.limit
            .saturating_sub(now.saturating_duration_since(self.start))
    }
}

#[derive(Debug)]
pub struct BoundedOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Debug)]
pub enum SubprocessError {
    Spawn(String),
    Wait(String),
    Timeout { timeout_secs: u64 },
    InvocationExpired { dispatched: bool },
}

#[cfg(test)]
pub fn run_with_timeout(
    command: Command,
    timeout: Duration,
) -> Result<BoundedOutput, SubprocessError> {
    run_with_budget(command, timeout, None)
}

#[cfg(not(unix))]
pub(crate) fn run_with_budget(
    _command: Command,
    _timeout: Duration,
    request: Option<InvocationBudget>,
) -> Result<BoundedOutput, SubprocessError> {
    if request.is_some_and(|budget| budget.remaining().is_zero()) {
        return Err(SubprocessError::InvocationExpired { dispatched: false });
    }
    Err(SubprocessError::Spawn(
        "Apple automation requires macOS".into(),
    ))
}

#[cfg(unix)]
use std::io::{self, Read};
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::process::{Child, Stdio};

/// Nonblocking capture lets us close our descriptors immediately at expiry,
/// including when a descendant inherits the writer after its parent exits.
#[cfg(unix)]
struct Capture {
    stream: UnixStream,
    bytes: Vec<u8>,
    eof: bool,
}

#[cfg(unix)]
impl Capture {
    fn open() -> io::Result<(Self, Stdio)> {
        let (reader, writer) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        Ok((
            Self {
                stream: reader,
                bytes: Vec::new(),
                eof: false,
            },
            Stdio::from(OwnedFd::from(writer)),
        ))
    }

    /// Read one chunk per turn so a continuously writing stream cannot starve
    /// either the other stream or the deadline check. Discard excess bytes
    /// while draining so a verbose producer can still finish successfully.
    fn read_chunk(&mut self) -> io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        let mut chunk = [0; 16384];
        match self.stream.read(&mut chunk) {
            Ok(0) => {
                self.eof = true;
                Ok(false)
            }
            Ok(n) => {
                let keep = n.min(MAX_OUTPUT_BYTES - self.bytes.len());
                self.bytes.extend_from_slice(&chunk[..keep]);
                Ok(true)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(unix)]
fn stop_child(mut child: Child) {
    let _ = child.kill();
    // Reap a terminated child promptly. Never wait on the caller's thread
    // for the OS to finish delivering a signal.
    if !matches!(child.try_wait(), Ok(Some(_))) {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

#[cfg(unix)]
pub(crate) fn run_with_budget(
    mut command: Command,
    timeout: Duration,
    request: Option<InvocationBudget>,
) -> Result<BoundedOutput, SubprocessError> {
    let start = Instant::now();
    let limiting_request = request.filter(|budget| budget.remaining_at(start) <= timeout);
    let timer = limiting_request.unwrap_or(InvocationBudget {
        start,
        limit: timeout,
    });
    let check_time = |dispatched| {
        let remaining = timer.remaining();
        if !remaining.is_zero() {
            Ok(remaining)
        } else if limiting_request.is_some() {
            Err(SubprocessError::InvocationExpired { dispatched })
        } else {
            Err(SubprocessError::Timeout {
                timeout_secs: timeout.as_secs(),
            })
        }
    };

    check_time(false)?;
    let (mut stdout, child_stdout) =
        Capture::open().map_err(|e| SubprocessError::Spawn(e.to_string()))?;
    let (mut stderr, child_stderr) =
        Capture::open().map_err(|e| SubprocessError::Spawn(e.to_string()))?;
    command
        .stdin(Stdio::null())
        .stdout(child_stdout)
        .stderr(child_stderr);
    check_time(false)?;
    let mut child = command
        .spawn()
        .map_err(|e| SubprocessError::Spawn(e.to_string()))?;
    drop(command); // Close the parent's copies of the write descriptors.

    let mut status = None;
    let result = (|| {
        loop {
            check_time(true)?;
            let stdout_progress = stdout
                .read_chunk()
                .map_err(|e| SubprocessError::Wait(e.to_string()))?;
            let stderr_progress = stderr
                .read_chunk()
                .map_err(|e| SubprocessError::Wait(e.to_string()))?;
            if status.is_none() {
                status = child
                    .try_wait()
                    .map_err(|e| SubprocessError::Wait(e.to_string()))?;
            }
            let remaining = check_time(true)?;
            if let Some(status) = status
                && stdout.eof
                && stderr.eof
            {
                return Ok(BoundedOutput {
                    status,
                    stdout: stdout.bytes,
                    stderr: stderr.bytes,
                });
            }
            if !stdout_progress && !stderr_progress {
                // Poll sooner for a short budget to collect prompt receipts.
                let pause = (remaining / 4).clamp(Duration::from_millis(1), POLL_INTERVAL);
                std::thread::sleep(pause.min(remaining));
            }
        }
    })();
    if result.is_err() && status.is_none() {
        stop_child(child);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn sleep_command(secs: u64) -> Command {
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg(format!("{secs}"));
        cmd
    }

    /// Helper: command that exits 0 immediately with stdout output.
    fn echo_command(text: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(format!("echo {text}"));
        cmd
    }

    /// Helper: command that exits 1 with stderr output.
    fn fail_command(stderr_msg: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(format!("echo {stderr_msg} >&2; exit 1"));
        cmd
    }

    #[test]
    fn fast_command_completes_within_timeout() {
        let out = run_with_timeout(echo_command("hello"), Duration::from_secs(5))
            .expect("echo completes");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hello");
    }

    #[test]
    fn slow_command_kills_on_timeout_expiry() {
        // Sleep 30s but timeout in 1s — must return Timeout, not
        // hang waiting for the sleep to finish.
        let started = Instant::now();
        let err =
            run_with_timeout(sleep_command(30), Duration::from_secs(1)).expect_err("must time out");
        let elapsed = started.elapsed();
        assert!(matches!(err, SubprocessError::Timeout { timeout_secs: 1 }));
        // Elapsed must be close to the timeout (within 2s slop for
        // poll cadence + kill overhead) — the SIGKILL path must NOT
        // wait the full 30s.
        assert!(
            elapsed < Duration::from_secs(3),
            "kill-on-expiry took {elapsed:?}, must be near 1s"
        );
    }

    #[test]
    fn nonzero_exit_status_returns_status_with_stderr() {
        let out =
            run_with_timeout(fail_command("oops"), Duration::from_secs(5)).expect("command runs");
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("oops"));
    }

    #[test]
    fn missing_binary_returns_spawn_error() {
        let mut cmd = Command::new("/no/such/binary/xyzzy");
        cmd.arg("ignored");
        let err = run_with_timeout(cmd, Duration::from_secs(1)).expect_err("must fail spawn");
        assert!(matches!(err, SubprocessError::Spawn(_)));
    }

    #[test]
    fn stdout_is_truncated_at_cap() {
        let mut cmd = Command::new("/bin/dd");
        cmd.args(["if=/dev/zero", "bs=65536", "count=17"]);
        let out = run_with_timeout(cmd, Duration::from_secs(10)).expect("dd completes");
        assert!(out.status.success());
        assert_eq!(out.stdout.len(), MAX_OUTPUT_BYTES);
    }

    #[test]
    fn stderr_is_truncated_at_cap() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exec /bin/dd if=/dev/zero bs=65536 count=17 >&2"]);
        let out = run_with_timeout(cmd, Duration::from_secs(10)).expect("dd completes");
        assert!(out.status.success());
        assert_eq!(out.stderr.len(), MAX_OUTPUT_BYTES);
    }

    #[test]
    fn stdin_closed_command_does_not_hang_waiting_for_input() {
        // `cat` with no args reads stdin. If our runner doesn't close
        // stdin, this hangs until the timeout. With Stdio::null the
        // child sees immediate EOF and exits cleanly.
        let started = Instant::now();
        let out = run_with_timeout(Command::new("cat"), Duration::from_secs(5))
            .expect("cat with closed stdin exits");
        assert!(out.status.success());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cat hung waiting for stdin"
        );
    }

    #[test]
    fn timeout_zero_seconds_treated_as_immediate_deadline() {
        let result = run_with_timeout(echo_command("x"), Duration::from_secs(0));
        let accepted_zero_timeout_outcome = match result {
            Ok(out) => out.status.success(),
            Err(SubprocessError::Timeout { timeout_secs }) => timeout_secs == 0,
            Err(_) => false,
        };
        assert!(accepted_zero_timeout_outcome);
    }

    #[test]
    fn expired_invocation_never_starts_command() {
        let marker =
            std::env::temp_dir().join(format!("fcp-expired-invocation-{}", std::process::id()));
        let _ = std::fs::remove_file(&marker);
        let mut command = Command::new("/usr/bin/touch");
        command.arg(&marker);
        let start = Instant::now() - Duration::from_secs(1);
        let budget = InvocationBudget::new(start, 50);
        assert!(budget.remaining().is_zero());
        let err = run_with_budget(command, Duration::from_secs(10), Some(budget)).unwrap_err();
        assert!(matches!(
            err,
            SubprocessError::InvocationExpired { dispatched: false }
        ));
        assert!(!marker.exists());
    }

    #[test]
    fn deadline_after_dispatch_kills_the_child() {
        let budget = InvocationBudget::new(Instant::now(), 150);
        let err =
            run_with_budget(sleep_command(5), Duration::from_secs(10), Some(budget)).unwrap_err();
        assert!(matches!(
            err,
            SubprocessError::InvocationExpired { dispatched: true }
        ));
        assert!(budget.start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn configured_timeout_can_expire_first() {
        let budget = InvocationBudget::new(Instant::now(), u64::MAX);
        let err =
            run_with_budget(sleep_command(5), Duration::from_millis(60), Some(budget)).unwrap_err();
        assert!(matches!(err, SubprocessError::Timeout { .. }));
    }

    #[test]
    fn inherited_descriptors_cannot_keep_a_request_open() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 2 & printf early"]);
        let start = Instant::now();
        let err = run_with_budget(
            command,
            Duration::from_secs(10),
            Some(InvocationBudget::new(start, 150)),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            SubprocessError::InvocationExpired { dispatched: true }
        ));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn huge_deadlines_accept_a_complete_receipt() {
        let out = run_with_budget(
            echo_command("done"),
            Duration::MAX,
            Some(InvocationBudget::new(Instant::now(), u64::MAX)),
        )
        .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"done\n");
    }
}
