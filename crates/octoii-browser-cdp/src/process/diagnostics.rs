use std::{
    collections::VecDeque,
    fmt, io,
    os::unix::process::ExitStatusExt,
    process::{Child, ExitStatus},
    sync::{Arc, Mutex},
    time::Duration,
};

use octoii_browser_core::{BrowserError, Sanitizer};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::ChildStderr,
    sync::{Mutex as AsyncMutex, OnceCell},
    task::JoinHandle,
    time::{sleep, timeout},
};

use super::CLOSE_TIMEOUT;
use crate::egress::ProxyCredentials;

const TAIL_BYTES: usize = 4 * 1024;
const SUMMARY_BYTES: usize = 1024;

pub(crate) struct LaunchDiagnostics {
    child: Mutex<IsolatedChild>,
    credentials: Arc<ProxyCredentials>,
    stderr: Arc<Mutex<StderrTail>>,
    drain: AsyncMutex<JoinHandle<()>>,
    summary: OnceCell<String>,
}

impl LaunchDiagnostics {
    pub(super) fn start(mut child: Child, credentials: Arc<ProxyCredentials>) -> io::Result<Self> {
        let reader = child.stderr.take();
        let child = IsolatedChild { child, reaped: false };
        let reader = ChildStderr::from_std(reader.expect("Chromium stderr is piped"))?;
        let stderr = Arc::new(Mutex::new(StderrTail::default()));
        let drain = tokio::spawn(drain_stderr(reader, Arc::clone(&stderr)));
        Ok(Self {
            child: Mutex::new(child),
            credentials,
            stderr,
            drain: AsyncMutex::new(drain),
            summary: OnceCell::new(),
        })
    }

    pub(crate) async fn failure(&self, context: &str) -> BrowserError {
        let summary = self.summary.get_or_init(|| self.collect()).await;
        BrowserError::BackendUnavailable(format!("{context}{summary}"))
    }

    async fn collect(&self) -> String {
        let status = if let Ok(status) = timeout(CLOSE_TIMEOUT, self.wait_for_exit()).await {
            status.ok()
        } else {
            self.child.lock().expect("Chromium process").kill_group();
            timeout(CLOSE_TIMEOUT, self.wait_for_exit()).await.ok().and_then(Result::ok)
        };
        // Descendants may retain stderr after the group leader exits.
        let mut drain = self.drain.lock().await;
        if timeout(CLOSE_TIMEOUT, &mut *drain).await.is_err() {
            drain.abort();
        }
        let mut summary = match status {
            Some(status) if let Some(code) = status.code() => format!(" (exit code {code})"),
            Some(status) if let Some(signal) = status.signal() => format!(" (signal {signal})"),
            _ => String::new(),
        };
        let raw = self.stderr.lock().expect("Chromium stderr").complete_tail();
        let redacted = self.credentials.redact(&String::from_utf8_lossy(&raw));
        let stderr = Sanitizer::sanitize_text(redacted.trim(), SUMMARY_BYTES).0;
        if !stderr.is_empty() {
            summary.push_str(": ");
            summary.push_str(&stderr);
        }
        summary
    }

    pub(super) async fn wait_for_exit(&self) -> io::Result<ExitStatus> {
        loop {
            let status = self.child.lock().expect("Chromium process").try_wait()?;
            if let Some(status) = status {
                return Ok(status);
            }
            sleep(Duration::from_millis(25)).await;
        }
    }

    pub(super) fn stop(&self) {
        self.child.lock().expect("Chromium process").stop();
    }
}

impl fmt::Debug for LaunchDiagnostics {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("LaunchDiagnostics").finish_non_exhaustive()
    }
}

impl Drop for LaunchDiagnostics {
    fn drop(&mut self) {
        self.drain.get_mut().abort();
    }
}

struct IsolatedChild {
    child: Child,
    reaped: bool,
}

impl IsolatedChild {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        self.reaped = status.is_some();
        Ok(status)
    }

    fn kill_group(&self) {
        if !self.reaped
            && let Ok(pid) = i32::try_from(self.child.id())
        {
            // SAFETY: Chromium starts in a new session. Its unreaped leader retains the group ID.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
    }

    fn stop(&mut self) {
        if !self.reaped {
            self.kill_group();
            self.reaped = self.child.wait().is_ok();
        }
    }
}

impl Drop for IsolatedChild {
    fn drop(&mut self) {
        self.stop();
    }
}

struct StderrTail {
    bytes: VecDeque<u8>,
    starts_mid_line: bool,
}

impl Default for StderrTail {
    fn default() -> Self {
        Self {
            bytes: VecDeque::with_capacity(TAIL_BYTES),
            starts_mid_line: false,
        }
    }
}

impl StderrTail {
    fn append(&mut self, bytes: &[u8]) {
        let overflow = (self.bytes.len() + bytes.len()).saturating_sub(TAIL_BYTES);
        if overflow > 0 {
            self.starts_mid_line = self.bytes[overflow - 1] != b'\n';
            self.bytes.drain(..overflow);
        }
        self.bytes.extend(bytes);
    }

    fn complete_tail(&self) -> Vec<u8> {
        let start = if self.starts_mid_line {
            // A credential could span the ring boundary with its header name evicted.
            self.bytes
                .iter()
                .position(|&byte| byte == b'\n')
                .map_or(self.bytes.len(), |index| index + 1)
        } else {
            0
        };
        self.bytes.iter().skip(start).copied().collect()
    }
}

async fn drain_stderr(mut reader: impl AsyncRead + Unpin, stderr: Arc<Mutex<StderrTail>>) {
    let mut buffer = [0; TAIL_BYTES];
    while let Ok(length @ 1..) = reader.read(&mut buffer).await {
        stderr.lock().expect("Chromium stderr").append(&buffer[..length]);
    }
}
