use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Mutex,
};

use octoii_browser_core::{AuditEvent, AuditSink, BrowserError};

use crate::socket::euid;

const MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct JsonlAuditSink {
    path: PathBuf,
    coordination: Mutex<File>,
    max_bytes: u64,
}

impl JsonlAuditSink {
    /// # Errors
    /// Returns an error if the log or rotation lock is outside an eligible private location.
    pub fn open(path: PathBuf) -> Result<Self, BrowserError> {
        Self::create(path, MAX_LOG_BYTES).map_err(|error| BrowserError::Io(format!("could not initialize audit log ({})", error.kind())))
    }

    fn create(path: PathBuf, max_bytes: u64) -> io::Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir() || metadata.uid() != euid() || metadata.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let lock = open_private(&suffixed(&path, ".lock"))?;
        let sink = Self {
            path,
            coordination: Mutex::new(lock),
            max_bytes,
        };
        sink.with_lock(|| {
            let _ = open_private(&sink.path)?;
            sink.check_archives()
        })?;
        Ok(sink)
    }

    fn with_lock<T>(&self, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let lock = self.coordination.lock().map_err(|_| io::ErrorKind::Other)?;
        let fd = lock.as_raw_fd();
        // SAFETY: The descriptor is held through the lock acquisition and release.
        if unsafe { libc::flock(fd, libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let result = operation();
        // SAFETY: The local mutex still owns the same live descriptor.
        unsafe { libc::flock(fd, libc::LOCK_UN) };
        result
    }

    fn check_archives(&self) -> io::Result<()> {
        for suffix in [".1", ".2"] {
            let path = suffixed(&self.path, suffix);
            match fs::symlink_metadata(path) {
                Ok(metadata) => validate_file(&metadata)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn append(&self, event: &AuditEvent) -> io::Result<()> {
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        let size = u64::try_from(line.len()).map_err(|_| io::ErrorKind::InvalidData)?;
        if size > self.max_bytes {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.with_lock(|| {
            let mut file = open_private(&self.path)?;
            if file.metadata()?.len().saturating_add(size) > self.max_bytes {
                self.check_archives()?;
                let older = suffixed(&self.path, ".2");
                let recent = suffixed(&self.path, ".1");
                match fs::rename(&recent, older) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
                fs::rename(&self.path, recent)?;
                file = open_private(&self.path)?;
            }
            file.write_all(&line)?;
            file.flush()
        })
    }
}

impl AuditSink for JsonlAuditSink {
    fn record(&self, event: AuditEvent) {
        if self.append(&event).is_err() {
            eprintln!("octoii-browser: audit log write failed");
        }
    }
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(suffix);
    name.into()
}

fn open_private(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    validate_file(&file.metadata()?)?;
    Ok(file)
}

fn validate_file(meta: &fs::Metadata) -> io::Result<()> {
    if meta.is_file() && meta.uid() == euid() && meta.mode() & 0o777 == 0o600 && meta.nlink() == 1 {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use octoii_browser_core::{AuditActionKind, AuditOrigin, AuditOutcome, BrowserLocation};

    #[test]
    fn rotates_two_private_archives_and_keeps_effect_and_handoff_ids() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        let event = AuditEvent {
            timestamp_ms: 1,
            location: BrowserLocation::Host,
            owner_session: Some("job".into()),
            handle_id: Some("tab".into()),
            idempotency_key: Some("effect:1".into()),
            handoff_id: Some("handoff:1".into()),
            origin: AuditOrigin::from_url("https://secret-canary@example.com/path?token=secret-canary"),
            action_kind: AuditActionKind::HandoffBegin,
            outcome: AuditOutcome::Ok,
            approval_source: None,
            artifact_blake3: None,
        };
        let limit = u64::try_from(serde_json::to_vec(&event).unwrap().len()).unwrap() + 1;
        let sink = JsonlAuditSink::create(path.clone(), limit).unwrap();
        for timestamp_ms in 1..=5 {
            sink.append(&AuditEvent {
                timestamp_ms,
                ..event.clone()
            })
            .unwrap();
        }
        for (file, timestamp) in [(path.clone(), 5), (suffixed(&path, ".1"), 4), (suffixed(&path, ".2"), 3)] {
            let bytes = fs::read_to_string(&file).unwrap();
            assert!(!bytes.contains("secret-canary"));
            assert_eq!(fs::metadata(file).unwrap().mode() & 0o777, 0o600);
            let recorded: AuditEvent = serde_json::from_str(&bytes).unwrap();
            assert_eq!(recorded.timestamp_ms, timestamp);
            assert_eq!(recorded.idempotency_key, event.idempotency_key);
            assert_eq!(recorded.handoff_id, event.handoff_id);
        }
        assert!(!suffixed(&path, ".3").exists());
    }
}
