use std::{
    env,
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use octoii_browser_core::BrowserError;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

const PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
const CHROMIUM_APPS: &[(&str, &str)] = &[
    ("Google Chrome", "Google Chrome"),
    ("Chromium", "Chromium"),
    ("Brave Browser", "Brave Browser"),
    ("Microsoft Edge", "Microsoft Edge"),
];

#[must_use]
pub fn discover_chromium() -> Option<PathBuf> {
    if let Some(candidate) = env::var_os("OCTOII_BROWSER_CHROME_BIN") {
        let candidate = PathBuf::from(candidate);
        return executable(&candidate).then_some(candidate);
    }
    let mac_apps = CHROMIUM_APPS.iter().flat_map(|(app, binary)| {
        let relative = PathBuf::from(format!("Applications/{app}.app/Contents/MacOS/{binary}"));
        [
            Some(Path::new("/").join(&relative)),
            env::home_dir().map(|home| home.join(relative)),
        ]
        .into_iter()
        .flatten()
    });
    let path = env::var_os("PATH").unwrap_or_default();
    let path_entries = env::split_paths(&path)
        .flat_map(|folder| ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable"].map(|name| folder.join(name)));
    mac_apps.chain(path_entries).find(|path| executable(path))
}

fn executable(path: &Path) -> bool {
    path.is_absolute() && fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.mode() & 0o111 != 0)
}

pub(crate) fn now_ms() -> u64 {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
}

#[derive(Debug, Serialize, Deserialize)]
struct LeaseRecord {
    pid: u32,
    started_at_ms: u64,
}

#[derive(Debug)]
struct ProfileLease {
    directory: TempDir,
    record: File,
}

impl ProfileLease {
    fn create(root: &Path) -> io::Result<Self> {
        match DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        if !private_directory(root) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "untrusted profile root"));
        }
        Self::prune(root)?;
        let directory = tempfile::Builder::new()
            .prefix("profile-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(root)?;
        let record = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.path().join("lease.json"))?;
        let lease = Self { directory, record };
        lease.record_pid(std::process::id())?;
        Ok(lease)
    }

    fn record_pid(&self, pid: u32) -> io::Result<()> {
        use std::io::{Seek, Write};

        let mut record = &self.record;
        record.rewind()?;
        serde_json::to_writer(
            &mut record,
            &LeaseRecord {
                pid,
                started_at_ms: now_ms(),
            },
        )?;
        let len = record.stream_position()?;
        record.set_len(len)?;
        record.flush()
    }

    fn prune(root: &Path) -> io::Result<()> {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            if !entry.file_name().to_string_lossy().starts_with("profile-") || !private_directory(&path) {
                continue;
            }
            let Ok(lease) = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path.join("lease.json"))
            else {
                continue;
            };
            if !lease.metadata().is_ok_and(|meta| meta.is_file() && meta.len() <= 256) {
                continue;
            }
            let Ok(record) = serde_json::from_reader::<_, LeaseRecord>(lease) else {
                continue;
            };
            if now_ms().saturating_sub(record.started_at_ms) < 30_000 {
                continue;
            }
            let Ok(pid) = i32::try_from(record.pid) else { continue };
            if pid <= 1 {
                continue;
            }
            // SAFETY: Signal zero only probes whether the process exists.
            let missing = unsafe { libc::kill(pid, 0) } == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            if missing {
                match fs::remove_dir_all(path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }
}

fn private_directory(path: &Path) -> bool {
    // SAFETY: geteuid has no arguments and no side effects.
    let uid = unsafe { libc::geteuid() };
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() && meta.uid() == uid && meta.mode().trailing_zeros() >= 6)
}

#[derive(Debug)]
pub(crate) struct ChromiumProcess {
    child: Child,
    profile: ProfileLease,
}

impl ChromiumProcess {
    pub(crate) fn launch(binary: &Path) -> Result<(Self, tokio::fs::File, tokio::fs::File), BrowserError> {
        // SAFETY: geteuid has no arguments and no side effects.
        let uid = unsafe { libc::geteuid() };
        let profile_root = env::temp_dir().join(format!("octoii-browser-profiles-{uid}"));
        Self::spawn(binary, &profile_root)
            .map_err(|error| BrowserError::BackendUnavailable(format!("could not start isolated Chromium ({})", error.kind())))
    }

    fn spawn(binary: &Path, root: &Path) -> io::Result<(Self, tokio::fs::File, tokio::fs::File)> {
        let profile = ProfileLease::create(root)?;
        let dir = profile.directory.path();
        let (browser_read, host_write) = io::pipe()?;
        let (host_read, browser_write) = io::pipe()?;
        let read = duplicate(&browser_read)?;
        let write = duplicate(&browser_write)?;
        let mut user_dir = OsString::from("--user-data-dir=");
        user_dir.push(dir);
        let mut command = Command::new(binary);
        command
            .env_clear()
            .env("PATH", PATH)
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("LANG", "en_US.UTF-8")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .arg(user_dir)
            .args([
                "--headless=new",
                "--remote-debugging-pipe",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-sync",
                "--disable-extensions",
                "--disable-component-update",
                "--metrics-recording-only",
                "--disable-breakpad",
                "--password-store=basic",
                "--use-mock-keychain",
                "--mute-audio",
                "--no-service-autorun",
                "--disable-domain-reliability",
                // Requests allowed by the policy are fulfilled over CDP. Force unhandled
                // requests through an unresolvable proxy, including implicit loopback bypasses.
                "--proxy-server=http://octoii-egress.invalid:80",
                "--proxy-bypass-list=<-loopback>",
                "--host-resolver-rules=MAP * ~NOTFOUND",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--disable-quic",
                "about:blank",
            ]);
        // SAFETY: Only async-signal-safe operations run after fork. Sources are distinct
        // CLOEXEC descriptors above 4, so dup2 cannot overwrite either source.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() == -1 || libc::dup2(read.as_raw_fd(), 3) == -1 || libc::dup2(write.as_raw_fd(), 4) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        let process = Self { child, profile };
        process.profile.record_pid(process.child.id())?;
        Ok((
            process,
            tokio::fs::File::from_std(File::from(OwnedFd::from(host_read))),
            tokio::fs::File::from_std(File::from(OwnedFd::from(host_write))),
        ))
    }
}

impl Drop for ChromiumProcess {
    fn drop(&mut self) {
        // The group leader has not been reaped, so its ID still belongs to this child.
        if let Ok(pid) = i32::try_from(self.child.id()) {
            // SAFETY: setsid created a private process group with this ID.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        let _ = self.child.wait();
    }
}

fn duplicate(descriptor: &impl AsRawFd) -> io::Result<OwnedFd> {
    // SAFETY: The descriptor is live and a successful fcntl transfers ownership of a new fd.
    let fd = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 5) };
    if fd == -1 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: The successful fcntl returned a new descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_millis(350);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_lease_prunes_only_dead_private_profiles() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("profiles");
        let active = ProfileLease::create(&root).unwrap();
        let active_path = active.directory.path().to_path_buf();
        let stale = tempfile::Builder::new().prefix("profile-").tempdir_in(&root).unwrap();
        fs::set_permissions(stale.path(), fs::Permissions::from_mode(0o700)).unwrap();
        serde_json::to_writer(
            File::create(stale.path().join("lease.json")).unwrap(),
            &LeaseRecord {
                pid: 2_100_000_000,
                started_at_ms: 1,
            },
        )
        .unwrap();
        ProfileLease::prune(&root).unwrap();
        assert!(!stale.path().exists());
        assert!(active_path.is_dir());
        drop(active);
        assert!(!active_path.exists());
    }
}
