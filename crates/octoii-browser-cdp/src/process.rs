use std::{
    env,
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    net::SocketAddr,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use octoii_browser_core::{BrowserError, ProfileMode};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::{HostOptions, egress::EgressProxy};

mod diagnostics;
pub(crate) use diagnostics::LaunchDiagnostics;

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
    let path = env::var_os("PATH").unwrap_or_default();
    let path_chromium = || {
        env::split_paths(&path)
            .flat_map(|folder| ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable"].map(|name| folder.join(name)))
            .find(|path| executable(path))
    };
    let mac_app = |root: &Path| {
        CHROMIUM_APPS
            .iter()
            .map(|(app, binary)| root.join(format!("Applications/{app}.app/Contents/MacOS/{binary}")))
            .find(|path| executable(path))
    };
    if cfg!(target_os = "macos") {
        mac_app(Path::new("/"))
            .or_else(path_chromium)
            .or_else(|| mac_app(&env::home_dir()?))
    } else {
        path_chromium()
    }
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
    directory: ProfileDirectory,
    record: File,
}

#[derive(Debug)]
enum ProfileDirectory {
    Temporary(TempDir),
    Persistent(PathBuf),
}

impl ProfileDirectory {
    fn path(&self) -> &Path {
        match self {
            Self::Temporary(directory) => directory.path(),
            Self::Persistent(path) => path,
        }
    }
}

impl ProfileLease {
    fn create(root: &Path, mode: &ProfileMode) -> io::Result<Self> {
        ensure_private_directory(root)?;
        let directory = match mode {
            ProfileMode::Ephemeral => {
                Self::prune(root)?;
                ProfileDirectory::Temporary(
                    tempfile::Builder::new()
                        .prefix("profile-")
                        .permissions(fs::Permissions::from_mode(0o700))
                        .tempdir_in(root)?,
                )
            }
            ProfileMode::Named(name) => {
                let path = root.join(name);
                ensure_private_directory(&path)?;
                ProfileDirectory::Persistent(path)
            }
        };
        let record = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(directory.path().join("lease.json"))?;
        let meta = record.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o777 != 0o600 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "untrusted lease record"));
        }
        // SAFETY: The lock applies to a live owned descriptor held through process teardown.
        if unsafe { libc::flock(record.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "Chromium profile already in use"));
        }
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
            // SAFETY: The nonblocking lock applies to the open lease file.
            if unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                continue;
            }
            let Ok(record) = serde_json::from_reader::<_, LeaseRecord>(&lease) else {
                continue;
            };
            if now_ms().saturating_sub(record.started_at_ms) < 30_000 {
                continue;
            }
            if !process_exists(record.pid) {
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

impl Drop for ProfileLease {
    fn drop(&mut self) {
        if matches!(self.directory, ProfileDirectory::Persistent(_)) {
            // SAFETY: Unlock the live lease descriptor explicitly so a concurrent fork
            // cannot keep the Named profile locked until its close-on-exec runs.
            unsafe { libc::flock(self.record.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

fn process_exists(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else { return true };
    if pid <= 1 {
        return true;
    }
    // SAFETY: Signal zero probes process identity without delivering a signal.
    (unsafe { libc::kill(pid, 0) }) == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

pub(crate) fn ensure_private_directory(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).recursive(true).create(path)?;
    if private_directory(path) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted Chromium storage directory",
        ))
    }
}

pub(crate) fn data_directory() -> PathBuf {
    let home = || env::home_dir().unwrap_or_else(env::temp_dir);
    if cfg!(target_os = "macos") {
        home().join("Library/Application Support/octoii-browser")
    } else {
        env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home().join(".local/share"))
            .join("octoii-browser")
    }
}

fn private_directory(path: &Path) -> bool {
    // SAFETY: geteuid has no arguments and no side effects.
    let uid = unsafe { libc::geteuid() };
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() && meta.uid() == uid && meta.mode().trailing_zeros() >= 6)
}

#[derive(Debug)]
pub(crate) struct ChromiumProcess {
    diagnostics: Arc<LaunchDiagnostics>,
    profile: ProfileLease,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ChromiumSandbox {
    /// Use Chromium's own multiprocess sandbox.
    #[default]
    Internal,
    /// Disable Chromium's sandbox when the caller provides an external operating system sandbox.
    External,
}

impl ChromiumProcess {
    pub(crate) fn launch(
        binary: &Path,
        options: &HostOptions,
        proxy: &EgressProxy,
    ) -> Result<(Self, tokio::fs::File, tokio::fs::File), BrowserError> {
        options.profile.validate()?;
        let root = match &options.profile {
            ProfileMode::Named(_) => options.data_directory().join("profiles"),
            ProfileMode::Ephemeral => {
                // SAFETY: geteuid has no arguments and no side effects.
                let uid = unsafe { libc::geteuid() };
                env::temp_dir().join(format!("octoii-browser-profiles-{uid}"))
            }
        };
        Self::spawn(binary, &root, options, proxy)
            .map_err(|error| BrowserError::BackendUnavailable(format!("could not start isolated Chromium ({})", error.kind())))
    }

    fn spawn(
        binary: &Path,
        root: &Path,
        options: &HostOptions,
        proxy: &EgressProxy,
    ) -> io::Result<(Self, tokio::fs::File, tokio::fs::File)> {
        let profile = ProfileLease::create(root, &options.profile)?;
        let dir = profile.directory.path();
        let (browser_read, host_write) = io::pipe()?;
        let (host_read, browser_write) = io::pipe()?;
        let read = duplicate(&browser_read)?;
        let write = duplicate(&browser_write)?;
        let mut command = Command::new(binary);
        command
            .env_clear()
            .env("PATH", PATH)
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("LANG", "en_US.UTF-8")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .args(chromium_args(dir, proxy.addr(), options));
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
        let pid = child.id();
        let process = Self {
            diagnostics: Arc::new(LaunchDiagnostics::start(child, proxy.credentials())?),
            profile,
        };
        process.profile.record_pid(pid)?;
        Ok((
            process,
            tokio::fs::File::from_std(File::from(OwnedFd::from(host_read))),
            tokio::fs::File::from_std(File::from(OwnedFd::from(host_write))),
        ))
    }
    pub(crate) fn diagnostics(&self) -> Arc<LaunchDiagnostics> {
        self.diagnostics.clone()
    }

    pub(crate) async fn reap(self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), self.diagnostics.wait_for_exit()).await;
    }
}

fn chromium_args(dir: &Path, proxy: SocketAddr, options: &HostOptions) -> Vec<OsString> {
    let mut dir_arg = OsString::from("--user-data-dir=");
    dir_arg.push(dir);
    let mut args: Vec<OsString> = [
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
        "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=EXCLUDE 127.0.0.1, MAP * ~NOTFOUND",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-quic",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    if options.chromium_sandbox == ChromiumSandbox::External {
        args.extend(["--no-sandbox".into(), "--disable-gpu".into()]);
    }
    if cfg!(target_os = "macos") && !options.allow_mac_code_sign_clone {
        args.push(OsString::from("--disable-features=MacAppCodeSignClone"));
    }
    args.extend([dir_arg, format!("--proxy-server=http://{proxy}").into(), "about:blank".into()]);
    args
}

impl Drop for ChromiumProcess {
    fn drop(&mut self) {
        self.diagnostics.stop();
        let _ = self.profile.record.set_len(0);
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
    fn named_profile_lease_uses_flock_even_with_a_live_pid_in_the_record() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("profiles");
        let directory = root.join("named");
        ensure_private_directory(&directory).unwrap();
        let path = directory.join("lease.json");
        let record = OpenOptions::new().create_new(true).write(true).mode(0o600).open(&path).unwrap();
        // SAFETY: getppid reads the process ID of the test runner without side effects.
        let unrelated_pid = u32::try_from(unsafe { libc::getppid() }).unwrap();
        assert!(process_exists(unrelated_pid));
        serde_json::to_writer(
            record,
            &LeaseRecord {
                pid: unrelated_pid,
                started_at_ms: 1,
            },
        )
        .unwrap();

        let mode = ProfileMode::Named("named".into());
        let lease = ProfileLease::create(&root, &mode).unwrap();
        let record: LeaseRecord = serde_json::from_reader(File::open(&path).unwrap()).unwrap();
        assert_eq!(record.pid, std::process::id());
        assert_eq!(ProfileLease::create(&root, &mode).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        let inherited_descriptor = lease.record.try_clone().unwrap();
        drop(lease);
        ProfileLease::create(&root, &mode).unwrap();
        drop(inherited_descriptor);
    }

    #[test]
    fn profile_lease_prunes_only_dead_private_profiles() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("profiles");
        let active = ProfileLease::create(&root, &ProfileMode::Ephemeral).unwrap();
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

    #[tokio::test]
    async fn chromium_argv_contains_no_debug_port_or_proxy_credentials() {
        let proxy = crate::egress::EgressProxy::start(std::sync::Arc::new(octoii_browser_core::OriginPolicy::default()))
            .await
            .unwrap();
        let url = format!("http://{}", proxy.addr());
        let challenge = serde_json::json!({"source":"Proxy","origin":url});
        let auth = proxy.credentials().auth_response(&challenge);
        let arguments = chromium_args(Path::new("/tmp/octoii-fixture"), proxy.addr(), &HostOptions::default());
        let arguments: Vec<_> = arguments.iter().map(|argument| argument.to_string_lossy()).collect();
        assert!(arguments.iter().any(|arg| arg == "--remote-debugging-pipe"));
        assert!(arguments.iter().any(|arg| arg == &format!("--proxy-server={url}")));
        assert!(!arguments.iter().any(|arg| matches!(arg.as_ref(), "--no-sandbox" | "--disable-gpu")));
        assert_eq!(
            arguments.iter().any(|arg| arg == "--disable-features=MacAppCodeSignClone"),
            cfg!(target_os = "macos")
        );
        let opted_in = chromium_args(
            Path::new("/tmp/octoii-fixture"),
            proxy.addr(),
            &HostOptions {
                allow_mac_code_sign_clone: true,
                ..HostOptions::default()
            },
        );
        assert!(!opted_in.iter().any(|arg| arg == "--disable-features=MacAppCodeSignClone"));
        let external = chromium_args(
            Path::new("/tmp/octoii-fixture"),
            proxy.addr(),
            &HostOptions {
                chromium_sandbox: ChromiumSandbox::External,
                ..HostOptions::default()
            },
        );
        assert!(external.iter().any(|arg| arg == "--no-sandbox"));
        assert!(external.iter().any(|arg| arg == "--disable-gpu"));
        for arg in arguments {
            assert!(!arg.starts_with("--remote-debugging-port"));
            for credential in ["username", "password"] {
                assert!(!arg.contains(auth[credential].as_str().unwrap()));
            }
        }
    }
}
