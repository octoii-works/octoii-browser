use std::{
    env,
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, OwnedFd, RawFd},
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::UnixStream as StdStream,
        },
    },
    path::{Path, PathBuf},
};

use octoii_browser_core::BrowserError;
use tokio::net::{UnixListener, UnixStream};

use crate::protocol::io_error;

pub(crate) fn euid() -> u32 {
    // SAFETY: geteuid has no arguments and no side effects.
    unsafe { libc::geteuid() }
}

/// Resolve the bridge socket from the CLI override, environment or platform runtime directory.
///
/// # Errors
/// Returns an error when no valid absolute path can be derived.
pub fn socket_path(explicit: Option<PathBuf>) -> Result<PathBuf, BrowserError> {
    let path = if let Some(path) = explicit.or_else(|| env::var_os("OCTOII_BROWSER_SOCKET").map(PathBuf::from)) {
        path
    } else if cfg!(target_os = "macos") {
        env::temp_dir().join(format!("octoii-browser-{}", euid())).join("bridge.sock")
    } else {
        env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .ok_or_else(|| BrowserError::BackendUnavailable("set XDG_RUNTIME_DIR or --socket".into()))?
            .join("octoii-browser/bridge.sock")
    };
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(BrowserError::PolicyDenied("bridge socket path must be absolute".into()));
    }
    Ok(path)
}

#[derive(Debug)]
pub(crate) struct BoundSocket {
    pub(crate) listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
    _lock: File,
}

impl BoundSocket {
    pub(crate) fn bind(path: &Path) -> Result<Self, BrowserError> {
        let parent = path.parent().ok_or_else(untrusted_socket)?;
        match DirBuilder::new().mode(0o700).create(parent) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io_error(&error)),
        }
        validate_parent(path)?;
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(lock_path)
            .map_err(|error| io_error(&error))?;
        let quality = lock.metadata().map_err(|error| io_error(&error))?;
        if !quality.is_file() || quality.uid() != euid() || quality.mode() & 0o777 != 0o600 || quality.nlink() != 1 {
            return Err(untrusted_socket());
        }
        // SAFETY: flock maintains a lock on this live fd until it is closed.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(BrowserError::BackendUnavailable("bridge already listening on this socket".into()));
        }
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() || meta.uid() != euid() {
                    return Err(untrusted_socket());
                }
                match StdStream::connect(path) {
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        fs::remove_file(path).map_err(|error| io_error(&error))?;
                    }
                    _ => return Err(BrowserError::BackendUnavailable("bridge socket is in use".into())),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(&error)),
        }
        let listener = UnixListener::bind(path).map_err(|error| io_error(&error))?;
        let meta = fs::symlink_metadata(path).map_err(|error| io_error(&error))?;
        let socket = Self {
            listener,
            path: path.into(),
            identity: (meta.dev(), meta.ino()),
            _lock: lock,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| io_error(&error))?;
        Ok(socket)
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| (meta.dev(), meta.ino()) == self.identity) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn validate_parent(path: &Path) -> Result<(), BrowserError> {
    let parent = path.parent().ok_or_else(untrusted_socket)?;
    let meta = fs::symlink_metadata(parent).map_err(|error| io_error(&error))?;
    if !meta.is_dir() || meta.uid() != euid() || meta.mode() & 0o022 != 0 {
        return Err(untrusted_socket());
    }
    Ok(())
}

pub(crate) async fn connect(path: &Path) -> Result<UnixStream, BrowserError> {
    validate_parent(path)?;
    let meta = fs::symlink_metadata(path).map_err(|error| io_error(&error))?;
    if !meta.file_type().is_socket() || meta.uid() != euid() || meta.mode() & 0o777 != 0o600 {
        return Err(untrusted_socket());
    }
    let stream = UnixStream::connect(path).await.map_err(|error| io_error(&error))?;
    authenticate(&stream)?;
    Ok(stream)
}

pub(crate) fn authenticate(stream: &UnixStream) -> Result<(), BrowserError> {
    if stream.peer_cred().map_err(|error| io_error(&error))?.uid() != euid() {
        return Err(untrusted_socket());
    }
    Ok(())
}

pub(crate) fn inherited_stream(fd: OwnedFd) -> Result<UnixStream, BrowserError> {
    let raw = fd.as_raw_fd();
    // SAFETY: Every syscall below uses the live, exclusively owned descriptor.
    unsafe {
        if raw < 3 || libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) == -1 {
            return Err(untrusted_socket());
        }
    }
    let file = File::from(fd);
    if !file.metadata().map_err(|_| untrusted_socket())?.file_type().is_socket() || socket_option(raw, libc::SO_TYPE)? != libc::SOCK_STREAM
    {
        return Err(untrusted_socket());
    }
    // Darwin does not expose SO_ACCEPTCONN. A listening or unconnected Unix
    // stream fails getpeername on every supported platform.
    #[cfg(not(target_os = "macos"))]
    if socket_option(raw, libc::SO_ACCEPTCONN)? != 0 {
        return Err(untrusted_socket());
    }
    if !unix_endpoints(raw) {
        return Err(untrusted_socket());
    }
    let stream = StdStream::from(OwnedFd::from(file));
    stream.set_nonblocking(true).map_err(|_| untrusted_socket())?;
    let stream = UnixStream::from_std(stream).map_err(|error| io_error(&error))?;
    authenticate(&stream)?;
    Ok(stream)
}

fn socket_option(fd: RawFd, name: libc::c_int) -> Result<libc::c_int, BrowserError> {
    let mut option = 0;
    let mut length = libc::socklen_t::try_from(size_of_val(&option)).expect("socket option size");
    let expected = length;
    // SAFETY: The kernel can write an integer to option and update its length.
    let result = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, name, (&raw mut option).cast(), &raw mut length) };
    if result == 0 && length == expected {
        Ok(option)
    } else {
        Err(untrusted_socket())
    }
}

fn unix_endpoints(fd: RawFd) -> bool {
    [libc::getsockname, libc::getpeername].into_iter().all(|address| {
        // SAFETY: A zeroed sockaddr_storage is a valid output buffer. Both calls
        // update it and its length, including for unnamed Unix socket pairs.
        let mut endpoint: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut length = libc::socklen_t::try_from(size_of_val(&endpoint)).expect("socket address size");
        let result = unsafe { address(fd, (&raw mut endpoint).cast(), &raw mut length) };
        result == 0 && libc::c_int::from(endpoint.ss_family) == libc::AF_UNIX
    })
}

fn untrusted_socket() -> BrowserError {
    BrowserError::PolicyDenied("untrusted bridge socket or peer".into())
}
