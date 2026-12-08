use std::{
    fs::{DirBuilder, File, Metadata, OpenOptions, Permissions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub(crate) fn private_directory(path: &Path) -> io::Result<PathBuf> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    check_directory(path)?;
    path.canonicalize()
}

pub(crate) fn check_directory(path: &Path) -> io::Result<()> {
    let metadata = path.symlink_metadata()?;
    if metadata.is_dir() && owned_mode(&metadata, 0o700) {
        Ok(())
    } else {
        Err(untrusted())
    }
}

pub(crate) fn private_file(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    let file = options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let metadata = file.metadata()?;
    if metadata.is_file() && owned_mode(&metadata, 0o600) && metadata.nlink() == 1 {
        Ok(file)
    } else {
        Err(untrusted())
    }
}

fn owned_mode(metadata: &Metadata, mode: u32) -> bool {
    metadata.uid() == effective_uid() && metadata.mode() & 0o7777 == mode
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid reads the effective user ID of this process.
    unsafe { libc::geteuid() }
}

pub(crate) fn receipt_parent(path: &Path) -> io::Result<File> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    let metadata = directory.metadata()?;
    let mode = metadata.mode();
    // A sticky directory also prevents other users from replacing an owned lock file.
    if (metadata.uid() == effective_uid() || metadata.uid() == 0) && (mode & 0o022 == 0 || mode & 0o1000 != 0) {
        Ok(directory)
    } else {
        Err(untrusted())
    }
}

fn untrusted() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "storage requires an owned private directory or file",
    )
}

pub(crate) fn temporary_file(parent: &Path) -> io::Result<tempfile::NamedTempFile> {
    let temporary = tempfile::Builder::new()
        .prefix(".octoii-mcp-")
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(parent)?;
    if owned_mode(&temporary.as_file().metadata()?, 0o600) {
        Ok(temporary)
    } else {
        Err(untrusted())
    }
}
