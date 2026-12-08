use std::{
    collections::HashSet,
    ffi::CString,
    fs::{DirBuilder, File, OpenOptions, Permissions},
    io::{self, BufReader, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

use octoii_browser_core::BrowserError;
use zip::{ZipReadOptions, read::Config, unstable::read::ZipIterable};

pub(super) const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_EXPANDED_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 16_384;
const MAX_PATH_BYTES: usize = 4096;
// ZIP Unix attributes use these file-type bits on every host platform.
const FILE_TYPE_MASK: u32 = 0o170_000;
const DIRECTORY_TYPE: u32 = 0o040_000;
const REGULAR_TYPE: u32 = 0o100_000;
const SYMLINK_TYPE: u32 = 0o120_000;

pub(super) fn install_archive(
    destination: &Path,
    flavor: &str,
    version: &str,
    relative_binary: &Path,
    archive: File,
) -> Result<PathBuf, BrowserError> {
    let pointer = pointer_text(flavor, version, relative_binary)?;
    let metadata = archive.metadata().map_err(install_io)?;
    if !metadata.is_file() {
        return Err(BrowserError::PolicyDenied("browser ZIP must be a regular file".into()));
    }
    if metadata.len() > MAX_ARCHIVE_BYTES {
        return Err(BrowserError::PayloadTooLarge);
    }

    prepare_parent(destination).map_err(install_io)?;
    let destination = destination_path(destination).map_err(install_io)?;
    create_private_directory(&destination).map_err(install_io)?;
    let flavor_directory = destination.join(flavor);
    create_private_directory(&flavor_directory).map_err(install_io)?;
    let version_directory = flavor_directory.join(version);
    let staging = tempfile::Builder::new()
        .prefix(".install-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(&flavor_directory)
        .map_err(install_io)?;
    check_private_directory(staging.path()).map_err(install_io)?;
    unpack(archive, metadata.len(), staging.path(), MAX_EXPANDED_BYTES)?;
    check_binary(staging.path(), relative_binary)
        .map_err(|_| archive_error("expected a private, executable browser binary at the archive path"))?;

    let mut current = tempfile::Builder::new()
        .prefix(".current-")
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(&destination)
        .map_err(install_io)?;
    current
        .as_file()
        .set_permissions(Permissions::from_mode(0o600))
        .map_err(install_io)?;
    current.write_all(pointer.as_bytes()).map_err(install_io)?;
    current.as_file().sync_all().map_err(install_io)?;

    match rename_version(staging.path(), &version_directory) {
        Ok(()) => {
            let _ = staging.keep();
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            check_binary(&version_directory, relative_binary)
                .map_err(|_| BrowserError::PolicyDenied("browser version already exists without a usable executable".into()))?;
        }
        Err(error) => return Err(install_io(error)),
    }
    current
        .persist(destination.join("current"))
        .map_err(|error| install_io(error.error))?;
    Ok(version_directory.join(relative_binary))
}

pub(super) fn installed_version(destination: &Path, flavor: &str, version: &str, relative_binary: &Path) -> Option<PathBuf> {
    pointer_text(flavor, version, relative_binary).ok()?;
    let destination = destination_path(destination).ok()?;
    check_private_directory(&destination).ok()?;
    let flavor_directory = destination.join(flavor);
    check_private_directory(&flavor_directory).ok()?;
    let version_directory = flavor_directory.join(version);
    check_binary(&version_directory, relative_binary).ok()?;
    Some(version_directory.join(relative_binary))
}

fn pointer_text(flavor: &str, version: &str, binary: &Path) -> Result<String, BrowserError> {
    let binary = binary.to_str().ok_or_else(|| archive_error("browser path is not UTF-8"))?;
    if ![flavor, version].into_iter().all(valid_name) || flavor == "current" || !valid_path(binary) {
        return Err(archive_error("invalid browser installation path"));
    }
    let pointer = format!("{flavor}/{version}/{binary}\n");
    if pointer.len() > MAX_PATH_BYTES {
        return Err(BrowserError::PayloadTooLarge);
    }
    Ok(pointer)
}

fn valid_path(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES && path.split('/').all(valid_name)
}

fn valid_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains(['/', '\\', ':']) && !name.chars().any(char::is_control)
}

fn unpack(archive: File, archive_bytes: u64, staging: &Path, mut remaining_expanded: u64) -> Result<(), BrowserError> {
    // Iteration reads central-directory metadata one entry at a time, including duplicate names.
    let mut archive = ZipIterable::try_new(BufReader::new(archive), Config::default())
        .map_err(archive_error)?
        .enforce_header_consistency(true);
    if archive.len() > MAX_ENTRIES {
        return Err(BrowserError::PayloadTooLarge);
    }

    let files = archive.files().map_err(archive_error)?;
    let mut paths = HashSet::new();
    let mut links = Vec::new();
    let mut remaining_entries = MAX_ENTRIES;
    let mut remaining_compressed = archive_bytes;
    while let Some(entry) = files.next().transpose().map_err(archive_error)? {
        let size = entry.size();
        remaining_expanded = remaining_expanded.checked_sub(size).ok_or(BrowserError::PayloadTooLarge)?;
        remaining_compressed = remaining_compressed
            .checked_sub(entry.compressed_size())
            .ok_or(BrowserError::PayloadTooLarge)?;

        let name = entry.name().map_err(archive_error)?;
        let is_directory = entry.is_dir();
        let path = name.strip_suffix('/').filter(|_| is_directory).unwrap_or(&name);
        if !valid_path(path) || !paths.insert(PathBuf::from(path)) {
            return Err(archive_error("invalid or duplicate ZIP entry path"));
        }
        let path = staging.join(path);
        let mode = entry.unix_mode().unwrap_or_default();
        let file_type = mode & FILE_TYPE_MASK;
        let mut input = entry
            .with_reader(files.reader_mut(), ZipReadOptions::new())
            .map_err(archive_error)?;

        if is_directory && matches!(file_type, 0 | DIRECTORY_TYPE) {
            if size != 0 {
                return Err(archive_error("ZIP directory contains file data"));
            }
            copy_entry(&mut input, &mut io::sink(), size)?;
            create_archive_directories(&path, &mut remaining_entries)?;
            continue;
        }
        let parent = path.parent().expect("validated ZIP paths have a staging parent");
        create_archive_directories(parent, &mut remaining_entries)?;
        take_entry(&mut remaining_entries)?;
        match file_type {
            SYMLINK_TYPE if !is_directory => {
                if size > MAX_PATH_BYTES as u64 {
                    return Err(BrowserError::PayloadTooLarge);
                }
                let mut target = Vec::new();
                copy_entry(&mut input, &mut target, size)?;
                let target = String::from_utf8(target).map_err(|_| archive_error("ZIP symlink target is not UTF-8"))?;
                if target.is_empty()
                    || target.starts_with('/')
                    || target
                        .split('/')
                        .filter(|part| !matches!(*part, "." | ".."))
                        .any(|part| !valid_name(part))
                {
                    return Err(archive_error("invalid ZIP symlink target"));
                }
                links.push((path, PathBuf::from(target)));
            }
            0 | REGULAR_TYPE if !is_directory => {
                let mut output = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .map_err(install_io)?;
                copy_entry(&mut input, &mut output, size)?;
                output
                    .set_permissions(Permissions::from_mode(0o600 | mode & 0o111))
                    .map_err(install_io)?;
            }
            _ => return Err(archive_error("unsupported ZIP entry type")),
        }
    }

    // Every link has a real parent directory. Create links after the final file write.
    for (path, target) in &links {
        symlink(target, path).map_err(install_io)?;
    }
    for (path, target) in &links {
        check_link(staging, path, target)?;
    }
    Ok(())
}

fn copy_entry(input: &mut impl Read, output: &mut impl Write, size: u64) -> Result<(), BrowserError> {
    let copied = io::copy(&mut input.take(size), output).map_err(install_io)?;
    if copied != size || input.read(&mut [0]).map_err(install_io)? != 0 {
        return Err(archive_error("ZIP entry size differs from its directory declaration"));
    }
    Ok(())
}

fn check_link(staging: &Path, path: &Path, target: &Path) -> Result<(), BrowserError> {
    let mut resolved = path.parent().expect("ZIP links have a staging parent").to_path_buf();
    for component in target.components() {
        // Resolve before processing '..' so a link to a shallower directory can't hide an escape.
        resolved = resolved
            .join(component.as_os_str())
            .canonicalize()
            .map_err(|_| archive_error("ZIP symlink target cannot be resolved"))?;
        if !resolved.starts_with(staging) {
            return Err(archive_error("ZIP symlink target leaves the staging directory"));
        }
    }
    path.canonicalize()
        .map_err(|_| archive_error("ZIP symlink target cannot be resolved"))?;
    Ok(())
}

fn take_entry(remaining: &mut usize) -> Result<(), BrowserError> {
    *remaining = remaining.checked_sub(1).ok_or(BrowserError::PayloadTooLarge)?;
    Ok(())
}

fn create_archive_directories(directory: &Path, remaining: &mut usize) -> Result<(), BrowserError> {
    let mut missing = Vec::new();
    for parent in directory.ancestors() {
        match parent.symlink_metadata() {
            Ok(metadata) if metadata.is_dir() => break,
            Ok(_) => return Err(archive_error("ZIP file also appears as a directory")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => missing.push(parent),
            Err(error) => return Err(install_io(error)),
        }
    }
    for path in missing.into_iter().rev() {
        take_entry(remaining)?;
        DirBuilder::new().mode(0o700).create(path).map_err(install_io)?;
    }
    Ok(())
}

fn parent_directory(destination: &Path) -> &Path {
    destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn prepare_parent(destination: &Path) -> io::Result<()> {
    let mut parent = parent_directory(destination);
    let mut missing = Vec::new();
    let mut directory = loop {
        match parent.canonicalize() {
            Ok(existing) => break existing,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(parent.file_name().ok_or_else(untrusted_storage)?);
                parent = parent_directory(parent);
            }
            Err(error) => return Err(error),
        }
    };
    check_ancestors(&directory)?;
    for component in missing.into_iter().rev() {
        directory.push(component);
        create_private_directory(&directory)?;
    }
    Ok(())
}

fn destination_path(destination: &Path) -> io::Result<PathBuf> {
    let name = destination
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing browser destination name"))?;
    let parent = parent_directory(destination).canonicalize()?;
    check_ancestors(&parent)?;
    Ok(parent.join(name))
}

fn check_ancestors(parent: &Path) -> io::Result<()> {
    // Check from the filesystem root down so other users cannot replace a checked ancestor.
    let ancestors = parent.ancestors().collect::<Vec<_>>();
    for path in ancestors.into_iter().rev() {
        let metadata = path.symlink_metadata()?;
        let mode = metadata.mode();
        if !metadata.is_dir() || ![0, effective_uid()].contains(&metadata.uid()) || (mode & 0o022 != 0 && mode & 0o1000 == 0) {
            return Err(untrusted_storage());
        }
    }
    Ok(())
}

fn create_private_directory(path: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    check_private_directory(path)
}

fn check_private_directory(path: &Path) -> io::Result<()> {
    let metadata = path.symlink_metadata()?;
    if metadata.is_dir() && metadata.uid() == effective_uid() && metadata.mode() & 0o7777 == 0o700 {
        Ok(())
    } else {
        Err(untrusted_storage())
    }
}

fn check_binary(directory: &Path, relative_binary: &Path) -> io::Result<()> {
    let binary = directory.join(relative_binary);
    let mut parent = binary.parent();
    while let Some(path) = parent {
        check_private_directory(path)?;
        if path == directory {
            break;
        }
        parent = path.parent();
    }
    let metadata = binary.symlink_metadata()?;
    let mode = metadata.mode();
    if metadata.is_file() && metadata.uid() == effective_uid() && metadata.nlink() == 1 && mode & 0o100 != 0 && mode & 0o7022 == 0 {
        Ok(())
    } else {
        Err(untrusted_storage())
    }
}

fn rename_version(source: &Path, target: &Path) -> io::Result<()> {
    let source = CString::new(source.as_os_str().as_encoded_bytes())?;
    let target = CString::new(target.as_os_str().as_encoded_bytes())?;
    // SAFETY: Both arguments are live, nul-terminated pathnames for an exclusive rename.
    #[cfg(target_os = "macos")]
    let result = unsafe { libc::renamex_np(source.as_ptr(), target.as_ptr(), libc::RENAME_EXCL) };
    // SAFETY: Both arguments are live, nul-terminated pathnames for an exclusive rename.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid reads the effective user ID without arguments.
    unsafe { libc::geteuid() }
}

fn untrusted_storage() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "untrusted browser installation directory or executable",
    )
}

fn archive_error(error: impl std::fmt::Display) -> BrowserError {
    BrowserError::Protocol(format!("browser ZIP: {error}"))
}

fn install_io(error: impl std::fmt::Display) -> BrowserError {
    BrowserError::Io(format!("browser installation: {error}"))
}

#[cfg(test)]
mod tests {
    use std::{fs, io::Seek, sync::Barrier, thread};

    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    use super::*;

    const APP: &str = "chrome-mac-arm64/Google Chrome for Testing.app";
    const BINARY: &str = "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing";
    const FLAVOR: &str = "chrome";
    const VERSION: &str = "150.0.0.1";

    fn zip_file(write: impl FnOnce(&mut ZipWriter<File>)) -> File {
        let mut zip = ZipWriter::new(tempfile::tempfile().unwrap());
        write(&mut zip);
        let mut archive = zip.finish().unwrap();
        archive.rewind().unwrap();
        archive
    }

    fn file(zip: &mut ZipWriter<File>, path: &str, bytes: &[u8], mode: u32) {
        zip.start_file(
            path,
            SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .unix_permissions(mode),
        )
        .unwrap();
        zip.write_all(bytes).unwrap();
    }

    fn install(destination: &Path, version: &str, archive: File) -> Result<PathBuf, BrowserError> {
        install_archive(destination, FLAVOR, version, Path::new(BINARY), archive)
    }

    #[test]
    fn publishes_a_deflated_app_bundle_with_relative_links() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("browsers");
        let framework = format!("{APP}/Contents/Frameworks/Chrome Framework.framework");
        let archive = zip_file(|zip| {
            zip.add_directory(format!("{APP}/"), SimpleFileOptions::default()).unwrap();
            file(zip, BINARY, b"browser executable", 0o755);
            zip.add_symlink(format!("{framework}/Versions/Current"), "150", SimpleFileOptions::default())
                .unwrap();
            zip.add_symlink(
                format!("{framework}/Resources"),
                "Versions/Current/Resources",
                SimpleFileOptions::default(),
            )
            .unwrap();
            file(zip, &format!("{framework}/Versions/150/Resources/info"), b"resources", 0o666);
            zip.add_symlink(
                format!("{APP}/Contents/MacOS/Resources"),
                "../Frameworks/Chrome Framework.framework/Resources",
                SimpleFileOptions::default(),
            )
            .unwrap();
        });

        let binary = install(&destination, VERSION, archive).unwrap();
        assert_eq!(fs::read(&binary).unwrap(), b"browser executable");
        assert_eq!(browser_mode(&binary), 0o711);
        assert_eq!(fs::read(binary.with_file_name("Resources").join("info")).unwrap(), b"resources");
        assert_eq!(browser_mode(&binary.with_file_name("Resources").join("info")), 0o600);
        for path in [&destination, &destination.join(FLAVOR), &destination.join(FLAVOR).join(VERSION)] {
            assert_eq!(browser_mode(path), 0o700);
        }
        assert_eq!(browser_mode(&destination.join("current")), 0o600);
        assert_eq!(
            fs::read_to_string(destination.join("current")).unwrap(),
            format!("{FLAVOR}/{VERSION}/{BINARY}\n")
        );
        assert_eq!(installed_version(&destination, FLAVOR, VERSION, Path::new(BINARY)), Some(binary));
    }

    #[test]
    fn invalid_zip_paths_never_replace_the_current_version() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("browsers");
        let first = install(&destination, VERSION, zip_file(|zip| file(zip, BINARY, b"first", 0o755))).unwrap();
        let pointer = fs::read(destination.join("current")).unwrap();
        let invalid_version = "150.0.0.2";
        for name in ["../invalid", "/invalid", "C:/invalid", "inside/../invalid", "inside\\invalid"] {
            let archive = zip_file(|zip| {
                file(zip, BINARY, b"second", 0o755);
                file(zip, name, b"invalid entry", 0o600);
            });
            assert!(matches!(
                install(&destination, invalid_version, archive),
                Err(BrowserError::Protocol(_))
            ));
            assert_eq!(fs::read(destination.join("current")).unwrap(), pointer);
            assert_eq!(fs::read(&first).unwrap(), b"first");
            assert_eq!(fs::read_dir(destination.join(FLAVOR)).unwrap().count(), 1);
        }
    }

    #[test]
    fn rejects_unsafe_links_and_paths_beneath_links() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("browsers");
        for target in ["..", "/invalid", "alias/..", "missing"] {
            let archive = zip_file(|zip| {
                file(zip, BINARY, b"browser", 0o755);
                zip.add_symlink("alias", ".", SimpleFileOptions::default()).unwrap();
                zip.add_symlink("invalid-link", target, SimpleFileOptions::default()).unwrap();
            });
            assert!(matches!(install(&destination, VERSION, archive), Err(BrowserError::Protocol(_))));
        }
        let archive = zip_file(|zip| {
            file(zip, BINARY, b"browser", 0o755);
            zip.add_symlink("link", ".", SimpleFileOptions::default()).unwrap();
            file(zip, "link/child", b"file", 0o600);
        });
        assert!(install(&destination, VERSION, archive).is_err());
        assert!(!destination.join("current").exists());
        assert_eq!(fs::read_dir(destination.join(FLAVOR)).unwrap().count(), 0);
    }

    #[test]
    fn enforces_archive_size_entry_count_and_expanded_bytes() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("browsers");
        let oversized = tempfile::tempfile().unwrap();
        oversized.set_len(MAX_ARCHIVE_BYTES + 1).unwrap();
        assert!(matches!(
            install(&destination, VERSION, oversized),
            Err(BrowserError::PayloadTooLarge)
        ));
        assert!(!destination.exists());

        let too_many = zip_file(|zip| {
            for index in 0..=MAX_ENTRIES {
                zip.add_directory(format!("{index}/"), SimpleFileOptions::default()).unwrap();
            }
        });
        assert!(matches!(
            install(&destination, VERSION, too_many),
            Err(BrowserError::PayloadTooLarge)
        ));
        assert!(!destination.join("current").exists());

        let expanded = zip_file(|zip| {
            file(zip, "first", b"1234", 0o600);
            file(zip, "second", b"5678", 0o600);
        });
        let length = expanded.metadata().unwrap().len();
        assert!(matches!(
            unpack(expanded, length, root.path(), 7),
            Err(BrowserError::PayloadTooLarge)
        ));
        assert!(!root.path().join("second").exists());
    }

    #[test]
    fn concurrent_installers_reuse_the_first_published_version() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("browsers");
        let barrier = Barrier::new(2);
        let (first, second) = thread::scope(|scope| {
            let start = |contents: &'static [u8]| {
                scope.spawn(|| {
                    let archive = zip_file(|zip| file(zip, BINARY, contents, 0o755));
                    barrier.wait();
                    install(&destination, VERSION, archive).unwrap()
                })
            };
            let first = start(b"first");
            let second = start(b"second");
            (first.join().unwrap(), second.join().unwrap())
        });
        assert_eq!(first, second);
        let winner = fs::read(&first).unwrap();
        assert!(winner == b"first" || winner == b"second");
        assert_eq!(fs::read_dir(destination.join(FLAVOR)).unwrap().count(), 1);
        assert_eq!(fs::read_dir(&destination).unwrap().count(), 2);

        let archive = zip_file(|zip| file(zip, BINARY, b"third", 0o755));
        assert_eq!(install(&destination, VERSION, archive).unwrap(), first);
        assert_eq!(fs::read(first).unwrap(), winner);
    }

    #[test]
    fn retries_pointer_publication_without_replacing_the_version() {
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("browsers");
        create_private_directory(&destination).unwrap();
        let current = destination.join("current");
        create_private_directory(&current).unwrap();

        let archive = zip_file(|zip| file(zip, BINARY, b"first", 0o755));
        assert!(install(&destination, VERSION, archive).is_err());
        let binary = installed_version(&destination, FLAVOR, VERSION, Path::new(BINARY)).unwrap();
        assert!(current.is_dir());
        fs::remove_dir(&current).unwrap();

        let archive = zip_file(|zip| file(zip, BINARY, b"second", 0o755));
        assert_eq!(install(&destination, VERSION, archive).unwrap(), binary);
        assert_eq!(fs::read(binary).unwrap(), b"first");
        assert_eq!(fs::read_to_string(current).unwrap(), format!("{FLAVOR}/{VERSION}/{BINARY}\n"));
    }

    #[test]
    fn rejects_untrusted_destination_and_version_collisions() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let aliased = root.path().join("alias");
        symlink(outside.path(), &aliased).unwrap();
        let archive = || zip_file(|zip| file(zip, BINARY, b"browser", 0o755));
        assert!(install(&aliased, VERSION, archive()).is_err());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);

        let destination = root.path().join("browsers");
        let flavor = destination.join(FLAVOR);
        let version = flavor.join(VERSION);
        for path in [&destination, &flavor, &version] {
            create_private_directory(path).unwrap();
        }
        assert!(install(&destination, VERSION, archive()).is_err());
        assert_eq!(fs::read_dir(version).unwrap().count(), 0);
        assert!(!destination.join("current").exists());
    }

    fn browser_mode(path: &Path) -> u32 {
        path.metadata().unwrap().mode() & 0o7777
    }
}
