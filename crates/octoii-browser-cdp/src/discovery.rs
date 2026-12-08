use std::{
    env,
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use octoii_browser_core::BrowserError;

use crate::{HostOptions, process::data_directory};

const CURRENT_MAX_BYTES: usize = 4096;
const CHROMIUM_NAMES: &[&str] = &[
    "chrome-headless-shell",
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
];
const CHROMIUM_APPS: &[&str] = &["Google Chrome", "Chromium", "Brave Browser", "Microsoft Edge"];

/// Return the default managed browser directory, honoring an absolute `OCTOII_BROWSER_DIR`.
#[must_use]
pub fn managed_browser_directory() -> PathBuf {
    managed_browser_directory_for(None)
}

fn managed_browser_directory_for(data: Option<&Path>) -> PathBuf {
    env::var_os("OCTOII_BROWSER_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| data.map_or_else(data_directory, Path::to_path_buf).join("browsers"))
}

/// Resolve the executable named by a managed directory's `current` file.
/// The file contains `<flavor>/<version>/<archive-relative-binary>` followed by a newline.
#[must_use]
pub fn discover_managed_chromium(root: &Path) -> Option<PathBuf> {
    let root = root.canonicalize().ok()?;
    let current = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join("current"))
        .ok()?;
    if !current.metadata().ok()?.is_file() {
        return None;
    }
    let mut pointer = String::new();
    current.take(CURRENT_MAX_BYTES as u64 + 1).read_to_string(&mut pointer).ok()?;
    if pointer.len() > CURRENT_MAX_BYTES {
        return None;
    }
    let relative = pointer.strip_suffix('\n')?;
    let mut components = relative.split('/');
    if !matches!(components.next(), Some("chrome" | "headless-shell"))
        || components.clone().count() < 2
        || components.any(|part| part.is_empty() || matches!(part, "." | ".."))
        || relative.contains('\\')
        || relative.chars().any(char::is_control)
    {
        return None;
    }

    let binary = root.join(relative).canonicalize().ok()?;
    (binary.starts_with(root) && executable(&binary)).then_some(binary)
}

/// Discover Chromium from the configured environment, managed installation, or system.
#[must_use]
pub fn discover_chromium() -> Option<PathBuf> {
    discover_chromium_for(&HostOptions::default()).ok()
}

pub(crate) fn discover_chromium_for(options: &HostOptions) -> Result<PathBuf, BrowserError> {
    if let Some(binary) = env::var_os("OCTOII_BROWSER_CHROME_BIN")
        .map(PathBuf::from)
        .or_else(|| options.browser_binary.clone())
    {
        return executable(&binary).then_some(binary).ok_or_else(|| {
            BrowserError::BackendUnavailable("configured Chromium binary must be an absolute path to an executable file".into())
        });
    }

    let root = managed_browser_directory_for(options.data_directory.as_deref());
    discover_managed_chromium(&root)
        .or_else(discover_system_chromium)
        .ok_or_else(|| BrowserError::BackendUnavailable("install Chromium or set OCTOII_BROWSER_CHROME_BIN to its absolute path".into()))
}

fn discover_system_chromium() -> Option<PathBuf> {
    let path_chromium = || discover_path_chromium(&env::var_os("PATH")?);
    let mac_app = |root: &Path| {
        CHROMIUM_APPS
            .iter()
            .map(|app| root.join(format!("Applications/{app}.app/Contents/MacOS/{app}")))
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

fn discover_path_chromium(path: &OsStr) -> Option<PathBuf> {
    env::split_paths(path)
        .flat_map(|directory| CHROMIUM_NAMES.iter().map(move |name| directory.join(name)))
        .find(|path| executable(path))
}

fn executable(path: &Path) -> bool {
    path.is_absolute() && fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    const BINARY: &str = "headless-shell/123.0.0.1/chrome-headless-shell-mac-arm64/chrome-headless-shell";

    fn write_executable(path: &Path) {
        fs::write(path, b"fixture").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn managed_pointer_resolves_only_a_regular_executable() {
        let root = tempfile::tempdir().unwrap();
        let binary = root.path().join(BINARY);
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        fs::write(root.path().join("current"), format!("{BINARY}\n")).unwrap();
        fs::create_dir(&binary).unwrap();
        assert_eq!(discover_managed_chromium(root.path()), None);
        fs::remove_dir(&binary).unwrap();
        fs::write(&binary, b"fixture").unwrap();
        assert_eq!(discover_managed_chromium(root.path()), None);
        write_executable(&binary);
        assert_eq!(discover_managed_chromium(root.path()), Some(binary.canonicalize().unwrap()));
    }

    #[test]
    fn managed_pointer_rejects_invalid_contents() {
        let root = tempfile::tempdir().unwrap();
        let binary = root.path().join(BINARY);
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        write_executable(&binary);
        let current = root.path().join("current");
        for invalid in [
            binary.display().to_string() + "\n",
            format!("./{BINARY}\n"),
            format!("headless-shell/../{BINARY}\n"),
            format!("headless-shell//{}\n", &BINARY["headless-shell/".len()..]),
            format!("{BINARY}\n{BINARY}\n"),
            format!("{BINARY}\r\n"),
            BINARY.into(),
            format!("{BINARY}\0\n"),
            "headless-shell/123.0.0.1\n".into(),
            "x".repeat(CURRENT_MAX_BYTES) + "\n",
        ] {
            fs::write(&current, &invalid).unwrap();
            assert_eq!(discover_managed_chromium(root.path()), None, "{invalid:?}");
        }
        fs::write(&current, b"chrome/123.0.0.1/\xff\n").unwrap();
        assert_eq!(discover_managed_chromium(root.path()), None);
    }

    #[test]
    fn managed_pointer_rejects_symlink_files_and_targets_outside_the_root() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("browsers");
        let outside = fixture.path().join("browsers-other");
        let binary = outside.join(BINARY);
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        fs::create_dir(&root).unwrap();
        write_executable(&binary);
        let current = root.join("current");
        fs::write(&current, format!("{BINARY}\n")).unwrap();
        symlink(outside.join("headless-shell"), root.join("headless-shell")).unwrap();
        assert_eq!(discover_managed_chromium(&root), None);
        fs::remove_file(root.join("headless-shell")).unwrap();

        let binary = root.join(BINARY);
        fs::create_dir_all(binary.parent().unwrap()).unwrap();
        write_executable(&binary);
        let pointer = root.join("pointer");
        fs::rename(&current, &pointer).unwrap();
        symlink(&pointer, &current).unwrap();
        assert_eq!(discover_managed_chromium(&root), None);
    }

    #[test]
    fn path_discovery_recognizes_headless_shell() {
        let directory = tempfile::tempdir().unwrap();
        let shell = directory.path().join("chrome-headless-shell");
        write_executable(&shell);
        assert_eq!(discover_path_chromium(directory.path().as_os_str()), Some(shell));
    }
}
