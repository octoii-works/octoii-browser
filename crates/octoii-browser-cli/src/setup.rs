use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::CliResult;

const NAME: &str = "dev.octoii.browser";
const FILENAME: &str = "dev.octoii.browser.json";

#[derive(Args)]
pub(crate) struct Setup {
    /// Register in a known browser's directory (defaults to Chrome).
    #[arg(long, value_enum)]
    browser: Option<Browser>,
    /// Register directly in a Native Messaging hosts directory.
    #[arg(long, conflicts_with = "browser")]
    manifest_dir: Option<PathBuf>,
    #[arg(long, value_parser = extension_id)]
    extension_id: String,
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    binary: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
enum Browser {
    Chrome,
    Arc,
    Brave,
    Edge,
    Chromium,
    All,
}

const BROWSERS: [Browser; 5] = [Browser::Chrome, Browser::Arc, Browser::Brave, Browser::Edge, Browser::Chromium];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Manifest {
    name: String,
    description: String,
    path: PathBuf,
    #[serde(rename = "type")]
    transport: String,
    allowed_origins: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Registration {
    browser: Option<Browser>,
    path: PathBuf,
    dry_run: bool,
    manifest: Manifest,
}

#[derive(Debug, Serialize)]
pub(crate) struct ManifestStatus {
    browser: Browser,
    path: PathBuf,
    installed: bool,
}

pub(crate) fn register(options: Setup) -> CliResult<Vec<Registration>> {
    let binary = options.binary.map_or_else(env::current_exe, Ok)?.canonicalize()?;
    if !is_executable(&binary) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Native Messaging binary is not executable").into());
    }
    let paths = match options.manifest_dir {
        Some(directory) => vec![(None, directory.join(FILENAME))],
        None => browser_paths(options.browser.unwrap_or(Browser::Chrome))?,
    };
    let manifest = Manifest {
        name: NAME.into(),
        description: "Octoii Browser Native Messaging bridge".into(),
        path: binary,
        transport: "stdio".into(),
        allowed_origins: vec![format!("chrome-extension://{}/", options.extension_id)],
    };
    paths
        .into_iter()
        .map(|(browser, path)| {
            if !options.dry_run {
                write_manifest(&path, &manifest)?;
            }
            Ok(Registration {
                browser,
                path,
                dry_run: options.dry_run,
                manifest: manifest.clone(),
            })
        })
        .collect()
}

fn browser_paths(browser: Browser) -> io::Result<Vec<(Option<Browser>, PathBuf)>> {
    let home = home()?;
    match browser {
        Browser::All => Ok(supported(&home).map(|(browser, path)| (Some(browser), path)).collect()),
        browser => manifest_path(&home, browser)
            .map(|path| vec![(Some(browser), path)])
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "selected browser has no Native Messaging path on this OS",
                )
            }),
    }
}

fn write_manifest(path: &Path, manifest: &Manifest) -> CliResult<()> {
    let parent = path.parent().ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(file.as_file_mut(), manifest)?;
    writeln!(file)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

pub(crate) fn status() -> Vec<ManifestStatus> {
    let Ok(home) = home() else { return Vec::new() };
    supported(&home)
        .map(|(browser, path)| {
            let installed = fs::read(&path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Manifest>(&bytes).ok())
                .is_some_and(|manifest| {
                    manifest.name == NAME
                        && manifest.transport == "stdio"
                        && is_executable(&manifest.path)
                        && manifest
                            .allowed_origins
                            .as_slice()
                            .first()
                            .is_some_and(|origin| verify_chrome_origin(origin).is_ok())
                });
            ManifestStatus { browser, path, installed }
        })
        .collect()
}

fn supported(home: &Path) -> impl Iterator<Item = (Browser, PathBuf)> {
    BROWSERS
        .into_iter()
        .filter_map(move |browser| manifest_path(home, browser).map(|path| (browser, path)))
}

fn manifest_path(home: &Path, browser: Browser) -> Option<PathBuf> {
    let (folder, profile) = if cfg!(target_os = "macos") {
        (
            "Library/Application Support",
            match browser {
                Browser::Chrome => "Google/Chrome",
                Browser::Arc => "Arc",
                Browser::Brave => "BraveSoftware/Brave-Browser",
                Browser::Edge => "Microsoft Edge",
                Browser::Chromium => "Chromium",
                Browser::All => return None,
            },
        )
    } else {
        (
            ".config",
            match browser {
                Browser::Chrome => "google-chrome",
                Browser::Brave => "BraveSoftware/Brave-Browser",
                Browser::Edge => "microsoft-edge",
                Browser::Chromium => "chromium",
                Browser::Arc | Browser::All => return None,
            },
        )
    };
    Some(home.join(folder).join(profile).join("NativeMessagingHosts").join(FILENAME))
}

fn home() -> io::Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME must point to an absolute directory"))
}

fn is_executable(path: &Path) -> bool {
    path.is_absolute() && fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

fn extension_id(id: &str) -> Result<String, String> {
    if id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte)) {
        Ok(id.into())
    } else {
        Err("extension ID must have 32 lowercase characters from a through p".into())
    }
}

pub(crate) fn verify_chrome_origin(origin: &str) -> Result<(), String> {
    let id = origin
        .strip_prefix("chrome-extension://")
        .and_then(|rest| rest.strip_suffix('/'))
        .ok_or("invalid Chrome extension origin")?;
    extension_id(id).map(|_| ())
}
