use std::{
    fs::File,
    io::Seek as _,
    path::{Path, PathBuf},
};

use clap::{Args, ValueEnum};
use octoii_browser_cdp::{discover_chromium, discover_managed_chromium, managed_browser_directory};
use octoii_browser_core::BrowserError;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};

use crate::CliResult;

mod archive;
mod network;

const MAX_METADATA_BYTES: u64 = 1024 * 1024;
const MANIFEST_ROOT: &str = "https://googlechromelabs.github.io/chrome-for-testing/";

#[derive(Debug, Args)]
pub(crate) struct InstallBrowser {
    #[arg(long, value_enum, default_value_t = Flavor::HeadlessShell)]
    flavor: Flavor,
    #[arg(long, value_enum, default_value_t = Channel::Stable)]
    channel: Channel,
    #[arg(long)]
    dest: Option<PathBuf>,
    /// An exact four-part Chrome for Testing version.
    #[arg(long, value_parser = exact_version)]
    version: Option<String>,
    /// Skip downloads when a usable managed or system browser already exists.
    #[arg(long)]
    if_missing: bool,
    /// Resolve the official version without downloading the archive or writing files.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Copy, Clone, ValueEnum)]
enum Flavor {
    HeadlessShell,
    Chrome,
}

impl Flavor {
    const fn directory(self) -> &'static str {
        match self {
            Self::HeadlessShell => "headless-shell",
            Self::Chrome => "chrome",
        }
    }

    const fn artifact(self) -> &'static str {
        match self {
            Self::HeadlessShell => "chrome-headless-shell",
            Self::Chrome => "chrome",
        }
    }

    fn archive_binary(self, platform: Platform) -> PathBuf {
        let artifact = self.artifact();
        let folder = PathBuf::from(format!("{artifact}-{}", platform.name()));
        match self {
            Self::Chrome if platform.is_mac() => folder.join("Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"),
            _ => folder.join(artifact),
        }
    }
}

#[derive(Debug, Copy, Clone, ValueEnum)]
enum Channel {
    Stable,
}

impl Channel {
    const fn manifest_key(self) -> &'static str {
        match self {
            Self::Stable => "Stable",
        }
    }
}

#[derive(Debug, Copy, Clone)]
enum Platform {
    LinuxArm64,
    Linux64,
    MacArm64,
    MacX64,
}

impl Platform {
    fn current() -> Result<Self, BrowserError> {
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "aarch64") => Ok(Self::LinuxArm64),
            ("linux", "x86_64") => Ok(Self::Linux64),
            ("macos", "aarch64") => Ok(Self::MacArm64),
            ("macos", "x86_64") => Ok(Self::MacX64),
            _ => Err(BrowserError::BackendUnavailable(
                "Chrome for Testing installer does not support this platform".into(),
            )),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::LinuxArm64 => "linux-arm64",
            Self::Linux64 => "linux64",
            Self::MacArm64 => "mac-arm64",
            Self::MacX64 => "mac-x64",
        }
    }

    const fn is_mac(self) -> bool {
        matches!(self, Self::MacArm64 | Self::MacX64)
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum InstallReport {
    AlreadyAvailable { binary: PathBuf },
    Planned { version: String, binary: PathBuf, url: String },
    Installed { version: String, binary: PathBuf },
}

pub(crate) async fn install(options: InstallBrowser) -> CliResult<InstallReport> {
    let destination = std::path::absolute(options.dest.as_deref().map_or_else(managed_browser_directory, Path::to_path_buf))?;
    let platform = Platform::current()?;
    if options.if_missing
        && let Some(binary) = already_available(&options, &destination, platform)
    {
        return Ok(InstallReport::AlreadyAvailable { binary });
    }
    let client = network::client_builder().build().map_err(|_| network::unavailable())?;
    install_selected(options, destination, platform, &client).await
}

fn already_available(options: &InstallBrowser, destination: &Path, platform: Platform) -> Option<PathBuf> {
    options
        .version
        .as_deref()
        .and_then(|version| {
            archive::installed_version(
                destination,
                options.flavor.directory(),
                version,
                &options.flavor.archive_binary(platform),
            )
        })
        .or_else(|| discover_managed_chromium(destination))
        .or_else(discover_chromium)
}

async fn install_selected(options: InstallBrowser, destination: PathBuf, platform: Platform, client: &Client) -> CliResult<InstallReport> {
    let InstallBrowser {
        flavor,
        channel,
        version,
        dry_run,
        ..
    } = options;
    let download = select_download(client, flavor, channel, version.as_deref(), platform).await?;
    let relative = flavor.archive_binary(platform);
    let directory = flavor.directory();
    if dry_run {
        let binary = destination.join(directory).join(&download.version).join(relative);
        return Ok(InstallReport::Planned {
            version: download.version,
            binary,
            url: download.url.to_string(),
        });
    }
    let archive = download_archive(client, download.url).await?;
    let version = download.version.clone();
    let binary =
        tokio::task::spawn_blocking(move || archive::install_archive(&destination, directory, &version, &relative, archive)).await??;
    Ok(InstallReport::Installed {
        version: download.version,
        binary,
    })
}

#[derive(Debug, Deserialize)]
struct Manifest {
    version: String,
    downloads: std::collections::HashMap<String, Vec<Asset>>,
}

#[derive(Debug, Deserialize)]
struct Asset {
    platform: String,
    url: String,
}

struct Download {
    version: String,
    url: Url,
}

async fn select_download(
    client: &Client,
    flavor: Flavor,
    channel: Channel,
    requested: Option<&str>,
    platform: Platform,
) -> Result<Download, BrowserError> {
    let name = requested.map_or_else(
        || "last-known-good-versions-with-downloads.json".into(),
        |version| format!("{version}.json"),
    );
    let endpoint = Url::parse(&format!("{MANIFEST_ROOT}{name}")).map_err(|_| invalid_manifest())?;
    let response = network::get(client, endpoint).await?;
    let mut bytes = Vec::new();
    network::copy_limited(response, &mut bytes, MAX_METADATA_BYTES).await?;
    let manifest = parse_manifest(&bytes, channel, requested)?;
    let asset = manifest
        .downloads
        .get(flavor.artifact())
        .and_then(|downloads| downloads.iter().find(|asset| asset.platform == platform.name()))
        .ok_or_else(|| BrowserError::BackendUnavailable("official Chromium artifact unavailable for this platform and version".into()))?;
    let url = Url::parse(&asset.url).map_err(|_| invalid_manifest())?;
    network::official_url(&url)?;
    Ok(Download {
        version: manifest.version,
        url,
    })
}

fn parse_manifest(bytes: &[u8], channel: Channel, requested: Option<&str>) -> Result<Manifest, BrowserError> {
    #[derive(Deserialize)]
    struct Channels {
        channels: std::collections::HashMap<String, Manifest>,
    }
    let manifest: Manifest = if requested.is_some() {
        serde_json::from_slice(bytes).map_err(|_| invalid_manifest())?
    } else {
        let mut index: Channels = serde_json::from_slice(bytes).map_err(|_| invalid_manifest())?;
        index.channels.remove(channel.manifest_key()).ok_or_else(invalid_manifest)?
    };
    if exact_version(&manifest.version).is_err() || requested.is_some_and(|version| version != manifest.version) {
        return Err(invalid_manifest());
    }
    Ok(manifest)
}

async fn download_archive(client: &Client, url: Url) -> Result<File, BrowserError> {
    let response = network::get(client, url).await?;
    let file = tempfile::tempfile().map_err(|_| network::download_io())?;
    let mut file = tokio::fs::File::from_std(file);
    network::copy_limited(response, &mut file, archive::MAX_ARCHIVE_BYTES).await?;
    let mut file = file.into_std().await;
    file.rewind().map_err(|_| network::download_io())?;
    Ok(file)
}

fn exact_version(raw: &str) -> Result<String, &'static str> {
    let mut parts = raw.split('.');
    let version = parts.clone().count() == 4
        && parts.all(|part| {
            part.parse::<u32>().is_ok() && part.bytes().all(|byte| byte.is_ascii_digit()) && (part.len() == 1 || !part.starts_with('0'))
        });
    if version {
        Ok(raw.into())
    } else {
        Err("Chrome version must be four dot-separated integers")
    }
}

fn invalid_manifest() -> BrowserError {
    BrowserError::Protocol("invalid official Chrome for Testing manifest".into())
}

#[cfg(test)]
mod tests;
