use std::{
    collections::HashMap,
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use octoii_browser_core::{BrowserError, DownloadArtifact, OriginPolicy, Sanitizer};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;

use crate::{HostOptions, host::HostTab, pipe::Pipe, process::ensure_private_directory};

const MAX_DOWNLOAD: u64 = 32 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct Downloads {
    directory: PathBuf,
    scoped: bool,
    pending: Mutex<HashMap<String, Pending>>,
    frames: Mutex<HashMap<String, String>>,
}

#[derive(Debug)]
struct Pending {
    frame: String,
    filename: String,
    valid: bool,
}

#[derive(Debug)]
pub(crate) enum Update {
    Completed {
        guid: String,
        file: PathBuf,
        frame: String,
        filename: String,
    },
    Reject {
        guid: String,
        file: PathBuf,
        frame: String,
    },
    Cancelled {
        file: PathBuf,
    },
}

impl Downloads {
    pub(crate) fn explicit_directory(directory: &Path) -> Result<PathBuf, BrowserError> {
        let directory = std::path::absolute(directory).map_err(download_io)?;
        if directory.to_str().is_none() {
            return Err(BrowserError::PolicyDenied("Host download directory must be UTF-8".into()));
        }
        ensure_private_directory(&directory).map_err(download_io)?;
        let metadata = std::fs::symlink_metadata(&directory).map_err(download_io)?;
        if metadata.mode() & 0o7777 != 0o700 {
            return Err(download_io(io::ErrorKind::PermissionDenied.into()));
        }
        Ok(directory)
    }

    pub(crate) fn new(options: &HostOptions) -> Result<Self, BrowserError> {
        let directory = if let Some(directory) = &options.download_directory {
            Self::explicit_directory(directory)?
        } else {
            let root = options.data_directory();
            ensure_private_directory(&root).map_err(download_io)?;
            let root = root.join("downloads");
            ensure_private_directory(&root).map_err(download_io)?;
            tempfile::Builder::new()
                .prefix("session-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in(root)
                .map_err(download_io)?
                .keep()
        };
        Ok(Self {
            directory,
            scoped: options.download_directory.is_none(),
            pending: Mutex::default(),
            frames: Mutex::default(),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn note_frame(&self, frame: &str, target: &str) {
        let mut frames = self.frames.lock().expect("Host download frames");
        if frames.len() < 4096 {
            frames.insert(frame.into(), target.into());
        }
    }

    pub(crate) fn owner(&self, frame: &str) -> Option<String> {
        self.frames.lock().expect("Host download frames").get(frame).cloned()
    }

    pub(crate) fn begin(&self, params: &Value, policy: &OriginPolicy) {
        let Some(guid) = params["guid"].as_str().filter(|guid| valid_guid(guid)) else {
            return;
        };
        let Some(frame) = params["frameId"].as_str() else { return };
        let valid = params["url"].as_str().is_some_and(|raw| policy.check_url(raw).is_ok());
        let filename = params["suggestedFilename"].as_str().map_or_else(|| "download".into(), safe_name);
        let mut pending = self.pending.lock().expect("Host downloads");
        if pending.len() < 128 {
            pending.insert(
                guid.into(),
                Pending {
                    frame: frame.into(),
                    filename,
                    valid,
                },
            );
        }
    }

    pub(crate) fn progress(&self, params: &Value) -> Option<Update> {
        let guid = params["guid"].as_str().filter(|guid| valid_guid(guid))?;
        let file = self.directory.join(guid);
        let state = params["state"].as_str()?;
        let over_limit = ["receivedBytes", "totalBytes"]
            .into_iter()
            .any(|key| params[key].as_f64().is_some_and(|size| size > 33_554_432.0));
        let mut pending = self.pending.lock().expect("Host downloads");
        if state == "cancelled" {
            pending.remove(guid);
            return Some(Update::Cancelled { file });
        }
        let download = pending.get(guid)?;
        if !download.valid || over_limit {
            let download = pending.remove(guid)?;
            return Some(Update::Reject {
                guid: guid.into(),
                file,
                frame: download.frame,
            });
        }
        if state == "completed" {
            let download = pending.remove(guid)?;
            return Some(Update::Completed {
                guid: guid.into(),
                file,
                frame: download.frame,
                filename: download.filename,
            });
        }
        None
    }

    pub(crate) async fn finish(&self, pipe: &Pipe, update: Update, owner: impl FnOnce(&str) -> Option<Arc<HostTab>>) {
        match update {
            Update::Reject { guid, file, frame } => {
                let mut params = json!({"guid":guid});
                if let Some(context) = owner(&frame).and_then(|tab| tab.context.clone()) {
                    params["browserContextId"] = json!(context);
                }
                let _ = pipe.call(None, "Browser.cancelDownload", params).await;
                remove(&file).await;
                remove(&file.with_extension("crdownload")).await;
            }
            Update::Cancelled { file } => {
                remove(&file).await;
                remove(&file.with_extension("crdownload")).await;
            }
            Update::Completed {
                guid,
                file,
                frame,
                filename,
            } => {
                if file.parent() == Some(self.path())
                    && file.file_name().is_some_and(|name| name == guid.as_str())
                    && let Some(tab) = owner(&frame)
                    && let Ok(artifact) = artifact(&file, filename).await
                {
                    tab.page.record_download(artifact);
                } else {
                    remove(&file).await;
                }
            }
        }
    }
}

impl Drop for Downloads {
    fn drop(&mut self) {
        if !self.scoped {
            for guid in self.pending.get_mut().expect("Host downloads").keys() {
                let _ = std::fs::remove_file(self.directory.join(guid).with_extension("crdownload"));
            }
            return;
        }
        if let Ok(entries) = std::fs::read_dir(&self.directory) {
            for entry in entries.flatten() {
                if entry.path().extension().is_some_and(|extension| extension == "crdownload") {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        let _ = std::fs::remove_dir(&self.directory);
    }
}

async fn artifact(path: &Path, filename: String) -> io::Result<DownloadArtifact> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid has no arguments and no side effects.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != uid || metadata.nlink() != 1 || metadata.len() > MAX_DOWNLOAD {
        return Err(io::ErrorKind::InvalidData.into());
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    let mut reader = tokio::fs::File::from_std(file).take(MAX_DOWNLOAD + 1);
    let mut digest = blake3::Hasher::new();
    let mut buffer = vec![0; 32_768];
    let mut size = 0;
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
        size += count as u64;
    }
    if size > MAX_DOWNLOAD {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mime_type = match Path::new(&filename).extension().and_then(|extension| extension.to_str()) {
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("txt") => "text/plain",
        _ => "application/octet-stream",
    };
    Ok(DownloadArtifact {
        filename,
        mime_type: mime_type.into(),
        path: path.to_string_lossy().into_owned(),
        size_bytes: size,
        blake3_hex: digest.finalize().to_hex().to_string(),
    })
}

fn safe_name(raw: &str) -> String {
    let name = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let name = Sanitizer::sanitize_text(name, 256).0;
    if name.is_empty() || matches!(name.as_str(), "." | "..") {
        "download".into()
    } else {
        name
    }
}

fn valid_guid(guid: &str) -> bool {
    guid.len() == 36 && guid.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}

async fn remove(path: &Path) {
    let _ = tokio::fs::remove_file(path).await;
}

fn download_io(error: io::Error) -> BrowserError {
    let kind = error.kind();
    drop(error);
    BrowserError::Io(format!("could not initialize downloads ({kind})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_storage_requires_private_permissions_and_preserves_existing_entries() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("downloads");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            Downloads::new(&HostOptions {
                download_directory: Some(directory.clone()),
                ..HostOptions::default()
            })
            .is_err()
        );
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&directory, &link).unwrap();
        assert!(
            Downloads::new(&HostOptions {
                download_directory: Some(link.clone()),
                ..HostOptions::default()
            })
            .is_err()
        );
        let existing = directory.join("existing.crdownload");
        std::fs::write(&existing, b"existing file").unwrap();
        let downloads = Downloads::new(&HostOptions {
            download_directory: Some(directory.clone()),
            ..HostOptions::default()
        })
        .unwrap();
        assert_eq!(downloads.path(), directory);
        drop(downloads);
        assert!(existing.is_file());
    }
}
