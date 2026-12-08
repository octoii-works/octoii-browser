use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use octoii_browser_core::{
    BrowserError, BrowserHandle, DiagnosticsBatch, DownloadArtifact, HandoffState, ObserveRequest, ObserveView, PageView,
    ScreenshotArtifact, ScreenshotMode, ViewportMetrics,
};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    ScreenshotPolicy,
    private_fs::{check_directory, private_directory, private_file, temporary_file},
    response::{Budget, format_error, success},
};

#[derive(Debug)]
pub(crate) struct Screenshots {
    directory: Option<PathBuf>,
    policy: ScreenshotPolicy,
}

impl Screenshots {
    pub(crate) fn new(directory: Option<&Path>, policy: Option<ScreenshotPolicy>) -> Result<Self, BrowserError> {
        if directory.is_none() && policy.is_some() {
            return Err(BrowserError::PolicyDenied("screenshot policy requires artifact_dir".into()));
        }
        let directory = directory
            .map(private_directory)
            .transpose()
            .map_err(|error| artifact_io(error.kind()))?;
        if directory.as_ref().is_some_and(|path| path.to_str().is_none()) {
            return Err(BrowserError::PolicyDenied("artifact directory path must be UTF-8".into()));
        }
        Ok(Self {
            directory,
            policy: policy.unwrap_or(ScreenshotPolicy::FileOnly),
        })
    }

    pub(crate) fn prepare(&self, request: &mut ObserveRequest) -> Result<(), BrowserError> {
        request.validate()?;
        let Some(screenshot) = &mut request.screenshot else {
            return Ok(());
        };
        let mode = match (self.directory.is_some(), self.policy, screenshot.mode) {
            (false, _, Some(ScreenshotMode::File)) => return Err(BrowserError::PolicyDenied("artifact_dir is not configured".into())),
            (false, _, _) | (true, ScreenshotPolicy::PreferFile, Some(ScreenshotMode::Inline)) => ScreenshotMode::Inline,
            (true, ScreenshotPolicy::FileOnly, Some(ScreenshotMode::Inline)) => {
                return Err(BrowserError::PolicyDenied("inline screenshots are disabled".into()));
            }
            (true, _, _) => ScreenshotMode::File,
        };
        screenshot.mode = Some(mode);
        Ok(())
    }

    pub(crate) async fn output(
        &self,
        page: PageView,
        request: ObserveRequest,
        budget: Budget,
        summary: &str,
    ) -> Result<Value, BrowserError> {
        let (screenshot, image) = match (page.screenshot, request.screenshot) {
            (Some(screenshot), Some(request)) => {
                if screenshot.format != request.format {
                    return Err(BrowserError::Protocol("screenshot format differs from request".into()));
                }
                let mode = request.mode.ok_or_else(format_error)?;
                if mode == ScreenshotMode::Inline && screenshot.image_bytes.len().div_ceil(3).saturating_mul(4) > budget.bytes() {
                    return Err(BrowserError::PayloadTooLarge);
                }
                let directory = self.directory.clone();
                tokio::task::spawn_blocking(move || {
                    let verified = ScreenshotArtifact::decode(screenshot.format, screenshot.image_bytes, request.max_bytes)?;
                    if verified.blake3_hex != screenshot.blake3_hex
                        || verified.mime_type != screenshot.mime_type
                        || (verified.width, verified.height) != (screenshot.width, screenshot.height)
                    {
                        return Err(BrowserError::Protocol("screenshot metadata does not match its bytes".into()));
                    }
                    project_screenshot(verified, mode, directory.as_deref())
                })
                .await
                .map_err(|_| format_error())??
            }
            (None, _) => (None, None),
            (Some(_), None) => return Err(BrowserError::Protocol("unexpected screenshot".into())),
        };

        let output = ObserveOutput {
            handle: page.handle,
            url: page.url,
            title: page.title,
            epoch: page.epoch,
            viewport: page.viewport,
            view: page.view,
            content: page.content,
            content_truncated: page.content_truncated,
            diagnostics_truncated: page.diagnostics_truncated,
            screenshot,
            downloads: page.downloads,
            diagnostics: page.diagnostics,
            next_diag_cursor: page.next_diag_cursor,
            handoff: page.handoff,
        };
        let mut response = success(summary, output)?;
        if let Some(image) = image {
            response["content"].as_array_mut().ok_or_else(format_error)?.push(image);
        }
        fit_observation(response, budget)
    }
}

#[derive(JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObserveOutput {
    handle: BrowserHandle,
    url: String,
    title: String,
    epoch: u64,
    viewport: ViewportMetrics,
    view: ObserveView,
    content: Option<String>,
    content_truncated: bool,
    diagnostics_truncated: bool,
    screenshot: Option<ScreenshotMeta>,
    downloads: Vec<DownloadArtifact>,
    diagnostics: DiagnosticsBatch,
    next_diag_cursor: u64,
    handoff: Option<HandoffState>,
}

#[derive(JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
struct ScreenshotMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    mime_type: String,
    width: u32,
    height: u32,
    byte_len: usize,
    blake3_hex: String,
}

fn project_screenshot(
    screenshot: ScreenshotArtifact,
    mode: ScreenshotMode,
    directory: Option<&Path>,
) -> Result<(Option<ScreenshotMeta>, Option<Value>), BrowserError> {
    let (path, image) = match mode {
        ScreenshotMode::File => {
            let path = write_artifact(directory.ok_or_else(format_error)?, &screenshot).map_err(|error| artifact_io(error.kind()))?;
            (Some(path.into_os_string().into_string().map_err(|_| format_error())?), None)
        }
        ScreenshotMode::Inline => (
            None,
            Some(json!({"type":"image","data":STANDARD.encode(&screenshot.image_bytes),"mimeType":screenshot.mime_type})),
        ),
    };
    Ok((
        Some(ScreenshotMeta {
            path,
            mime_type: screenshot.mime_type,
            width: screenshot.width,
            height: screenshot.height,
            byte_len: screenshot.image_bytes.len(),
            blake3_hex: screenshot.blake3_hex,
        }),
        image,
    ))
}

fn write_artifact(directory: &Path, screenshot: &ScreenshotArtifact) -> io::Result<PathBuf> {
    check_directory(directory)?;
    let target = directory.join(format!("{}.{}", screenshot.blake3_hex, screenshot.format.suffix()));
    match verify_artifact(&target, screenshot) {
        Ok(()) => return Ok(target),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let mut temporary = temporary_file(directory)?;
    temporary.write_all(&screenshot.image_bytes)?;
    temporary.as_file().sync_all()?;
    match temporary.persist_noclobber(&target) {
        Ok(_) => Ok(target),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            // Another observer committed this digest while we staged it.
            verify_artifact(&target, screenshot)?;
            Ok(target)
        }
        Err(error) => Err(error.error),
    }
}

fn verify_artifact(path: &Path, screenshot: &ScreenshotArtifact) -> io::Result<()> {
    let file = private_file(path, OpenOptions::new().read(true))?;
    let expected = screenshot.image_bytes.len() as u64;
    let mut bytes = Vec::new();
    if file.metadata()?.len() == expected {
        file.take(expected + 1).read_to_end(&mut bytes)?;
        if bytes == screenshot.image_bytes {
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "artifact contents differ from their digest",
    ))
}

fn artifact_io(kind: io::ErrorKind) -> BrowserError {
    BrowserError::Io(format!("screenshot artifact storage: {kind}"))
}

fn fit_observation(mut response: Value, budget: Budget) -> Result<Value, BrowserError> {
    if budget.fits(&response)? {
        return Ok(response);
    }
    let structured = &mut response["structuredContent"];
    let empty = serde_json::to_value(DiagnosticsBatch::default()).map_err(|_| format_error())?;
    if structured["diagnostics"] != empty {
        structured["diagnostics"] = empty;
        structured["diagnostics_truncated"] = json!(true);
        if budget.fits(&response)? {
            return Ok(response);
        }
    }

    let structured = &mut response["structuredContent"];
    let Value::String(content) = structured["content"].take() else {
        return Err(BrowserError::PayloadTooLarge);
    };
    structured["content"] = json!("");
    structured["content_truncated"] = json!(true);
    let remaining = budget.remaining(&response)?.ok_or(BrowserError::PayloadTooLarge)?;
    let mut escaped_bytes = 0;
    let mut end = 0;
    for ch in content.chars() {
        escaped_bytes += match ch {
            '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
            '\u{0}'..='\u{1f}' => 6,
            _ => ch.len_utf8(),
        };
        if escaped_bytes > remaining {
            break;
        }
        end += ch.len_utf8();
    }
    response["structuredContent"]["content"] = json!(&content[..end]);
    Ok(response)
}
