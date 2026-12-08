use std::time::Duration;

use octoii_browser_core::BrowserError;
use reqwest::{Client, ClientBuilder, Response, StatusCode, Url, header::LOCATION, redirect::Policy};
use tokio::io::{AsyncWrite, AsyncWriteExt};

const MAX_REDIRECTS: usize = 5;

pub(super) fn client_builder() -> ClientBuilder {
    Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
}

pub(super) fn official_url(url: &Url) -> Result<(), BrowserError> {
    if url.scheme() == "https"
        && matches!(url.host_str(), Some("googlechromelabs.github.io" | "storage.googleapis.com"))
        && url.username().is_empty()
        && url.password().is_none()
        && url.port_or_known_default() == Some(443)
        && url.fragment().is_none()
    {
        Ok(())
    } else {
        Err(BrowserError::PolicyDenied(
            "Chromium downloads require an official HTTPS endpoint".into(),
        ))
    }
}

pub(super) async fn get(client: &Client, mut url: Url) -> Result<Response, BrowserError> {
    let mut remaining = MAX_REDIRECTS;
    loop {
        official_url(&url)?;
        let response = client.get(url.clone()).send().await.map_err(|_| unavailable())?;
        match response.status() {
            StatusCode::OK => return Ok(response),
            StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT => {
                if remaining == 0 {
                    return Err(BrowserError::PolicyDenied("Chromium download redirect limit reached".into()));
                }
                let target = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(invalid_redirect)?;
                url = url.join(target).map_err(|_| invalid_redirect())?;
                remaining -= 1;
            }
            status => {
                return Err(BrowserError::BackendUnavailable(format!(
                    "official Chromium download returned HTTP {status}"
                )));
            }
        }
    }
}

pub(super) async fn copy_limited(mut response: Response, mut output: impl AsyncWrite + Unpin, max_bytes: u64) -> Result<(), BrowserError> {
    if response.content_length().is_some_and(|length| length > max_bytes) {
        return Err(BrowserError::PayloadTooLarge);
    }
    let mut total = 0_u64;
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        let size = u64::try_from(chunk.len()).map_err(|_| BrowserError::PayloadTooLarge)?;
        total = total
            .checked_add(size)
            .filter(|&value| value <= max_bytes)
            .ok_or(BrowserError::PayloadTooLarge)?;
        output.write_all(&chunk).await.map_err(|_| download_io())?;
    }
    output.flush().await.map_err(|_| download_io())
}

pub(super) fn unavailable() -> BrowserError {
    BrowserError::BackendUnavailable("official Chromium download is unavailable".into())
}

pub(super) fn download_io() -> BrowserError {
    BrowserError::Io("could not store Chromium download".into())
}

fn invalid_redirect() -> BrowserError {
    BrowserError::PolicyDenied("invalid Chromium download redirect".into())
}
