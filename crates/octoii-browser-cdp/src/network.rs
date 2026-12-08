use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use octoii_browser_core::{BrowserError, OriginPolicy, Sanitizer};
use reqwest::{
    Method,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use serde_json::{Value, json};
use url::{Host, Url};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(12);
const BODY_LIMIT: usize = 8 * 1024 * 1024;

pub(crate) async fn resolve(policy: &OriginPolicy, url: &Url) -> Result<Vec<SocketAddr>, BrowserError> {
    if url.as_str() == "about:blank" {
        return Ok(Vec::new());
    }
    let port = url.port_or_known_default().ok_or(BrowserError::InvalidUrl)?;
    let addresses = match url.host() {
        Some(Host::Ipv4(ip)) => vec![SocketAddr::new(ip.into(), port)],
        Some(Host::Ipv6(ip)) => vec![SocketAddr::new(ip.into(), port)],
        Some(Host::Domain(domain)) => {
            let canonical = domain.trim_end_matches('.');
            if canonical == "localhost" || canonical.ends_with(".localhost") {
                vec![
                    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port),
                    SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port),
                ]
            } else {
                tokio::time::timeout(REQUEST_TIMEOUT, tokio::net::lookup_host((domain, port)))
                    .await
                    .map_err(|_| BrowserError::Timeout)?
                    .map_err(|_| BrowserError::PolicyDenied("could not resolve destination".into()))?
                    .collect()
            }
        }
        None => return Err(BrowserError::InvalidUrl),
    };
    let ips: Vec<_> = addresses.iter().map(SocketAddr::ip).collect();
    policy.check_resolved_ips(url, &ips)?;
    Ok(addresses)
}

pub(crate) async fn fulfill(policy: &OriginPolicy, paused: &Value) -> Result<Value, BrowserError> {
    let request = &paused["request"];
    let url = policy.check_url(request["url"].as_str().ok_or(BrowserError::InvalidUrl)?)?;
    let addresses = resolve(policy, &url).await?;
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(Host::Domain(domain)) = url.host() {
        builder = builder.resolve_to_addrs(domain, &addresses);
    }
    let client = builder.build().map_err(http_error)?;
    let method: Method = request["method"].as_str().unwrap_or_default().parse().map_err(http_error)?;
    if matches!(method, Method::CONNECT | Method::TRACE) {
        return Err(BrowserError::PolicyDenied("HTTP method is not allowed".into()));
    }
    let mut call = client.request(method, url.clone()).headers(request_headers(request));
    if request["hasPostData"] == true {
        call = call.body(request_body(request)?);
    }
    let mut response = call.send().await.map_err(http_error)?;
    let status = response.status();
    let mut headers = Vec::new();
    for (name, value) in response.headers() {
        let Ok(value) = value.to_str() else { continue };
        if omit_header(name.as_str()) {
            continue;
        }
        if name == reqwest::header::LOCATION && status.is_redirection() {
            let target = url.join(value).map_err(|_| BrowserError::InvalidUrl)?;
            let target = policy.check_url(target.as_str())?;
            resolve(policy, &target).await?;
        }
        headers.push(json!({"name": name.as_str(), "value": value}));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(http_error)? {
        if bytes.len() + chunk.len() > BODY_LIMIT {
            return Err(BrowserError::PayloadTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(json!({
        "requestId": paused["requestId"],
        "responseCode": status.as_u16(),
        "responseHeaders": headers,
        "body": STANDARD.encode(bytes),
    }))
}

fn request_headers(request: &Value) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in request["headers"].as_object().into_iter().flatten() {
        if omit_header(&name.to_ascii_lowercase()) || name.eq_ignore_ascii_case("host") {
            continue;
        }
        if let (Ok(name), Some(value)) = (HeaderName::from_bytes(name.as_bytes()), value.as_str())
            && let Ok(value) = HeaderValue::from_str(value)
        {
            headers.append(name, value);
        }
    }
    headers
}

fn request_body(request: &Value) -> Result<Vec<u8>, BrowserError> {
    if let Some(entries) = request["postDataEntries"].as_array() {
        let mut bytes = Vec::new();
        for entry in entries {
            let part = entry["bytes"]
                .as_str()
                .ok_or_else(|| BrowserError::Protocol("Chromium did not provide the request body".into()))?;
            bytes.extend(STANDARD.decode(part).map_err(http_error)?);
        }
        return Ok(bytes);
    }
    request["postData"]
        .as_str()
        .map(|text| text.as_bytes().to_vec())
        .ok_or_else(|| BrowserError::Protocol("Chromium did not provide the request body".into()))
}

fn omit_header(name: &str) -> bool {
    Sanitizer::is_sensitive_header(name)
        || matches!(
            name,
            "connection"
                | "proxy-connection"
                | "keep-alive"
                | "transfer-encoding"
                | "content-length"
                | "upgrade"
                | "te"
                | "trailer"
                | "alt-svc"
                | "accept-encoding"
        )
}

fn http_error(_: impl std::error::Error) -> BrowserError {
    BrowserError::Protocol("policy-checked HTTP request failed".into())
}
