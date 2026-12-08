use std::{
    fmt, io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use octoii_browser_core::{BrowserError, OriginPolicy};
use serde_json::{Value, json};
use subtle::ConstantTimeEq as _;
use tokio::{
    io::{self as tokio_io, AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream, lookup_host},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use url::{Host, Url};

const MAX_CONNECTIONS: usize = 128;
const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 256;
const MAX_CHUNK_LINE_BYTES: usize = 8192;
const MAX_INFORMATIONAL_RESPONSES: usize = 16;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Octoii\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const FORBIDDEN: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const CONNECTED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

pub(crate) struct EgressProxy {
    addr: SocketAddr,
    credentials: Arc<ProxyCredentials>,
    listener: JoinHandle<()>,
}

impl EgressProxy {
    pub(crate) async fn start(policy: Arc<OriginPolicy>) -> Result<Self, BrowserError> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|error| BrowserError::Io(format!("bind egress proxy: {error}")))?;
        let addr = listener
            .local_addr()
            .map_err(|error| BrowserError::Io(format!("read egress proxy address: {error}")))?;
        let credentials = Arc::new(ProxyCredentials::new(addr)?);
        let listener = tokio::spawn(listen(listener, policy, Arc::clone(&credentials)));
        Ok(Self {
            addr,
            credentials,
            listener,
        })
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn credentials(&self) -> Arc<ProxyCredentials> {
        Arc::clone(&self.credentials)
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

impl fmt::Debug for EgressProxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EgressProxy")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

pub(crate) struct ProxyCredentials {
    addr: SocketAddr,
    origin: String,
    username: String,
    password: String,
    basic_token: String,
}

impl ProxyCredentials {
    pub(crate) fn redact(&self, text: &str) -> String {
        text.replace(&self.basic_token, "[REDACTED]")
            .replace(&self.username, "[REDACTED]")
            .replace(&self.password, "[REDACTED]")
    }

    fn new(addr: SocketAddr) -> Result<Self, BrowserError> {
        let mut random = [0; 32];
        getrandom::fill(&mut random).map_err(|error| BrowserError::Io(format!("generate egress credentials: {error}")))?;
        let (username, password) = random.split_at(16);
        let username = URL_SAFE_NO_PAD.encode(username);
        let password = URL_SAFE_NO_PAD.encode(password);
        let basic_token = STANDARD.encode(format!("{username}:{password}"));
        Ok(Self {
            addr,
            origin: format!("http://{addr}"),
            username,
            password,
            basic_token,
        })
    }

    pub(crate) fn auth_response(&self, challenge: &Value) -> Value {
        if challenge["source"] == "Proxy"
            && challenge["origin"]
                .as_str()
                .is_some_and(|origin| origin.strip_suffix('/').unwrap_or(origin) == self.origin)
        {
            json!({ "response": "ProvideCredentials", "username": self.username, "password": self.password })
        } else {
            json!({ "response": "CancelAuth" })
        }
    }

    fn matches(&self, headers: &[httparse::Header<'_>]) -> bool {
        let Ok(Some(value)) = single_header(headers, "proxy-authorization") else {
            return false;
        };
        let mut parts = value.splitn(2, |byte| *byte == b' ');
        let (Some(scheme), Some(token)) = (parts.next(), parts.next()) else {
            return false;
        };
        scheme.eq_ignore_ascii_case(b"basic") && bool::from(token.trim_ascii_start().ct_eq(self.basic_token.as_bytes()))
    }
}

async fn listen(listener: TcpListener, policy: Arc<OriginPolicy>, credentials: Arc<ProxyCredentials>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let Ok((socket, _)) = result else { break };
                let policy = Arc::clone(&policy);
                let credentials = Arc::clone(&credentials);
                connections.spawn(async move { let _ = serve(socket, &policy, &credentials).await; });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn serve(socket: TcpStream, policy: &OriginPolicy, credentials: &ProxyCredentials) -> io::Result<()> {
    let mut client = BufReader::new(socket);
    let Ok(Ok(head)) = timeout(HEAD_TIMEOUT, read_head(&mut client)).await else {
        return client.write_all(BAD_REQUEST).await;
    };
    let (url, request) = match parse_request(&head, policy, credentials) {
        Ok(route) => route,
        Err(response) => return client.write_all(response).await,
    };
    drop(head);
    let mut upstream = match timeout(CONNECT_TIMEOUT, connect_pinned(policy, &url, credentials.addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(BrowserError::PolicyDenied(_))) => return client.write_all(FORBIDDEN).await,
        _ => return client.write_all(BAD_GATEWAY).await,
    };

    match request {
        Route::Tunnel => {
            client.write_all(CONNECTED).await?;
            tokio_io::copy_bidirectional(&mut client, &mut upstream).await?;
            Ok(())
        }
        Route::Http(request) => forward_http(client, upstream, request).await,
    }
}

async fn connect_pinned(policy: &OriginPolicy, url: &Url, proxy_addr: SocketAddr) -> Result<TcpStream, BrowserError> {
    let port = url.port_or_known_default().ok_or(BrowserError::InvalidUrl)?;
    let addresses = match url.host().ok_or(BrowserError::InvalidUrl)? {
        Host::Ipv4(ip) => vec![SocketAddr::new(ip.into(), port)],
        Host::Ipv6(ip) => vec![SocketAddr::new(ip.into(), port)],
        Host::Domain(domain) => {
            let canonical = domain.trim_end_matches('.');
            if canonical == "localhost" || canonical.ends_with(".localhost") {
                vec![
                    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
                    SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port),
                ]
            } else {
                lookup_host((domain, port))
                    .await
                    .map_err(|_| BrowserError::Io("resolve egress destination".into()))?
                    .collect()
            }
        }
    };
    let ips: Vec<_> = addresses.iter().map(SocketAddr::ip).collect();
    policy.check_resolved_ips(url, &ips)?;
    if addresses
        .iter()
        .any(|address| SocketAddr::new(address.ip().to_canonical(), address.port()) == proxy_addr)
    {
        return Err(BrowserError::PolicyDenied("egress destination is the proxy itself".into()));
    }
    TcpStream::connect(addresses.as_slice())
        .await
        .map_err(|_| BrowserError::Io("connect to egress destination".into()))
}

enum Route {
    Tunnel,
    Http(HttpRequest),
}

struct HttpRequest {
    head: Vec<u8>,
    body: Framing,
    response_to: ResponseTo,
}

#[derive(Clone, Copy)]
enum ResponseTo {
    Head,
    OtherMethod,
}

fn parse_request(head: &[u8], policy: &OriginPolicy, credentials: &ProxyCredentials) -> Result<(Url, Route), &'static [u8]> {
    let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut fields);
    if request.parse(head).ok() != Some(httparse::Status::Complete(head.len())) {
        return Err(BAD_REQUEST);
    }
    if !credentials.matches(request.headers) {
        return Err(AUTH_REQUIRED);
    }
    let (Some(method), Some(target), Some(1)) = (request.method, request.path, request.version) else {
        return Err(BAD_REQUEST);
    };
    let supplied_host = single_header(request.headers, "host")
        .ok()
        .flatten()
        .and_then(|value| str::from_utf8(value).ok())
        .and_then(Authority::parse)
        .ok_or(BAD_REQUEST)?;
    let headers = Headers::parse(request.headers).map_err(|_| BAD_REQUEST)?;
    if method == "CONNECT" {
        let authority = Authority::parse(target).ok_or(BAD_REQUEST)?;
        let port = authority.port.ok_or(BAD_REQUEST)?;
        if !authority.matches(supplied_host, port) || !matches!(headers.framing, Framing::None | Framing::Length(0)) {
            return Err(BAD_REQUEST);
        }
        let url = policy.check_tunnel_target(authority.host, port).map_err(|_| FORBIDDEN)?;
        return Ok((url, Route::Tunnel));
    }
    if method.eq_ignore_ascii_case("CONNECT") || method.eq_ignore_ascii_case("TRACE") {
        return Err(BAD_REQUEST);
    }

    let absolute = target.strip_prefix("http://").ok_or(BAD_REQUEST)?;
    let path_start = absolute.find(['/', '?']).unwrap_or(absolute.len());
    let (raw_authority, path) = absolute.split_at(path_start);
    let authority = Authority::parse(raw_authority).ok_or(BAD_REQUEST)?;
    if !authority.matches(supplied_host, 80) || !path.bytes().all(|byte| byte.is_ascii_graphic() && !b"#\\".contains(&byte)) {
        return Err(BAD_REQUEST);
    }
    let url = policy.check_url(target).map_err(|_| FORBIDDEN)?;
    let slash = if path.starts_with('/') { "" } else { "/" };
    let mut head = format!("{method} {slash}{path} HTTP/1.1\r\nHost: {raw_authority}\r\n").into_bytes();
    headers.write_forwarded(&mut head);
    headers.framing.write_header(&mut head);
    head.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok((
        url,
        Route::Http(HttpRequest {
            head,
            body: headers.framing,
            response_to: if method == "HEAD" {
                ResponseTo::Head
            } else {
                ResponseTo::OtherMethod
            },
        }),
    ))
}

#[derive(Clone, Copy)]
struct Authority<'a> {
    host: &'a str,
    port: Option<u16>,
}

impl<'a> Authority<'a> {
    fn parse(value: &'a str) -> Option<Self> {
        let (host, suffix) = if value.starts_with('[') {
            let end = value.find(']')?;
            value[1..end].parse::<Ipv6Addr>().ok()?;
            value.split_at(end + 1)
        } else {
            let end = value.find(':').unwrap_or(value.len());
            let (host, suffix) = value.split_at(end);
            if host.is_empty() || !host.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)) {
                return None;
            }
            (host, suffix)
        };
        let port = if suffix.is_empty() {
            None
        } else {
            let digits = suffix.strip_prefix(':')?;
            if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            Some(digits.parse().ok().filter(|port| *port != 0)?)
        };
        Some(Self { host, port })
    }

    fn matches(self, other: Self, default_port: u16) -> bool {
        self.host.eq_ignore_ascii_case(other.host) && self.port.unwrap_or(default_port) == other.port.unwrap_or(default_port)
    }
}

struct Headers<'a> {
    fields: &'a [httparse::Header<'a>],
    connection_options: Vec<&'a [u8]>,
    framing: Framing,
}

impl<'a> Headers<'a> {
    fn parse(fields: &'a [httparse::Header<'a>]) -> io::Result<Self> {
        let mut connection_options = Vec::new();
        for field in fields {
            if field.name.eq_ignore_ascii_case("connection") || field.name.eq_ignore_ascii_case("proxy-connection") {
                for option in field.value.split(|byte| *byte == b',').map(<[u8]>::trim_ascii) {
                    if connection_options.len() == MAX_HEADERS
                        || option.is_empty()
                        || !option.iter().copied().all(is_token)
                        || [b"host".as_slice(), b"content-length", b"transfer-encoding"]
                            .iter()
                            .any(|name| option.eq_ignore_ascii_case(name))
                    {
                        return Err(invalid_message());
                    }
                    connection_options.push(option);
                }
            }
        }
        let framing = match (
            single_header(fields, "content-length")?,
            single_header(fields, "transfer-encoding")?,
        ) {
            (None, None) => Framing::None,
            (Some(value), None) if value.iter().all(u8::is_ascii_digit) => {
                let length = str::from_utf8(value)
                    .ok()
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(invalid_message)?;
                Framing::Length(length)
            }
            (None, Some(value)) if value.eq_ignore_ascii_case(b"chunked") => Framing::Chunked,
            _ => return Err(invalid_message()),
        };
        Ok(Self {
            fields,
            connection_options,
            framing,
        })
    }

    fn write_forwarded(&self, head: &mut Vec<u8>) {
        const REPLACED_OR_HOP_HEADERS: &[&str] = &[
            "connection",
            "content-length",
            "host",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authentication-info",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ];
        for field in self.fields {
            if REPLACED_OR_HOP_HEADERS.iter().any(|name| field.name.eq_ignore_ascii_case(name))
                || self
                    .connection_options
                    .iter()
                    .any(|name| field.name.as_bytes().eq_ignore_ascii_case(name))
            {
                continue;
            }
            head.extend_from_slice(field.name.as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(field.value);
            head.extend_from_slice(b"\r\n");
        }
    }
}

fn single_header<'a>(fields: &[httparse::Header<'a>], name: &str) -> io::Result<Option<&'a [u8]>> {
    let mut matches = fields.iter().filter(|field| field.name.eq_ignore_ascii_case(name));
    let value = matches.next().map(|field| field.value);
    if matches.next().is_some() {
        return Err(invalid_message());
    }
    Ok(value)
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte)
}

#[derive(Clone, Copy)]
enum Framing {
    None,
    Length(u64),
    Chunked,
    CloseDelimited,
}

impl Framing {
    fn write_header(self, head: &mut Vec<u8>) {
        match self {
            Self::Length(length) => head.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes()),
            Self::Chunked => head.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
            Self::None | Self::CloseDelimited => {}
        }
    }

    async fn forward(self, reader: &mut (impl AsyncBufRead + Unpin), writer: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        match self {
            Self::None => {}
            Self::Length(length) => copy_exact(reader, writer, length).await?,
            Self::Chunked => forward_chunks(reader, writer).await?,
            Self::CloseDelimited => {
                tokio_io::copy(reader, writer).await?;
            }
        }
        Ok(())
    }
}

async fn copy_exact(reader: &mut (impl AsyncBufRead + Unpin), writer: &mut (impl AsyncWrite + Unpin), length: u64) -> io::Result<()> {
    if tokio_io::copy(&mut reader.take(length), writer).await? != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

async fn forward_chunks(reader: &mut (impl AsyncBufRead + Unpin), writer: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        read_crlf_line(reader, &mut line, MAX_CHUNK_LINE_BYTES).await?;
        if !line[0].is_ascii_hexdigit() {
            return Err(invalid_message());
        }
        let httparse::Status::Complete((end, length)) = httparse::parse_chunk_size(&line).map_err(|_| invalid_message())? else {
            return Err(invalid_message());
        };
        if end != line.len() {
            return Err(invalid_message());
        }
        if length == 0 {
            // Consume the trailer block without forwarding fields that could change message semantics.
            {
                let trailers = read_fields(reader).await?;
                let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
                if !matches!(httparse::parse_headers(&trailers, &mut fields), Ok(httparse::Status::Complete((end, _))) if end == trailers.len())
                {
                    return Err(invalid_message());
                }
            }
            return writer.write_all(b"0\r\n\r\n").await;
        }
        // Emit a canonical size and no chunk extensions. Never forward bytes past this chunk.
        writer.write_all(format!("{length:x}\r\n").as_bytes()).await?;
        copy_exact(reader, writer, length).await?;
        let mut suffix = [0; 2];
        reader.read_exact(&mut suffix).await?;
        if suffix != *b"\r\n" {
            return Err(invalid_message());
        }
        writer.write_all(&suffix).await?;
    }
}

async fn forward_http(client: BufReader<TcpStream>, upstream: TcpStream, request: HttpRequest) -> io::Result<()> {
    let (client_read, mut client_write) = tokio_io::split(client);
    let mut client_read = BufReader::new(client_read);
    let (upstream_read, mut upstream_write) = upstream.into_split();
    upstream_write.write_all(&request.head).await?;
    drop(request.head);
    let upload = request.body.forward(&mut client_read, &mut upstream_write);
    let download = forward_response(BufReader::new(upstream_read), &mut client_write, request.response_to);
    tokio::pin!(upload, download);
    tokio::select! {
        result = &mut upload => {
            result?;
            download.await
        }
        result = &mut download => result,
    }
}

async fn forward_response(
    mut upstream: impl AsyncBufRead + Unpin,
    client: &mut (impl AsyncWrite + Unpin),
    response_to: ResponseTo,
) -> io::Result<()> {
    for informational_count in 0..=MAX_INFORMATIONAL_RESPONSES {
        let Ok(response) = read_head(&mut upstream).await.and_then(|head| parse_response(&head, response_to)) else {
            return client.write_all(BAD_GATEWAY).await;
        };
        if let Some(body) = response.body {
            client.write_all(&response.head).await?;
            return body.forward(&mut upstream, client).await;
        }
        if informational_count == MAX_INFORMATIONAL_RESPONSES {
            break;
        }
        client.write_all(&response.head).await?;
    }
    client.write_all(BAD_GATEWAY).await
}

struct Response {
    head: Vec<u8>,
    body: Option<Framing>,
}

fn parse_response(head: &[u8], response_to: ResponseTo) -> io::Result<Response> {
    let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut response = httparse::Response::new(&mut fields);
    if response.parse(head).ok() != Some(httparse::Status::Complete(head.len())) {
        return Err(invalid_message());
    }
    let code = response.code.filter(|code| (100..600).contains(code)).ok_or_else(invalid_message)?;
    let headers = Headers::parse(response.headers)?;
    let informational = code < 200;
    if code == 101 || ((informational || code == 204) && !matches!(headers.framing, Framing::None)) {
        return Err(invalid_message());
    }
    let mut head = format!("HTTP/1.1 {code} {}\r\n", response.reason.unwrap_or_default()).into_bytes();
    headers.write_forwarded(&mut head);
    headers.framing.write_header(&mut head);
    if !informational {
        head.extend_from_slice(b"Connection: close\r\n");
    }
    head.extend_from_slice(b"\r\n");
    let body = if matches!(response_to, ResponseTo::Head) || matches!(code, 204 | 304) {
        Framing::None
    } else {
        match headers.framing {
            Framing::None => Framing::CloseDelimited,
            framing => framing,
        }
    };
    Ok(Response {
        head,
        body: (!informational).then_some(body),
    })
}

async fn read_head(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read_crlf_line(reader, &mut bytes, MAX_HEAD_BYTES).await?;
    if bytes == b"\r\n" {
        return Err(invalid_message());
    }
    read_fields_into(reader, &mut bytes).await?;
    Ok(bytes)
}

async fn read_fields(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read_fields_into(reader, &mut bytes).await?;
    Ok(bytes)
}

async fn read_fields_into(reader: &mut (impl AsyncBufRead + Unpin), bytes: &mut Vec<u8>) -> io::Result<()> {
    loop {
        let start = bytes.len();
        read_crlf_line(reader, bytes, MAX_HEAD_BYTES - start).await?;
        if bytes[start..] == *b"\r\n" {
            return Ok(());
        }
    }
}

async fn read_crlf_line(reader: &mut (impl AsyncBufRead + Unpin), bytes: &mut Vec<u8>, limit: usize) -> io::Result<()> {
    let start = bytes.len();
    reader.take(limit as u64).read_until(b'\n', bytes).await?;
    if bytes[start..].strip_suffix(b"\r\n").is_none_or(|line| line.contains(&b'\r')) {
        return Err(invalid_message());
    }
    Ok(())
}

fn invalid_message() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_TIMEOUT: Duration = Duration::from_secs(3);
    const NO_DIAL_TIMEOUT: Duration = Duration::from_millis(100);

    async fn upstream_listener() -> TcpListener {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
    }

    async fn allow_upstream(listener: &TcpListener) -> EgressProxy {
        let mut policy = OriginPolicy::default();
        policy.allowed_loopback_ports.insert(listener.local_addr().unwrap().port());
        EgressProxy::start(Arc::new(policy)).await.unwrap()
    }

    async fn exchange(proxy: &EgressProxy, request: &str) -> Vec<u8> {
        timeout(TEST_TIMEOUT, async {
            let mut client = TcpStream::connect(proxy.addr()).await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            response
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn proxy_credentials_are_scoped_to_the_current_proxy_origin() {
        let proxy = EgressProxy::start(Arc::new(OriginPolicy::default())).await.unwrap();
        let other = EgressProxy::start(Arc::new(OriginPolicy::default())).await.unwrap();
        let credentials = proxy.credentials();
        assert_eq!(proxy.addr().ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(credentials.basic_token, other.credentials().basic_token);
        for origin in [credentials.origin.clone(), format!("{}/", credentials.origin)] {
            let response = credentials.auth_response(&json!({"source": "Proxy", "origin": origin}));
            assert_eq!(response["response"], "ProvideCredentials");
            let pair = format!(
                "{}:{}",
                response["username"].as_str().unwrap(),
                response["password"].as_str().unwrap()
            );
            assert_eq!(STANDARD.encode(pair), credentials.basic_token);
        }
        for challenge in [
            json!({"source": "Server", "origin": credentials.origin}),
            json!({"source": "Proxy", "origin": other.credentials().origin}),
            json!({"source": "Proxy", "origin": format!("http://localhost:{}", proxy.addr().port())}),
            json!({"source": "Proxy", "origin": format!("https://{}", proxy.addr())}),
            json!({"source": "Proxy", "origin": format!("{}/?q", credentials.origin)}),
            json!({"source": "Proxy"}),
            Value::Null,
        ] {
            assert_eq!(credentials.auth_response(&challenge), json!({"response": "CancelAuth"}));
        }
    }

    #[tokio::test]
    async fn rejects_unauthenticated_and_disallowed_destinations_before_dial() {
        let listener = upstream_listener().await;
        let host = listener.local_addr().unwrap();
        let allowed = allow_upstream(&listener).await;
        let denied = EgressProxy::start(Arc::new(OriginPolicy::default())).await.unwrap();

        for start_line in [format!("GET http://{host}/ HTTP/1.1"), format!("CONNECT {host} HTTP/1.1")] {
            for auth in [
                String::new(),
                "Proxy-Authorization: Basic wrong\r\n".into(),
                format!(
                    "Proxy-Authorization: Basic {}\r\nProxy-Authorization: Basic {}\r\n",
                    allowed.credentials().basic_token,
                    allowed.credentials().basic_token
                ),
            ] {
                assert_eq!(
                    exchange(&allowed, &format!("{start_line}\r\nHost: {host}\r\n{auth}\r\n")).await,
                    AUTH_REQUIRED
                );
            }
            let auth = &denied.credentials().basic_token;
            assert_eq!(
                exchange(
                    &denied,
                    &format!("{start_line}\r\nHost: {host}\r\nProxy-Authorization: Basic {auth}\r\n\r\n")
                )
                .await,
                FORBIDDEN
            );
        }
        assert!(timeout(NO_DIAL_TIMEOUT, listener.accept()).await.is_err());
    }

    #[tokio::test]
    async fn rejects_ambiguous_request_heads_before_dial() {
        let listener = upstream_listener().await;
        let proxy = allow_upstream(&listener).await;
        let host = listener.local_addr().unwrap();
        let auth = &proxy.credentials().basic_token;

        for header in [
            "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
            "Content-Length: 0\r\nContent-Length: 0\r\n",
            "Content-Length: 0, 0\r\n",
            "Transfer-Encoding: gzip, chunked\r\n",
            "Connection: Content-Length\r\n",
            "Host: other.test\r\n",
            "X-Invalid: example\n",
        ] {
            let request = format!("POST http://{host}/ HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {auth}\r\n{header}\r\n");
            assert_eq!(exchange(&proxy, &request).await, BAD_REQUEST, "{header:?}");
        }
        for target in [format!("http://@{host}/"), format!("http://{host}/#fragment"), "/relative".into()] {
            let request = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {auth}\r\n\r\n");
            assert_eq!(exchange(&proxy, &request).await, BAD_REQUEST, "{target}");
        }
        assert!(timeout(NO_DIAL_TIMEOUT, listener.accept()).await.is_err());
    }

    #[tokio::test]
    async fn forwards_one_http_exchange_with_session_headers_and_exact_length() {
        timeout(TEST_TIMEOUT, async {
            let listener = upstream_listener().await;
            let proxy = allow_upstream(&listener).await;
            let authority = format!("localhost:{}", listener.local_addr().unwrap().port());
            let auth = &proxy.credentials().basic_token;
            let request = format!(
                "POST http://{authority}/path?a[]=b HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {auth}\r\nProxy-Connection: keep-alive\r\nConnection: X-Hop\r\nX-Hop: drop\r\nCookie: sid=secret\r\nAuthorization: Bearer session\r\nX-CSRF-Token: token\r\nContent-Length: 4\r\n\r\ndataGET /ignored HTTP/1.1\r\n\r\n"
            );
            let origin = async {
                let (upstream, _) = listener.accept().await.unwrap();
                let mut upstream = BufReader::new(upstream);
                let head = read_head(&mut upstream).await.unwrap();
                let head = str::from_utf8(&head).unwrap();
                assert_eq!(
                    head,
                    format!(
                        "POST /path?a[]=b HTTP/1.1\r\nHost: {authority}\r\nCookie: sid=secret\r\nAuthorization: Bearer session\r\nX-CSRF-Token: token\r\nContent-Length: 4\r\nConnection: close\r\n\r\n"
                    )
                );
                let mut body = [0; 4];
                upstream.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"data");
                if let Ok(Ok(data)) = timeout(NO_DIAL_TIMEOUT, upstream.fill_buf()).await {
                    assert_eq!(data, b"");
                }
                upstream
                    .write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=new\r\nSet-Cookie: color=blue\r\nProxy-Authenticate: Basic\r\nConnection: X-Hop, keep-alive\r\nX-Hop: drop\r\nContent-Length: 2\r\n\r\nokignored")
                    .await
                    .unwrap();
            };
            let (response, ()) = tokio::join!(exchange(&proxy, &request), origin);
            assert_eq!(
                response,
                b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=new\r\nSet-Cookie: color=blue\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rejects_ambiguous_upstream_framing() {
        timeout(TEST_TIMEOUT, async {
            let listener = upstream_listener().await;
            let proxy = allow_upstream(&listener).await;
            let host = listener.local_addr().unwrap();
            let auth = &proxy.credentials().basic_token;
            let request = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {auth}\r\n\r\n");
            let origin = async {
                let (upstream, _) = listener.accept().await.unwrap();
                let mut upstream = BufReader::new(upstream);
                read_head(&mut upstream).await.unwrap();
                upstream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
                    .await
                    .unwrap();
            };
            let (response, ()) = tokio::join!(exchange(&proxy, &request), origin);
            assert_eq!(response, BAD_GATEWAY);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn streams_chunked_upload_and_sse_without_forwarding_trailers() {
        timeout(TEST_TIMEOUT, async {
            let listener = upstream_listener().await;
            let proxy = allow_upstream(&listener).await;
            let host = listener.local_addr().unwrap();
            let auth = &proxy.credentials().basic_token;
            let (first_event_seen, first_event) = tokio::sync::oneshot::channel();
            let origin = async {
                let (upstream, _) = listener.accept().await.unwrap();
                let mut upstream = BufReader::new(upstream);
                let head = read_head(&mut upstream).await.unwrap();
                assert!(str::from_utf8(&head).unwrap().contains("Transfer-Encoding: chunked\r\n"));
                upstream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
                let mut body = [0; 14];
                upstream.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"4\r\ndata\r\n0\r\n\r\n");
                upstream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nTrailer: X-Discard\r\n\r\n9\r\ndata: 1\n\n\r\n")
                    .await
                    .unwrap();
                first_event.await.unwrap();
                upstream.write_all(b"9\r\ndata: 2\n\n\r\n0\r\nX-Discard: trailer\r\n\r\n").await.unwrap();
            };
            let browser = async {
                let mut client = BufReader::new(TcpStream::connect(proxy.addr()).await.unwrap());
                let head = format!(
                    "POST http://{host}/events HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {auth}\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n"
                );
                client.write_all(head.as_bytes()).await.unwrap();
                assert_eq!(read_head(&mut client).await.unwrap(), b"HTTP/1.1 100 Continue\r\n\r\n");
                client.write_all(b"04;ext=x\r\ndata\r\n0\r\nX-Discard: trailer\r\n\r\n").await.unwrap();
                let head = read_head(&mut client).await.unwrap();
                assert_eq!(
                    head,
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                );
                let mut body = [0; 14];
                client.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"9\r\ndata: 1\n\n\r\n");
                first_event_seen.send(()).unwrap();
                let mut rest = Vec::new();
                client.read_to_end(&mut rest).await.unwrap();
                assert_eq!(rest, b"9\r\ndata: 2\n\n\r\n0\r\n\r\n");
            };
            tokio::join!(origin, browser);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn connect_relays_already_buffered_bytes_and_upstream_reply() {
        timeout(TEST_TIMEOUT, async {
            let listener = upstream_listener().await;
            let proxy = allow_upstream(&listener).await;
            let host = listener.local_addr().unwrap();
            let auth = &proxy.credentials().basic_token;
            let origin = async {
                let (mut upstream, _) = listener.accept().await.unwrap();
                let mut message = [0; 4];
                upstream.read_exact(&mut message).await.unwrap();
                assert_eq!(&message, b"ping");
                upstream.write_all(b"pong").await.unwrap();
                upstream.shutdown().await.unwrap();
            };
            let browser = async {
                let mut client = BufReader::new(TcpStream::connect(proxy.addr()).await.unwrap());
                let request = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {auth}\r\n\r\nping");
                client.write_all(request.as_bytes()).await.unwrap();
                assert_eq!(read_head(&mut client).await.unwrap(), CONNECTED);
                let mut response = Vec::new();
                client.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"pong");
            };
            tokio::join!(origin, browser);
        })
        .await
        .unwrap();
    }
}
