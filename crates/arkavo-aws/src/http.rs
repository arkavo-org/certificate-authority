//! Minimal blocking HTTP/1.1 + rustls TLS transport for AWS JSON RPC APIs
//! and the local EKS Pod Identity agent.
//!
//! Design properties:
//! - Uses `std::net::TcpStream` + `rustls::StreamOwned` so synchronous `Signer`
//!   and `HighWaterMarkStore` trait implementations work cleanly inside both
//!   multi-threaded Tokio runtimes (`arkavo-ca`, `activity-mtcd`) and plain
//!   synchronous CLIs (`arkavo-mtc-ctl`) without nested-runtime deadlocks.
//! - Enforces HTTPS with Amazon Trust Services roots (or explicit CA bundle)
//!   for every AWS API call. Plain HTTP is permitted ONLY for loopback / EKS
//!   Pod Identity link-local endpoints (`169.254.170.23`, `fd00:ec2::23`).
//! - Reuses a single persistent keep-alive TLS stream behind a `Mutex` with
//!   transparent one-shot reconnect on stale EOF, strict socket timeouts, and
//!   strict 1 MiB response size cap.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::AwsError;
use crate::creds::CredentialProvider;
use crate::roots::{amazon_trust_services_roots, root_store_from_pem_file};
use crate::sigv4::{SigV4Timestamp, sign_request};

/// Hard cap on AWS HTTP response body bytes (1 MiB).
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Hard cap on HTTP status + headers block (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum HTTP header lines accepted in a single response.
const MAX_HEADER_LINES: usize = 128;
/// Default request timeout when unspecified.
pub const DEFAULT_AWS_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum number of retry attempts on transient network / throttling / 5xx errors.
const MAX_ATTEMPTS: usize = 3;

/// Parsed HTTP(S) endpoint URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpEndpoint {
    pub(crate) https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
    pub(crate) query: String,
}

impl HttpEndpoint {
    /// Parses a strict `https://` AWS service endpoint URL.
    ///
    /// # Errors
    ///
    /// Fails closed on non-HTTPS URLs, missing host, credentials in URL, or fragments.
    pub fn parse_aws_https(url: &str) -> Result<Self, AwsError> {
        let ep = Self::parse_raw(url)?;
        if !ep.https {
            return Err(AwsError::Config(
                "AWS service endpoint URL must use https://".to_owned(),
            ));
        }
        Ok(ep)
    }

    /// Parses an EKS Pod Identity agent URL, strictly allowing ONLY
    /// `169.254.170.23`, `[fd00:ec2::23]`, `127.0.0.1`, `[::1]`, or `localhost`.
    ///
    /// # Errors
    ///
    /// Fails closed on any other host (including EC2 IMDS `169.254.169.254`).
    pub fn parse_pod_identity(url: &str) -> Result<Self, AwsError> {
        let ep = Self::parse_raw(url)?;
        let allowed = matches!(
            ep.host.as_str(),
            "169.254.170.23" | "fd00:ec2::23" | "127.0.0.1" | "::1" | "localhost"
        );
        if !allowed {
            return Err(AwsError::Credentials(format!(
                "refusing disallowed Pod Identity host '{}'",
                ep.host
            )));
        }
        Ok(ep)
    }

    fn parse_raw(url: &str) -> Result<Self, AwsError> {
        let trimmed = url.trim();
        if trimmed.contains('#') || trimmed.contains('\r') || trimmed.contains('\n') {
            return Err(AwsError::Config(
                "endpoint URL contains forbidden characters".to_owned(),
            ));
        }
        let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(AwsError::Config(
                "endpoint URL must start with https:// or http://".to_owned(),
            ));
        };

        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(AwsError::Config(
                "endpoint URL has empty or credential-bearing authority".to_owned(),
            ));
        }

        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let close = bracketed.find(']').ok_or_else(|| {
                AwsError::Config("unclosed IPv6 bracket in endpoint URL".to_owned())
            })?;
            let ipv6 = &bracketed[..close];
            let after = &bracketed[close + 1..];
            let port = if after.is_empty() {
                default_port
            } else if let Some(p) = after.strip_prefix(':') {
                p.parse::<u16>()
                    .map_err(|_| AwsError::Config("invalid port in endpoint URL".to_owned()))?
            } else {
                return Err(AwsError::Config(
                    "unexpected characters after IPv6 host in endpoint URL".to_owned(),
                ));
            };
            (ipv6.to_ascii_lowercase(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p
                .parse::<u16>()
                .map_err(|_| AwsError::Config("invalid port in endpoint URL".to_owned()))?;
            (h.to_ascii_lowercase(), port)
        } else {
            (authority.to_ascii_lowercase(), default_port)
        };

        if host.is_empty() || port == 0 {
            return Err(AwsError::Config(
                "endpoint URL must specify a non-empty host and non-zero port".to_owned(),
            ));
        }

        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p.to_owned(), q.to_owned()),
            None => (path_and_query.to_owned(), String::new()),
        };

        Ok(Self {
            https,
            host,
            port,
            path,
            query,
        })
    }

    /// Host header value (`host` for default port, `host:port` otherwise).
    #[must_use]
    pub fn host_header(&self) -> String {
        let default_port = if self.https { 443 } else { 80 };
        let formatted_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    /// Socket authority `host:port` (bracketed for IPv6).
    #[must_use]
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Request-target (`path` or `path?query`).
    #[must_use]
    pub fn request_target(&self) -> String {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{}", self.path, self.query)
        }
    }
}

/// Raw HTTP response returned by [`AwsJsonTransport::post_json`].
#[derive(Clone, Debug)]
pub struct AwsHttpResponse {
    /// HTTP status code (e.g., 200, 400, 429, 500).
    pub status: u16,
    /// Raw JSON body bytes.
    pub body: Vec<u8>,
}

/// Pluggable AWS JSON RPC transport (implemented by [`HttpsAwsTransport`] for
/// production TLS and by in-memory mocks in unit tests).
pub trait AwsJsonTransport: Send + Sync {
    /// Sends a SigV4-signed `POST` JSON request (`x-amz-target` + `content-type`)
    /// and returns the raw HTTP status and body.
    ///
    /// # Errors
    ///
    /// Fails on credential, TLS, network, or protocol errors.
    fn post_json(
        &self,
        service: &str,
        target: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<AwsHttpResponse, AwsError>;
}

/// Production blocking HTTPS/1.1 AWS JSON RPC transport with keep-alive reuse
/// and Amazon Trust Services root pinning.
pub struct HttpsAwsTransport {
    endpoint: HttpEndpoint,
    region: String,
    timeout: Duration,
    tls_config: Arc<ClientConfig>,
    creds: Arc<dyn CredentialProvider>,
    pool: Mutex<Option<BufReader<StreamOwned<ClientConnection, TcpStream>>>>,
}

impl HttpsAwsTransport {
    /// Creates an HTTPS AWS transport pinned to Amazon Trust Services roots
    /// (or an explicit custom PEM CA bundle when `ca_bundle` is `Some`).
    ///
    /// # Errors
    ///
    /// Fails closed if `region` is empty, `endpoint_url` is not `https://`,
    /// or TLS trust store construction fails.
    pub fn new(
        region: &str,
        endpoint_url: &str,
        ca_bundle: Option<&Path>,
        timeout: Duration,
        creds: Arc<dyn CredentialProvider>,
    ) -> Result<Self, AwsError> {
        if region.is_empty()
            || !region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(AwsError::Config(format!("invalid AWS region '{region}'")));
        }
        let endpoint = HttpEndpoint::parse_aws_https(endpoint_url)?;
        let roots = match ca_bundle {
            Some(path) => root_store_from_pem_file(path)?,
            None => amazon_trust_services_roots()?,
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| AwsError::Config("failed to configure TLS protocol versions".to_owned()))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        Ok(Self {
            endpoint,
            region: region.to_owned(),
            timeout,
            tls_config: Arc::new(tls_config),
            creds,
            pool: Mutex::new(None),
        })
    }

    fn connect_tls(&self) -> Result<BufReader<StreamOwned<ClientConnection, TcpStream>>, AwsError> {
        let stream = connect_tcp(&self.endpoint, self.timeout)?;
        let server_name = ServerName::try_from(self.endpoint.host.clone()).map_err(|_| {
            AwsError::Config(format!(
                "invalid TLS SNI server name '{}'",
                self.endpoint.host
            ))
        })?;
        let conn = ClientConnection::new(Arc::clone(&self.tls_config), server_name)
            .map_err(|err| AwsError::Transport(format!("TLS client init failed: {err}")))?;
        Ok(BufReader::new(StreamOwned::new(conn, stream)))
    }

    fn send_once(
        &self,
        service: &str,
        target: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<AwsHttpResponse, AwsError> {
        let creds = self.creds.credentials()?;
        let ts = SigV4Timestamp::now()?;
        let host_header = self.endpoint.host_header();
        let signed = sign_request(
            "POST",
            &self.endpoint.path,
            &self.endpoint.query,
            &host_header,
            &self.region,
            service,
            &[("content-type", content_type), ("x-amz-target", target)],
            body,
            &creds,
            &ts,
        )?;

        let mut req_buf = Vec::with_capacity(512 + body.len());
        write_http_post_request(
            &mut req_buf,
            &self.endpoint.request_target(),
            &host_header,
            content_type,
            target,
            &signed,
            body,
        );

        let mut pool = self
            .pool
            .lock()
            .map_err(|_| AwsError::Transport("TLS connection pool mutex poisoned".to_owned()))?;

        // Try reusing a pooled keep-alive stream first; if stale EOF/broken pipe
        // occurs before any response bytes, reconnect once transparently.
        if let Some(mut reader) = pool.take() {
            match exchange_http_response(&mut reader, &req_buf) {
                Ok((resp, keep_alive)) => {
                    if keep_alive {
                        *pool = Some(reader);
                    }
                    return Ok(resp);
                }
                Err(_) => {
                    // Drop stale pooled stream and fall through to fresh connect.
                }
            }
        }

        let mut reader = self.connect_tls()?;
        let (resp, keep_alive) = exchange_http_response(&mut reader, &req_buf)?;
        if keep_alive {
            *pool = Some(reader);
        }
        Ok(resp)
    }
}

impl AwsJsonTransport for HttpsAwsTransport {
    fn post_json(
        &self,
        service: &str,
        target: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<AwsHttpResponse, AwsError> {
        self.send_once(service, target, content_type, body)
    }
}

/// Executes an AWS JSON RPC call with bounded exponential backoff + jitter on
/// transient network or AWS throttling/5xx errors.
pub(crate) fn post_json_with_retries(
    transport: &dyn AwsJsonTransport,
    service: &str,
    target: &str,
    content_type: &str,
    body: &[u8],
) -> Result<Vec<u8>, AwsError> {
    let mut last_err: Option<AwsError> = None;
    for attempt in 0..MAX_ATTEMPTS {
        match transport.post_json(service, target, content_type, body) {
            Ok(resp) if (200..300).contains(&resp.status) => return Ok(resp.body),
            Ok(resp) => {
                let err = parse_aws_service_error(resp.status, &resp.body);
                if attempt + 1 < MAX_ATTEMPTS && err.is_retryable() {
                    last_err = Some(err);
                    sleep_backoff(attempt);
                    continue;
                }
                return Err(err);
            }
            Err(err) => {
                if attempt + 1 < MAX_ATTEMPTS && err.is_retryable() {
                    last_err = Some(err);
                    sleep_backoff(attempt);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last_err
        .unwrap_or_else(|| AwsError::Transport("AWS request failed after retries".to_owned())))
}

fn sleep_backoff(attempt: usize) {
    let base_ms: u64 = match attempt {
        0 => 100,
        1 => 250,
        _ => 600,
    };
    let mut rand_byte = [0u8; 1];
    let jitter_ms = if aws_lc_rs::rand::SecureRandom::fill(
        &aws_lc_rs::rand::SystemRandom::new(),
        &mut rand_byte,
    )
    .is_ok()
    {
        u64::from(rand_byte[0] % 75)
    } else {
        0
    };
    std::thread::sleep(Duration::from_millis(base_ms + jitter_ms));
}

/// Fetches credentials JSON from the local EKS Pod Identity agent (`GET` with
/// `Authorization: <token>`).
pub(crate) fn fetch_pod_identity_json(
    endpoint: &HttpEndpoint,
    auth_token: &str,
    timeout: Duration,
) -> Result<Vec<u8>, AwsError> {
    if endpoint.https {
        return Err(AwsError::Credentials(
            "HTTPS Pod Identity agent URI is not supported without CA configuration".to_owned(),
        ));
    }
    let stream = connect_tcp(endpoint, timeout)?;
    let mut reader = BufReader::new(stream);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAuthorization: {auth_token}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        endpoint.request_target(),
        endpoint.host_header()
    );
    let (resp, _) = exchange_http_response(&mut reader, req.as_bytes()).map_err(|err| {
        AwsError::Credentials(format!("Pod Identity agent request failed: {err}"))
    })?;
    if !(200..300).contains(&resp.status) {
        return Err(AwsError::Credentials(format!(
            "Pod Identity agent returned HTTP {}",
            resp.status
        )));
    }
    Ok(resp.body)
}

fn connect_tcp(endpoint: &HttpEndpoint, timeout: Duration) -> Result<TcpStream, AwsError> {
    let authority = endpoint.authority();
    let addrs: Vec<SocketAddr> = authority
        .to_socket_addrs()
        .map_err(|err| {
            AwsError::Transport(format!("DNS resolution failed for {authority}: {err}"))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(AwsError::Transport(format!(
            "DNS returned no addresses for {authority}"
        )));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                stream.set_read_timeout(Some(timeout)).map_err(|err| {
                    AwsError::Transport(format!("set_read_timeout failed: {err}"))
                })?;
                stream.set_write_timeout(Some(timeout)).map_err(|err| {
                    AwsError::Transport(format!("set_write_timeout failed: {err}"))
                })?;
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(AwsError::Transport(format!(
        "TCP connect to {authority} failed: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_owned())
    )))
}

fn write_http_post_request(
    out: &mut Vec<u8>,
    request_target: &str,
    host_header: &str,
    content_type: &str,
    target: &str,
    signed: &crate::sigv4::SignedHeaders,
    body: &[u8],
) {
    use std::fmt::Write as _;
    let mut head = String::with_capacity(512);
    let _ = write!(
        head,
        "POST {request_target} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: {content_type}\r\n\
         X-Amz-Target: {target}\r\n\
         X-Amz-Date: {}\r\n\
         X-Amz-Content-Sha256: {}\r\n",
        signed.amz_date, signed.content_sha256
    );
    if let Some(tok) = &signed.security_token {
        let _ = write!(head, "X-Amz-Security-Token: {}\r\n", tok.as_str());
    }
    let _ = write!(
        head,
        "Authorization: {}\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\
         \r\n",
        signed.authorization,
        body.len()
    );
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
}

fn exchange_http_response<S: Read + Write>(
    reader: &mut BufReader<S>,
    request_bytes: &[u8],
) -> Result<(AwsHttpResponse, bool), AwsError> {
    reader
        .get_mut()
        .write_all(request_bytes)
        .map_err(|err| AwsError::Transport(format!("HTTP write failed: {err}")))?;
    reader
        .get_mut()
        .flush()
        .map_err(|err| AwsError::Transport(format!("HTTP flush failed: {err}")))?;

    let mut status_line = String::new();
    let n = read_bounded_line(reader, &mut status_line, 4096)?;
    if n == 0 {
        return Err(AwsError::Transport(
            "unexpected EOF reading HTTP status line".to_owned(),
        ));
    }
    let status = parse_status_code(&status_line)?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut header_bytes = n;
    let mut header_count = 0usize;

    loop {
        let mut line = String::new();
        let read = read_bounded_line(reader, &mut line, 8192)?;
        if read == 0 {
            return Err(AwsError::Transport(
                "unexpected EOF inside HTTP headers".to_owned(),
            ));
        }
        header_bytes = header_bytes.saturating_add(read);
        if header_bytes > MAX_HEADER_BYTES {
            return Err(AwsError::Protocol(
                "HTTP response headers exceeded size cap".to_owned(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADER_LINES {
            return Err(AwsError::Protocol(
                "HTTP response contained too many headers".to_owned(),
            ));
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let v = val.trim();
            match lower.as_str() {
                "content-length" => {
                    let parsed = v.parse::<usize>().map_err(|_| {
                        AwsError::Protocol("invalid Content-Length header".to_owned())
                    })?;
                    if parsed > MAX_RESPONSE_BYTES {
                        return Err(AwsError::Protocol(
                            "HTTP response body exceeds maximum allowed size".to_owned(),
                        ));
                    }
                    content_length = Some(parsed);
                }
                "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                "connection" if v.to_ascii_lowercase().contains("close") => {
                    connection_close = true;
                }
                _ => {}
            }
        }
    }

    let body = if chunked {
        read_chunked_body(reader)?
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|err| AwsError::Transport(format!("HTTP body read failed: {err}")))?;
        buf
    } else {
        connection_close = true;
        let mut buf = Vec::new();
        reader
            .take((MAX_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|err| AwsError::Transport(format!("HTTP EOF body read failed: {err}")))?;
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(AwsError::Protocol(
                "HTTP response body exceeds maximum allowed size".to_owned(),
            ));
        }
        buf
    };

    Ok((AwsHttpResponse { status, body }, !connection_close))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_len: usize,
) -> Result<usize, AwsError> {
    out.clear();
    let mut total = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .map_err(|err| AwsError::Transport(format!("HTTP read failed: {err}")))?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_len {
                return Err(AwsError::Protocol(
                    "HTTP line exceeded maximum length".to_owned(),
                ));
            }
            let chunk = std::str::from_utf8(&available[..take])
                .map_err(|_| AwsError::Protocol("HTTP line is not valid UTF-8".to_owned()))?;
            out.push_str(chunk);
            reader.consume(take);
            return Ok(total + take);
        }
        let take = available.len();
        if total + take > max_len {
            return Err(AwsError::Protocol(
                "HTTP line exceeded maximum length".to_owned(),
            ));
        }
        let chunk = std::str::from_utf8(available)
            .map_err(|_| AwsError::Protocol("HTTP line is not valid UTF-8".to_owned()))?;
        out.push_str(chunk);
        reader.consume(take);
        total += take;
    }
}

fn parse_status_code(line: &str) -> Result<u16, AwsError> {
    let mut parts = line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| AwsError::Protocol("missing HTTP version".to_owned()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(AwsError::Protocol(format!(
            "unsupported HTTP response version '{version}'"
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| AwsError::Protocol("missing HTTP status code".to_owned()))?;
    code_str
        .parse::<u16>()
        .map_err(|_| AwsError::Protocol("invalid HTTP status code".to_owned()))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, AwsError> {
    let mut out = Vec::new();
    let mut line = String::new();
    loop {
        let n = read_bounded_line(reader, &mut line, 1024)?;
        if n == 0 {
            return Err(AwsError::Transport(
                "unexpected EOF in chunked HTTP response".to_owned(),
            ));
        }
        let size_hex = line.trim().split(';').next().unwrap_or_default().trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| AwsError::Protocol("invalid chunk size in HTTP response".to_owned()))?;
        if chunk_size == 0 {
            // Drain trailing headers until empty line.
            loop {
                let tn = read_bounded_line(reader, &mut line, 4096)?;
                if tn == 0 || line.trim().is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_size) > MAX_RESPONSE_BYTES {
            return Err(AwsError::Protocol(
                "chunked HTTP response exceeded maximum allowed size".to_owned(),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|err| AwsError::Transport(format!("chunked read failed: {err}")))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|err| AwsError::Transport(format!("chunk CRLF read failed: {err}")))?;
        if crlf != *b"\r\n" {
            return Err(AwsError::Protocol(
                "missing CRLF after HTTP chunk".to_owned(),
            ));
        }
    }
}

/// Parses an AWS JSON 1.0/1.1 error body (`__type`, `message`/`Message`).
pub(crate) fn parse_aws_service_error(status: u16, body: &[u8]) -> AwsError {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        let raw_type = val
            .get("__type")
            .and_then(|v| v.as_str())
            .unwrap_or("UnknownError");
        let code = raw_type
            .rsplit_once('#')
            .map_or(raw_type, |(_, short)| short)
            .to_owned();
        let raw_msg = val
            .get("message")
            .or_else(|| val.get("Message"))
            .and_then(|v| v.as_str())
            .unwrap_or("request rejected");
        let message: String = raw_msg.chars().take(256).collect();
        return AwsError::Service {
            status,
            code,
            message,
        };
    }
    AwsError::Service {
        status,
        code: "HttpError".to_owned(),
        message: format!("HTTP {status}"),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_aws_https_and_rejects_plaintext() {
        let ep = HttpEndpoint::parse_aws_https(
            "https://vpce-1234.dynamodb.us-east-1.vpce.amazonaws.com",
        )
        .expect("https");
        assert_eq!(ep.host, "vpce-1234.dynamodb.us-east-1.vpce.amazonaws.com");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path, "/");
        assert_eq!(
            ep.host_header(),
            "vpce-1234.dynamodb.us-east-1.vpce.amazonaws.com"
        );

        assert!(HttpEndpoint::parse_aws_https("http://kms.us-east-1.amazonaws.com").is_err());
        assert!(
            HttpEndpoint::parse_aws_https("https://user:pass@kms.us-east-1.amazonaws.com").is_err()
        );
    }

    #[test]
    fn parses_chunked_http_response() {
        let raw = b"5\r\n{\"ok\"\r\n:true}\r\n"; // invalid hex test below
        let mut r = BufReader::new(&raw[..]);
        assert!(read_chunked_body(&mut r).is_err());

        let valid = b"5\r\n{\"ok\"\r\n6\r\n:true}\r\n0\r\n\r\n";
        let mut r2 = BufReader::new(&valid[..]);
        assert_eq!(
            read_chunked_body(&mut r2).expect("chunked"),
            br#"{"ok":true}"#
        );
    }

    #[test]
    fn parses_aws_json_service_errors() {
        let body = br#"{"__type":"com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException","message":"The conditional request failed"}"#;
        let err = parse_aws_service_error(400, body);
        assert!(err.is_conditional_check_failed());
        assert!(!err.is_retryable());

        let throttle = br#"{"__type":"ThrottlingException","message":"Rate exceeded"}"#;
        let terr = parse_aws_service_error(400, throttle);
        assert!(terr.is_retryable());
    }
}
