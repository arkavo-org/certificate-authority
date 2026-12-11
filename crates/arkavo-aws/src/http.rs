//! Minimal blocking HTTP/1.1 + rustls TLS transport for AWS JSON RPC APIs
//! and the local EKS Pod Identity agent.
//!
//! Design properties:
//! - Uses `std::net::TcpStream` + `rustls::StreamOwned` so synchronous `Signer`
//!   and `HighWaterMarkStore` trait implementations work cleanly inside both
//!   multi-threaded Tokio runtimes (`arkavo-ca`, `activity-mtcd`) and plain
//!   synchronous CLIs (`arkavo-mtc-ctl`) without nested-runtime deadlocks.
//! - Enforces a single end-to-end `Instant` deadline across TCP connect, TLS
//!   handshake, request write, and response read (eliminating slow-drip stalls
//!   and multi-A-record timeout multiplication).
//! - Enforces HTTPS with Amazon Trust Services roots (or explicit CA bundle)
//!   for every AWS API call. Plain HTTP is permitted ONLY for the EKS Pod
//!   Identity link-local agent (`169.254.170.23`, `fd00:ec2::23`; loopback only
//!   when explicitly opted in for local tests).
//! - Reuses a single persistent keep-alive TLS stream behind a `Mutex`,
//!   reconnecting transparently ONLY when a reused stream fails before any
//!   response byte is received (write failure or 0-byte EOF) — never replaying
//!   after a read timeout or partial response.
//! - Zeroizes serialized request/response buffers containing temporary AWS
//!   credentials or authorization tokens.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use zeroize::Zeroizing;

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
/// Maximum HTTP chunked trailer lines accepted.
const MAX_TRAILER_LINES: usize = 32;
/// Maximum per-address TCP connect slice when iterating multiple DNS A/AAAA records.
const MAX_PER_ADDR_CONNECT: Duration = Duration::from_secs(5);
/// Default end-to-end request deadline when unspecified.
pub const DEFAULT_AWS_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum number of retry attempts on retryable failures.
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
    /// Parses a strict `https://` AWS JSON RPC service endpoint URL.
    ///
    /// Rejects non-HTTPS URLs, credentials in authority, fragments, non-root paths,
    /// and query strings (KMS and DynamoDB JSON RPC always target `/`).
    ///
    /// # Errors
    ///
    /// Fails closed on non-HTTPS URLs, non-`/` path, query strings, missing host,
    /// credentials in URL, or forbidden characters.
    pub fn parse_aws_https(url: &str) -> Result<Self, AwsError> {
        let ep = Self::parse_raw(url)?;
        if !ep.https {
            return Err(AwsError::Config(
                "AWS service endpoint URL must use https://".to_owned(),
            ));
        }
        if ep.path != "/" || !ep.query.is_empty() {
            return Err(AwsError::Config(
                "AWS JSON RPC endpoint URL must not contain a custom path or query string"
                    .to_owned(),
            ));
        }
        Ok(ep)
    }

    /// Parses an EKS Pod Identity agent URL, strictly allowing ONLY
    /// `169.254.170.23` and `[fd00:ec2::23]` in production (and `127.0.0.1`,
    /// `[::1]`, or `localhost` only when `allow_loopback` is `true`).
    ///
    /// # Errors
    ///
    /// Fails closed on any other host (including EC2 IMDS `169.254.169.254`).
    pub fn parse_pod_identity(url: &str, allow_loopback: bool) -> Result<Self, AwsError> {
        let ep = Self::parse_raw(url)?;
        let is_eks_link_local = matches!(ep.host.as_str(), "169.254.170.23" | "fd00:ec2::23");
        let is_loopback = matches!(ep.host.as_str(), "127.0.0.1" | "::1" | "localhost");
        if !(is_eks_link_local || (allow_loopback && is_loopback)) {
            return Err(AwsError::Credentials(format!(
                "refusing disallowed Pod Identity host '{}'",
                ep.host
            )));
        }
        Ok(ep)
    }

    /// Builds an Amazon ECS Task IAM Role credential endpoint strictly pinned to
    /// the ECS link-local metadata IP (`http://169.254.170.2<relative_uri>`).
    ///
    /// Never connects to EC2 IMDS (`169.254.169.254`) or any arbitrary host.
    ///
    /// # Errors
    ///
    /// Fails closed if `relative_uri` does not start with a single `/`, or
    /// contains whitespace, fragments, `@`, backslashes, or control characters.
    pub fn parse_ecs_task_credentials(relative_uri: &str) -> Result<Self, AwsError> {
        if !relative_uri.starts_with('/') || relative_uri.starts_with("//") {
            return Err(AwsError::Credentials(
                "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI must start with a single '/'".to_owned(),
            ));
        }
        if relative_uri.contains('#')
            || relative_uri.contains('@')
            || relative_uri.contains('\\')
            || !relative_uri.bytes().all(|b| (0x21..=0x7E).contains(&b))
        {
            return Err(AwsError::Credentials(
                "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI contains forbidden characters".to_owned(),
            ));
        }
        let full = format!("http://169.254.170.2{relative_uri}");
        let ep = Self::parse_raw(&full)?;
        if ep.https || ep.host != "169.254.170.2" || ep.port != 80 {
            return Err(AwsError::Credentials(
                "ECS task credentials endpoint must target http://169.254.170.2:80".to_owned(),
            ));
        }
        Ok(ep)
    }

    fn parse_raw(url: &str) -> Result<Self, AwsError> {
        let trimmed = url.trim();
        if trimmed.contains('#')
            || trimmed.contains('\r')
            || trimmed.contains('\n')
            || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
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

    /// Parsed host string (lowercase, without IPv6 brackets).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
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

    /// Invalidates cached credentials so the next request fetches fresh temporary
    /// credentials (called once on `ExpiredTokenException` / `UnrecognizedClientException`).
    fn invalidate_credentials(&self) {}
}

/// Production blocking HTTPS/1.1 AWS JSON RPC transport with keep-alive reuse,
/// end-to-end request deadlines, and Amazon Trust Services root pinning.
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
    /// Fails closed if `region` is empty, `endpoint_url` is not `https://` at `/`,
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

    fn connect_tls(
        &self,
        deadline: Instant,
    ) -> Result<BufReader<StreamOwned<ClientConnection, TcpStream>>, AwsError> {
        let stream = connect_tcp(&self.endpoint, deadline)?;
        let server_name = ServerName::try_from(self.endpoint.host.clone()).map_err(|_| {
            AwsError::Config(format!(
                "invalid TLS SNI server name '{}'",
                self.endpoint.host
            ))
        })?;
        let conn = ClientConnection::new(Arc::clone(&self.tls_config), server_name)
            .map_err(|err| AwsError::Tls(format!("TLS client init failed: {err}")))?;
        let mut tls_stream = StreamOwned::new(conn, stream);
        // Complete TLS handshake explicitly within deadline so certificate or
        // protocol errors are classified as non-retryable AwsError::Tls.
        apply_socket_deadline(tls_stream.get_ref(), deadline)?;
        tls_stream
            .conn
            .complete_io(&mut tls_stream.sock)
            .map_err(classify_tls_io_error)?;
        Ok(BufReader::new(tls_stream))
    }

    fn send_once(
        &self,
        service: &str,
        target: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<AwsHttpResponse, AwsError> {
        let deadline = Instant::now() + self.timeout;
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

        let mut req_buf = Zeroizing::new(Vec::with_capacity(512 + body.len()));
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

        // Try reusing a pooled keep-alive stream first. ONLY reconnect and resend
        // if the stale pooled socket failed on write or returned an immediate
        // 0-byte EOF before any response bytes (never after timeout or partial read!).
        if let Some(mut reader) = pool.take() {
            match exchange_tls_http(&mut reader, &req_buf, deadline, true) {
                Ok((resp, keep_alive)) => {
                    if keep_alive {
                        *pool = Some(reader);
                    }
                    return Ok(resp);
                }
                Err(ExchangeFailure::StaleReusedConnection) => {
                    // Drop dead pooled stream and fall through to fresh TLS connect.
                }
                Err(ExchangeFailure::Fatal(err)) => return Err(err),
            }
        }

        let mut reader = self.connect_tls(deadline)?;
        let (resp, keep_alive) = exchange_tls_http(&mut reader, &req_buf, deadline, false)
            .map_err(ExchangeFailure::into_aws_error)?;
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

    fn invalidate_credentials(&self) {
        self.creds.invalidate();
    }
}

/// Executes an AWS JSON RPC call with bounded exponential backoff + jitter.
///
/// - When `idempotent == true` (KMS `GetPublicKey`/`Sign`, DynamoDB `GetItem`),
///   retries transient transport, throttling, and 5xx errors up to [`MAX_ATTEMPTS`].
/// - When `idempotent == false` (DynamoDB conditional `UpdateItem`), retries
///   ONLY definite pre-commit throttling errors (429 / `ThrottlingException` / etc.)
///   and a single retry after `ExpiredTokenException` credential invalidation;
///   any transport error or 5xx response is surfaced immediately as
///   [`AwsError::Ambiguous`] without replaying the write.
pub(crate) fn post_json_with_retries(
    transport: &dyn AwsJsonTransport,
    service: &str,
    target: &str,
    content_type: &str,
    body: &[u8],
    idempotent: bool,
) -> Result<Vec<u8>, AwsError> {
    let mut last_err: Option<AwsError> = None;
    let mut invalidated_creds = false;

    for attempt in 0..MAX_ATTEMPTS {
        match transport.post_json(service, target, content_type, body) {
            Ok(resp) if (200..300).contains(&resp.status) => return Ok(resp.body),
            Ok(resp) => {
                let err = parse_aws_service_error(resp.status, &resp.body);
                if !invalidated_creds && err.is_expired_or_invalid_token() {
                    invalidated_creds = true;
                    transport.invalidate_credentials();
                    last_err = Some(err);
                    continue;
                }
                if idempotent {
                    if attempt + 1 < MAX_ATTEMPTS && err.is_retryable_idempotent() {
                        last_err = Some(err);
                        sleep_backoff(attempt);
                        continue;
                    }
                    return Err(err);
                }
                // Non-idempotent write: only definite pre-commit throttling is retryable.
                if attempt + 1 < MAX_ATTEMPTS && err.is_throttling() {
                    last_err = Some(err);
                    sleep_backoff(attempt);
                    continue;
                }
                if resp.status >= 500 {
                    return Err(AwsError::Ambiguous(err.to_string()));
                }
                return Err(err);
            }
            Err(err) => {
                if idempotent {
                    if attempt + 1 < MAX_ATTEMPTS && err.is_retryable_idempotent() {
                        last_err = Some(err);
                        sleep_backoff(attempt);
                        continue;
                    }
                    return Err(err);
                }
                // Non-idempotent write: transport errors after connect/send may have committed.
                if matches!(err, AwsError::Transport(_)) {
                    return Err(AwsError::Ambiguous(err.to_string()));
                }
                return Err(err);
            }
        }
    }
    Err(last_err
        .unwrap_or_else(|| AwsError::Transport("AWS request failed after retries".to_owned())))
}

/// Same as [`post_json_with_retries`], returning raw non-2xx service body on
/// `ConditionalCheckFailedException` so callers can inspect `ALL_OLD` attributes.
pub(crate) fn post_dynamodb_update_with_retries(
    transport: &dyn AwsJsonTransport,
    target: &str,
    content_type: &str,
    body: &[u8],
) -> Result<Result<Vec<u8>, Vec<u8>>, AwsError> {
    let mut last_err: Option<AwsError> = None;
    let mut invalidated_creds = false;

    for attempt in 0..MAX_ATTEMPTS {
        match transport.post_json("dynamodb", target, content_type, body) {
            Ok(resp) if (200..300).contains(&resp.status) => return Ok(Ok(resp.body)),
            Ok(resp) => {
                let err = parse_aws_service_error(resp.status, &resp.body);
                if err.is_conditional_check_failed() {
                    return Ok(Err(resp.body));
                }
                if !invalidated_creds && err.is_expired_or_invalid_token() {
                    invalidated_creds = true;
                    transport.invalidate_credentials();
                    last_err = Some(err);
                    continue;
                }
                if attempt + 1 < MAX_ATTEMPTS && err.is_throttling() {
                    last_err = Some(err);
                    sleep_backoff(attempt);
                    continue;
                }
                if resp.status >= 500 {
                    return Err(AwsError::Ambiguous(err.to_string()));
                }
                return Err(err);
            }
            Err(err) => {
                if matches!(err, AwsError::Transport(_)) {
                    return Err(AwsError::Ambiguous(err.to_string()));
                }
                return Err(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        AwsError::Transport("DynamoDB UpdateItem failed after retries".to_owned())
    }))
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

fn build_container_credentials_request(
    endpoint: &HttpEndpoint,
    auth_token: Option<&str>,
) -> Zeroizing<String> {
    match auth_token {
        Some(token) => Zeroizing::new(format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAuthorization: {token}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            endpoint.request_target(),
            endpoint.host_header()
        )),
        None => Zeroizing::new(format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            endpoint.request_target(),
            endpoint.host_header()
        )),
    }
}

/// Fetches credentials JSON from a local container credentials endpoint
/// (EKS Pod Identity with `Authorization: <token>`, or ECS Task IAM Role on
/// `169.254.170.2` without an Authorization header) inside a single end-to-end
/// deadline, returning a zeroized response buffer.
pub(crate) fn fetch_container_credentials_json(
    endpoint: &HttpEndpoint,
    auth_token: Option<&str>,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, AwsError> {
    if endpoint.https {
        return Err(AwsError::Credentials(
            "HTTPS container credentials URI is not supported without CA configuration".to_owned(),
        ));
    }
    let deadline = Instant::now() + timeout;
    let stream = connect_tcp(endpoint, deadline)?;
    let mut reader = BufReader::new(stream);
    let req = build_container_credentials_request(endpoint, auth_token);
    let (resp, _) = exchange_plain_http(&mut reader, req.as_bytes(), deadline)
        .map_err(ExchangeFailure::into_aws_error)
        .map_err(|err| {
            AwsError::Credentials(format!("container credentials request failed: {err}"))
        })?;
    let body = Zeroizing::new(resp.body);
    if !(200..300).contains(&resp.status) {
        return Err(AwsError::Credentials(format!(
            "container credentials endpoint returned HTTP {}",
            resp.status
        )));
    }
    Ok(body)
}

fn remaining_budget(deadline: Instant) -> Result<Duration, AwsError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(AwsError::Transport(
            "AWS request deadline exceeded".to_owned(),
        ));
    }
    Ok(deadline.saturating_duration_since(now))
}

fn apply_socket_deadline(sock: &TcpStream, deadline: Instant) -> Result<(), AwsError> {
    let rem = remaining_budget(deadline)?;
    sock.set_read_timeout(Some(rem))
        .map_err(|err| AwsError::Transport(format!("set_read_timeout failed: {err}")))?;
    sock.set_write_timeout(Some(rem))
        .map_err(|err| AwsError::Transport(format!("set_write_timeout failed: {err}")))?;
    Ok(())
}

fn connect_tcp(endpoint: &HttpEndpoint, deadline: Instant) -> Result<TcpStream, AwsError> {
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
        let rem = remaining_budget(deadline)?;
        let slice = rem.min(MAX_PER_ADDR_CONNECT);
        match TcpStream::connect_timeout(&addr, slice) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                apply_socket_deadline(&stream, deadline)?;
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

fn classify_tls_io_error(err: io::Error) -> AwsError {
    if let Some(inner) = err.get_ref()
        && inner.is::<rustls::Error>()
    {
        return AwsError::Tls(format!("TLS handshake/record failed: {err}"));
    }
    if err.kind() == io::ErrorKind::InvalidData {
        return AwsError::Tls(format!("TLS handshake/record failed: {err}"));
    }
    AwsError::Transport(format!("TLS I/O failed: {err}"))
}

#[derive(Debug)]
enum ExchangeFailure {
    StaleReusedConnection,
    Fatal(AwsError),
}

impl ExchangeFailure {
    fn into_aws_error(self) -> AwsError {
        match self {
            Self::StaleReusedConnection => {
                AwsError::Transport("unexpected EOF on HTTP connection".to_owned())
            }
            Self::Fatal(err) => err,
        }
    }
}

fn exchange_tls_http(
    reader: &mut BufReader<StreamOwned<ClientConnection, TcpStream>>,
    request_bytes: &[u8],
    deadline: Instant,
    reused: bool,
) -> Result<(AwsHttpResponse, bool), ExchangeFailure> {
    apply_socket_deadline(reader.get_ref().get_ref(), deadline).map_err(ExchangeFailure::Fatal)?;
    if let Err(err) = reader.get_mut().write_all(request_bytes) {
        if reused && is_broken_pipe_or_reset(&err) {
            return Err(ExchangeFailure::StaleReusedConnection);
        }
        return Err(ExchangeFailure::Fatal(classify_tls_io_error(err)));
    }
    if let Err(err) = reader.get_mut().flush() {
        if reused && is_broken_pipe_or_reset(&err) {
            return Err(ExchangeFailure::StaleReusedConnection);
        }
        return Err(ExchangeFailure::Fatal(classify_tls_io_error(err)));
    }
    read_http_response(reader, deadline, reused, |r, d| {
        apply_socket_deadline(r.get_ref().get_ref(), d)
    })
}

fn exchange_plain_http(
    reader: &mut BufReader<TcpStream>,
    request_bytes: &[u8],
    deadline: Instant,
) -> Result<(AwsHttpResponse, bool), ExchangeFailure> {
    apply_socket_deadline(reader.get_ref(), deadline).map_err(ExchangeFailure::Fatal)?;
    reader.get_mut().write_all(request_bytes).map_err(|err| {
        ExchangeFailure::Fatal(AwsError::Transport(format!("HTTP write failed: {err}")))
    })?;
    reader.get_mut().flush().map_err(|err| {
        ExchangeFailure::Fatal(AwsError::Transport(format!("HTTP flush failed: {err}")))
    })?;
    read_http_response(reader, deadline, false, |r, d| {
        apply_socket_deadline(r.get_ref(), d)
    })
}

fn is_broken_pipe_or_reset(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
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
    let mut head = Zeroizing::new(String::with_capacity(512));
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

fn read_http_response<S: Read + Write, F>(
    reader: &mut BufReader<S>,
    deadline: Instant,
    reused: bool,
    set_deadline: F,
) -> Result<(AwsHttpResponse, bool), ExchangeFailure>
where
    F: Fn(&BufReader<S>, Instant) -> Result<(), AwsError>,
{
    set_deadline(reader, deadline).map_err(ExchangeFailure::Fatal)?;
    let mut status_line = String::new();
    let n = match read_bounded_line(reader, &mut status_line, 4096) {
        Ok(0) => {
            if reused {
                return Err(ExchangeFailure::StaleReusedConnection);
            }
            return Err(ExchangeFailure::Fatal(AwsError::Transport(
                "unexpected EOF reading HTTP status line".to_owned(),
            )));
        }
        Ok(n) => n,
        Err(err) => return Err(ExchangeFailure::Fatal(err)),
    };
    let (is_http_1_1, status) = parse_status_line(&status_line).map_err(ExchangeFailure::Fatal)?;
    if (100..200).contains(&status) {
        return Err(ExchangeFailure::Fatal(AwsError::Protocol(format!(
            "unexpected 1xx HTTP response status {status}"
        ))));
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut connection_close = !is_http_1_1;
    let mut header_bytes = n;
    let mut header_count = 0usize;

    loop {
        set_deadline(reader, deadline).map_err(ExchangeFailure::Fatal)?;
        let mut line = String::new();
        let read = read_bounded_line(reader, &mut line, 8192).map_err(ExchangeFailure::Fatal)?;
        if read == 0 {
            return Err(ExchangeFailure::Fatal(AwsError::Transport(
                "unexpected EOF inside HTTP headers".to_owned(),
            )));
        }
        header_bytes = header_bytes.saturating_add(read);
        if header_bytes > MAX_HEADER_BYTES {
            return Err(ExchangeFailure::Fatal(AwsError::Protocol(
                "HTTP response headers exceeded size cap".to_owned(),
            )));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADER_LINES {
            return Err(ExchangeFailure::Fatal(AwsError::Protocol(
                "HTTP response contained too many headers".to_owned(),
            )));
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let v = val.trim();
            match lower.as_str() {
                "content-length" => {
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(ExchangeFailure::Fatal(AwsError::Protocol(
                            "invalid Content-Length header".to_owned(),
                        )));
                    }
                    let parsed = v.parse::<usize>().map_err(|_| {
                        ExchangeFailure::Fatal(AwsError::Protocol(
                            "invalid Content-Length header".to_owned(),
                        ))
                    })?;
                    if parsed > MAX_RESPONSE_BYTES {
                        return Err(ExchangeFailure::Fatal(AwsError::Protocol(
                            "HTTP response body exceeds maximum allowed size".to_owned(),
                        )));
                    }
                    if let Some(prev) = content_length
                        && prev != parsed
                    {
                        return Err(ExchangeFailure::Fatal(AwsError::Protocol(
                            "conflicting duplicate Content-Length headers".to_owned(),
                        )));
                    }
                    content_length = Some(parsed);
                }
                "transfer-encoding" => {
                    if !v.eq_ignore_ascii_case("chunked") {
                        return Err(ExchangeFailure::Fatal(AwsError::Protocol(format!(
                            "unsupported Transfer-Encoding '{v}'"
                        ))));
                    }
                    chunked = true;
                }
                "connection"
                    if v.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("close")) =>
                {
                    connection_close = true;
                }
                _ => {}
            }
        }
    }

    if chunked && content_length.is_some() {
        return Err(ExchangeFailure::Fatal(AwsError::Protocol(
            "HTTP response contained both Transfer-Encoding and Content-Length".to_owned(),
        )));
    }

    let body = if matches!(status, 204 | 304) {
        Vec::new()
    } else if chunked {
        read_chunked_body_with_deadline(reader, deadline, &set_deadline)
            .map_err(ExchangeFailure::Fatal)?
    } else if let Some(len) = content_length {
        read_exact_with_deadline(reader, len, deadline, &set_deadline)
            .map_err(ExchangeFailure::Fatal)?
    } else {
        connection_close = true;
        read_to_eof_with_deadline(reader, deadline, &set_deadline)
            .map_err(ExchangeFailure::Fatal)?
    };

    Ok((AwsHttpResponse { status, body }, !connection_close))
}

fn read_exact_with_deadline<S: Read + Write, F>(
    reader: &mut BufReader<S>,
    len: usize,
    deadline: Instant,
    set_deadline: &F,
) -> Result<Vec<u8>, AwsError>
where
    F: Fn(&BufReader<S>, Instant) -> Result<(), AwsError>,
{
    let mut buf = vec![0u8; len];
    let mut offset = 0usize;
    while offset < len {
        set_deadline(reader, deadline)?;
        let n = reader
            .read(&mut buf[offset..])
            .map_err(|err| AwsError::Transport(format!("HTTP body read failed: {err}")))?;
        if n == 0 {
            return Err(AwsError::Transport(
                "unexpected EOF reading HTTP response body".to_owned(),
            ));
        }
        offset += n;
    }
    Ok(buf)
}

fn read_to_eof_with_deadline<S: Read + Write, F>(
    reader: &mut BufReader<S>,
    deadline: Instant,
    set_deadline: &F,
) -> Result<Vec<u8>, AwsError>
where
    F: Fn(&BufReader<S>, Instant) -> Result<(), AwsError>,
{
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        set_deadline(reader, deadline)?;
        let n = reader
            .read(&mut chunk)
            .map_err(|err| AwsError::Transport(format!("HTTP EOF body read failed: {err}")))?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len().saturating_add(n) > MAX_RESPONSE_BYTES {
            return Err(AwsError::Protocol(
                "HTTP response body exceeds maximum allowed size".to_owned(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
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

fn parse_status_line(line: &str) -> Result<(bool, u16), AwsError> {
    let mut parts = line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| AwsError::Protocol("missing HTTP version".to_owned()))?;
    let is_http_1_1 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        other => {
            return Err(AwsError::Protocol(format!(
                "unsupported HTTP response version '{other}'"
            )));
        }
    };
    let code_str = parts
        .next()
        .ok_or_else(|| AwsError::Protocol("missing HTTP status code".to_owned()))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AwsError::Protocol("invalid HTTP status code".to_owned()));
    }
    let code = code_str
        .parse::<u16>()
        .map_err(|_| AwsError::Protocol("invalid HTTP status code".to_owned()))?;
    Ok((is_http_1_1, code))
}

fn read_chunked_body_with_deadline<S: Read + Write, F>(
    reader: &mut BufReader<S>,
    deadline: Instant,
    set_deadline: &F,
) -> Result<Vec<u8>, AwsError>
where
    F: Fn(&BufReader<S>, Instant) -> Result<(), AwsError>,
{
    let mut out = Vec::new();
    let mut line = String::new();
    loop {
        set_deadline(reader, deadline)?;
        let n = read_bounded_line(reader, &mut line, 1024)?;
        if n == 0 {
            return Err(AwsError::Transport(
                "unexpected EOF in chunked HTTP response".to_owned(),
            ));
        }
        let size_hex = line.trim().split(';').next().unwrap_or_default().trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AwsError::Protocol(
                "invalid chunk size in HTTP response".to_owned(),
            ));
        }
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| AwsError::Protocol("invalid chunk size in HTTP response".to_owned()))?;
        if chunk_size == 0 {
            let mut trailers = 0usize;
            loop {
                set_deadline(reader, deadline)?;
                let tn = read_bounded_line(reader, &mut line, 4096)?;
                if tn == 0 || line.trim().is_empty() {
                    break;
                }
                trailers += 1;
                if trailers > MAX_TRAILER_LINES {
                    return Err(AwsError::Protocol(
                        "HTTP chunked response exceeded maximum trailer lines".to_owned(),
                    ));
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_size) > MAX_RESPONSE_BYTES {
            return Err(AwsError::Protocol(
                "chunked HTTP response exceeded maximum allowed size".to_owned(),
            ));
        }
        let part = read_exact_with_deadline(reader, chunk_size, deadline, set_deadline)?;
        out.extend_from_slice(&part);
        let crlf = read_exact_with_deadline(reader, 2, deadline, set_deadline)?;
        if crlf != *b"\r\n" {
            return Err(AwsError::Protocol(
                "missing CRLF after HTTP chunk".to_owned(),
            ));
        }
    }
}

fn sanitize_aws_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

/// Parses an AWS JSON 1.0/1.1 error body (`__type`, `message`/`Message`),
/// stripping control characters to prevent log injection.
pub(crate) fn parse_aws_service_error(status: u16, body: &[u8]) -> AwsError {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        let raw_type = val
            .get("__type")
            .and_then(|v| v.as_str())
            .unwrap_or("UnknownError");
        let short_code = raw_type
            .rsplit_once('#')
            .map_or(raw_type, |(_, short)| short);
        let code = sanitize_aws_text(short_code, 128);
        let raw_msg = val
            .get("message")
            .or_else(|| val.get("Message"))
            .and_then(|v| v.as_str())
            .unwrap_or("request rejected");
        let message = sanitize_aws_text(raw_msg, 256);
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
    use std::io::Cursor;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CursorStream(Cursor<Vec<u8>>);
    impl Read for CursorStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for CursorStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn parses_aws_https_and_rejects_plaintext_or_custom_path() {
        let ep = HttpEndpoint::parse_aws_https(
            "https://vpce-1234.dynamodb.us-east-1.vpce.amazonaws.com",
        )
        .expect("https");
        assert_eq!(ep.host, "vpce-1234.dynamodb.us-east-1.vpce.amazonaws.com");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path, "/");

        assert!(HttpEndpoint::parse_aws_https("http://kms.us-east-1.amazonaws.com").is_err());
        assert!(
            HttpEndpoint::parse_aws_https("https://user:pass@kms.us-east-1.amazonaws.com").is_err()
        );
        assert!(
            HttpEndpoint::parse_aws_https("https://kms.us-east-1.amazonaws.com/custom").is_err()
        );
        assert!(HttpEndpoint::parse_aws_https("https://kms.us-east-1.amazonaws.com/?a=1").is_err());
    }

    #[test]
    fn strict_http11_framing_rejects_smuggling_and_conflicting_cl() {
        let deadline = Instant::now() + Duration::from_secs(5);
        // CL + TE together MUST fail
        let cl_te = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}";
        let mut r = BufReader::new(CursorStream(Cursor::new(cl_te.to_vec())));
        assert!(read_http_response(&mut r, deadline, false, |_, _| Ok(())).is_err());

        // Differing duplicate CL MUST fail
        let dup_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}";
        let mut r2 = BufReader::new(CursorStream(Cursor::new(dup_cl.to_vec())));
        assert!(read_http_response(&mut r2, deadline, false, |_, _| Ok(())).is_err());

        // HTTP/1.0 sets keep_alive = false
        let http10 = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let mut r3 = BufReader::new(CursorStream(Cursor::new(http10.to_vec())));
        let (resp, keep_alive) =
            read_http_response(&mut r3, deadline, false, |_, _| Ok(())).expect("http10");
        assert_eq!(resp.body, b"{}");
        assert!(!keep_alive);

        // Valid chunked response
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"ok\"\r\n6\r\n:true}\r\n0\r\n\r\n";
        let mut r4 = BufReader::new(CursorStream(Cursor::new(chunked.to_vec())));
        let (resp4, keep_alive4) =
            read_http_response(&mut r4, deadline, false, |_, _| Ok(())).expect("chunked");
        assert_eq!(resp4.body, br#"{"ok":true}"#);
        assert!(keep_alive4);
    }

    #[test]
    fn non_idempotent_update_never_retries_5xx_or_transport_and_returns_ambiguous() {
        struct FailingTransport {
            calls: AtomicUsize,
            return_500: bool,
        }
        impl AwsJsonTransport for FailingTransport {
            fn post_json(
                &self,
                _service: &str,
                _target: &str,
                _content_type: &str,
                _body: &[u8],
            ) -> Result<AwsHttpResponse, AwsError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.return_500 {
                    Ok(AwsHttpResponse {
                        status: 500,
                        body: br#"{"__type":"InternalServerError","message":"boom\r\ninject"}"#
                            .to_vec(),
                    })
                } else {
                    Err(AwsError::Transport("read timed out".to_owned()))
                }
            }
        }

        let t500 = FailingTransport {
            calls: AtomicUsize::new(0),
            return_500: true,
        };
        let err = post_dynamodb_update_with_retries(
            &t500,
            "DynamoDB_20120810.UpdateItem",
            "application/x-amz-json-1.0",
            b"{}",
        )
        .expect_err("500 on update must return Ambiguous");
        assert!(matches!(err, AwsError::Ambiguous(_)));
        assert_eq!(t500.calls.load(Ordering::SeqCst), 1);
        assert!(!err.to_string().contains('\r'));
        assert!(!err.to_string().contains('\n'));

        let tio = FailingTransport {
            calls: AtomicUsize::new(0),
            return_500: false,
        };
        let err2 = post_dynamodb_update_with_retries(
            &tio,
            "DynamoDB_20120810.UpdateItem",
            "application/x-amz-json-1.0",
            b"{}",
        )
        .expect_err("transport error on update must return Ambiguous");
        assert!(matches!(err2, AwsError::Ambiguous(_)));
        assert_eq!(tio.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn expired_token_invalidates_cache_and_retries_once() {
        struct TokenExpiryTransport {
            calls: AtomicUsize,
            invalidated: AtomicUsize,
        }
        impl AwsJsonTransport for TokenExpiryTransport {
            fn post_json(
                &self,
                _service: &str,
                _target: &str,
                _content_type: &str,
                _body: &[u8],
            ) -> Result<AwsHttpResponse, AwsError> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Ok(AwsHttpResponse {
                        status: 400,
                        body: br#"{"__type":"ExpiredTokenException","message":"token expired"}"#
                            .to_vec(),
                    })
                } else {
                    Ok(AwsHttpResponse {
                        status: 200,
                        body: br#"{"ok":true}"#.to_vec(),
                    })
                }
            }
            fn invalidate_credentials(&self) {
                self.invalidated.fetch_add(1, Ordering::SeqCst);
            }
        }

        let t = TokenExpiryTransport {
            calls: AtomicUsize::new(0),
            invalidated: AtomicUsize::new(0),
        };
        let body = post_json_with_retries(
            &t,
            "kms",
            "TrentService.Sign",
            "application/x-amz-json-1.1",
            b"{}",
            true,
        )
        .expect("should recover after invalidation");
        assert_eq!(body, br#"{"ok":true}"#);
        assert_eq!(t.calls.load(Ordering::SeqCst), 2);
        assert_eq!(t.invalidated.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn container_credentials_request_handles_eks_token_and_ecs_tokenless_modes() {
        let eks = HttpEndpoint::parse_pod_identity("http://169.254.170.23/v1/credentials", false)
            .expect("eks");
        let eks_req = build_container_credentials_request(&eks, Some("Bearer-or-raw-token"));
        assert!(eks_req.starts_with("GET /v1/credentials HTTP/1.1\r\nHost: 169.254.170.23\r\n"));
        assert!(eks_req.contains("Authorization: Bearer-or-raw-token\r\n"));

        let ecs =
            HttpEndpoint::parse_ecs_task_credentials("/v2/credentials/uuid-123").expect("ecs");
        let ecs_req = build_container_credentials_request(&ecs, None);
        assert!(
            ecs_req.starts_with("GET /v2/credentials/uuid-123 HTTP/1.1\r\nHost: 169.254.170.2\r\n")
        );
        assert!(!ecs_req.contains("Authorization:"));
    }
}
