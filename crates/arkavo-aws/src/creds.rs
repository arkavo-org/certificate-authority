//! Container IAM credential providers (EKS Pod Identity & Amazon ECS Task IAM
//! Role) with zeroized caching and zero EC2 IMDS fallback.
//!
//! Security invariants:
//! - Never falls back to EC2 IMDS (`169.254.169.254`), preventing accidental
//!   privilege escalation to an underlying worker node instance role.
//! - Restricts `AWS_CONTAINER_CREDENTIALS_FULL_URI` strictly to link-local EKS
//!   Pod Identity (`169.254.170.23`, `[fd00:ec2::23]`) in production (loopback
//!   permitted only when explicitly enabled for local tests).
//! - Restricts `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (ECS Fargate / ECS Task
//!   IAM Role) strictly to the link-local ECS metadata endpoint `169.254.170.2:80`.
//! - Reads `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` via bounded `File::open` +
//!   `.take(MAX + 1)` on every refresh to follow Kubernetes projected
//!   ServiceAccount token rotation seamlessly.
//! - Requires `Expiration` in container credential responses, continues serving
//!   still-valid cached credentials (`now + 30 < exp`) if a proactive refresh
//!   transiently fails, and supports explicit `invalidate()` on
//!   `ExpiredTokenException`.
//! - Wraps `secret_access_key`, `session_token`, authorization tokens, and raw
//!   response payloads in `Zeroizing` and never logs secret values.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::AwsError;
use crate::http::{HttpEndpoint, fetch_container_credentials_json};
use crate::sigv4::days_from_civil;

/// Proactively refresh cached Pod Identity credentials 5 minutes before expiration.
const CREDENTIAL_REFRESH_MARGIN_SECS: u64 = 300;
/// Minimum remaining validity (30 seconds) required to fall back to cached credentials
/// if a proactive refresh transiently fails during an agent DaemonSet rollout.
const CREDENTIAL_STALE_GRACE_SECS: u64 = 30;
/// Maximum Pod Identity authorization token file size (64 KiB).
const MAX_TOKEN_FILE_BYTES: usize = 64 * 1024;
/// Default end-to-end timeout for talking to the local EKS Pod Identity agent.
const DEFAULT_POD_IDENTITY_TIMEOUT: Duration = Duration::from_secs(5);

/// Temporary or static AWS SigV4 credentials.
#[derive(Clone)]
pub struct AwsCredentials {
    /// AWS access key ID (`AKIA...` or `ASIA...`).
    pub access_key_id: String,
    /// AWS secret access key (zeroized on drop).
    pub secret_access_key: Zeroizing<String>,
    /// Optional AWS session token (zeroized on drop).
    pub session_token: Option<Zeroizing<String>>,
    /// Optional expiration timestamp (Unix epoch seconds, UTC).
    pub expiration_unix_secs: Option<u64>,
}

impl fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "has_session_token",
                &self.session_token.as_ref().is_some_and(|t| !t.is_empty()),
            )
            .field("expiration_unix_secs", &self.expiration_unix_secs)
            .finish()
    }
}

impl AwsCredentials {
    /// Returns `true` if the credentials are expired or within the proactive
    /// refresh margin of `now_unix_secs`.
    #[must_use]
    pub fn needs_refresh(&self, now_unix_secs: u64) -> bool {
        match self.expiration_unix_secs {
            Some(exp) => now_unix_secs.saturating_add(CREDENTIAL_REFRESH_MARGIN_SECS) >= exp,
            None => false,
        }
    }

    /// Returns `true` if the credentials still have at least [`CREDENTIAL_STALE_GRACE_SECS`]
    /// remaining validity (safe fallback on transient refresh errors).
    #[must_use]
    pub fn usable_for_fallback(&self, now_unix_secs: u64) -> bool {
        match self.expiration_unix_secs {
            Some(exp) => now_unix_secs.saturating_add(CREDENTIAL_STALE_GRACE_SECS) < exp,
            None => true,
        }
    }
}

/// Source of AWS SigV4 credentials.
pub trait CredentialProvider: Send + Sync {
    /// Returns currently valid AWS credentials, refreshing transparently if needed.
    ///
    /// # Errors
    ///
    /// Fails closed if credentials cannot be obtained or parsed.
    fn credentials(&self) -> Result<AwsCredentials, AwsError>;

    /// Invalidates any cached temporary credentials so the next [`Self::credentials`]
    /// call fetches fresh tokens (e.g., after `ExpiredTokenException`).
    fn invalidate(&self) {}
}

/// Static credentials provider for unit tests or explicit dev tooling.
pub struct StaticCredentialProvider {
    creds: AwsCredentials,
}

impl StaticCredentialProvider {
    /// Constructs a static provider with explicit credentials.
    #[must_use]
    pub fn new(creds: AwsCredentials) -> Self {
        Self { creds }
    }
}

impl CredentialProvider for StaticCredentialProvider {
    fn credentials(&self) -> Result<AwsCredentials, AwsError> {
        Ok(self.creds.clone())
    }
}

/// EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI` +
/// `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`) credential provider with caching.
pub struct PodIdentityCredentialProvider {
    endpoint: HttpEndpoint,
    token_file: PathBuf,
    timeout: Duration,
    cache: Mutex<Option<AwsCredentials>>,
}

impl fmt::Debug for PodIdentityCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PodIdentityCredentialProvider")
            .field("endpoint", &self.endpoint.authority())
            .field("token_file", &self.token_file)
            .field("timeout_secs", &self.timeout.as_secs())
            .finish()
    }
}

impl PodIdentityCredentialProvider {
    /// Creates a production provider from explicit URI and authorization token file path.
    ///
    /// Strictly enforces that `uri` targets ONLY the EKS Pod Identity link-local
    /// addresses (`169.254.170.23` or `[fd00:ec2::23]`).
    ///
    /// # Errors
    ///
    /// Fails closed if `uri` is malformed or targets a disallowed host.
    pub fn new(uri: &str, token_file: PathBuf) -> Result<Self, AwsError> {
        Self::new_with_options(uri, token_file, false)
    }

    /// Creates a provider optionally permitting loopback (`127.0.0.1`, `[::1]`)
    /// when `allow_loopback` is `true` (for local integration tests only).
    ///
    /// # Errors
    ///
    /// Fails closed if `uri` is malformed or targets a disallowed host.
    pub fn new_with_options(
        uri: &str,
        token_file: PathBuf,
        allow_loopback: bool,
    ) -> Result<Self, AwsError> {
        let endpoint = HttpEndpoint::parse_pod_identity(uri, allow_loopback)?;
        Ok(Self {
            endpoint,
            token_file,
            timeout: DEFAULT_POD_IDENTITY_TIMEOUT,
            cache: Mutex::new(None),
        })
    }

    /// Reads `AWS_CONTAINER_CREDENTIALS_FULL_URI` and
    /// `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` from the process environment.
    ///
    /// Never falls back to EC2 IMDS (`169.254.169.254`).
    ///
    /// # Errors
    ///
    /// Fails closed if either variable is absent or invalid.
    pub fn from_env() -> Result<Self, AwsError> {
        Self::from_env_with_options(false)
    }

    /// Same as [`Self::from_env`], optionally permitting loopback Pod Identity URIs
    /// when `allow_loopback` is `true`.
    ///
    /// # Errors
    ///
    /// Fails closed if either variable is absent or invalid.
    pub fn from_env_with_options(allow_loopback: bool) -> Result<Self, AwsError> {
        let uri = std::env::var("AWS_CONTAINER_CREDENTIALS_FULL_URI").map_err(|_| {
            AwsError::Credentials(
                "AWS_CONTAINER_CREDENTIALS_FULL_URI is not set (EKS Pod Identity required; IMDS fallback is disabled)"
                    .to_owned(),
            )
        })?;
        let token_file = std::env::var_os("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                AwsError::Credentials(
                    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE is not set (EKS Pod Identity required)"
                        .to_owned(),
                )
            })?;
        Self::new_with_options(&uri, token_file, allow_loopback)
    }

    fn fetch_fresh(&self) -> Result<AwsCredentials, AwsError> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        // Note: Kubernetes projected SA tokens use `..data` symlinks, so follow
        // symlinks when opening the mounted token file, but enforce a strict
        // bounded read BEFORE allocating memory.
        let file = opts.open(&self.token_file).map_err(|err| {
            AwsError::Credentials(format!(
                "failed to open Pod Identity token file {}: {err}",
                self.token_file.display()
            ))
        })?;
        let mut raw_token = Zeroizing::new(Vec::new());
        file.take((MAX_TOKEN_FILE_BYTES + 1) as u64)
            .read_to_end(&mut raw_token)
            .map_err(|err| {
                AwsError::Credentials(format!(
                    "failed to read Pod Identity token file {}: {err}",
                    self.token_file.display()
                ))
            })?;
        if raw_token.len() > MAX_TOKEN_FILE_BYTES {
            return Err(AwsError::Credentials(
                "Pod Identity token file exceeds size limit".to_owned(),
            ));
        }
        let token_str = Zeroizing::new(String::from_utf8(raw_token.to_vec()).map_err(|_| {
            AwsError::Credentials("Pod Identity token file is not valid UTF-8".to_owned())
        })?);
        let token = Zeroizing::new(token_str.trim().to_owned());
        validate_header_token("authorization token", token.as_str())?;

        let body =
            fetch_container_credentials_json(&self.endpoint, Some(token.as_str()), self.timeout)?;
        parse_pod_identity_response(&body)
    }
}

impl CredentialProvider for PodIdentityCredentialProvider {
    fn credentials(&self) -> Result<AwsCredentials, AwsError> {
        cached_refresh(&self.cache, || self.fetch_fresh())
    }

    fn invalidate(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            *guard = None;
        }
    }
}

/// Amazon ECS / Fargate Task IAM Role (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`)
/// credential provider pinned strictly to `http://169.254.170.2:80`.
pub struct EcsTaskCredentialProvider {
    endpoint: HttpEndpoint,
    timeout: Duration,
    cache: Mutex<Option<AwsCredentials>>,
}

impl fmt::Debug for EcsTaskCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcsTaskCredentialProvider")
            .field("endpoint", &self.endpoint.authority())
            .field("timeout_secs", &self.timeout.as_secs())
            .finish()
    }
}

impl EcsTaskCredentialProvider {
    /// Creates an ECS Task IAM Role provider from a validated relative URI
    /// (e.g., `/v2/credentials/<uuid>`).
    ///
    /// Always connects strictly to `http://169.254.170.2:80<relative_uri>`.
    ///
    /// # Errors
    ///
    /// Fails closed if `relative_uri` is malformed or contains forbidden characters.
    pub fn new(relative_uri: &str) -> Result<Self, AwsError> {
        let endpoint = HttpEndpoint::parse_ecs_task_credentials(relative_uri)?;
        Ok(Self {
            endpoint,
            timeout: DEFAULT_POD_IDENTITY_TIMEOUT,
            cache: Mutex::new(None),
        })
    }

    /// Reads `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` from the process environment.
    ///
    /// Never falls back to EC2 IMDS (`169.254.169.254`).
    ///
    /// # Errors
    ///
    /// Fails closed if the variable is missing, empty, or malformed.
    pub fn from_env() -> Result<Self, AwsError> {
        let rel = std::env::var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI").map_err(|_| {
            AwsError::Credentials(
                "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI is not set (ECS Task IAM Role required; IMDS fallback is disabled)"
                    .to_owned(),
            )
        })?;
        Self::new(&rel)
    }

    fn fetch_fresh(&self) -> Result<AwsCredentials, AwsError> {
        let body = fetch_container_credentials_json(&self.endpoint, None, self.timeout)?;
        parse_pod_identity_response(&body)
    }
}

impl CredentialProvider for EcsTaskCredentialProvider {
    fn credentials(&self) -> Result<AwsCredentials, AwsError> {
        cached_refresh(&self.cache, || self.fetch_fresh())
    }

    fn invalidate(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            *guard = None;
        }
    }
}

fn cached_refresh(
    cache: &Mutex<Option<AwsCredentials>>,
    fetch_fresh: impl FnOnce() -> Result<AwsCredentials, AwsError>,
) -> Result<AwsCredentials, AwsError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AwsError::Credentials("system clock is before Unix epoch".to_owned()))?
        .as_secs();

    let fallback = {
        let guard = cache
            .lock()
            .map_err(|_| AwsError::Credentials("credential cache mutex poisoned".to_owned()))?;
        if let Some(cached) = guard.as_ref() {
            if !cached.needs_refresh(now) {
                return Ok(cached.clone());
            }
            if cached.usable_for_fallback(now) {
                Some(cached.clone())
            } else {
                None
            }
        } else {
            None
        }
    };

    match fetch_fresh() {
        Ok(fresh) => {
            if let Some(exp) = fresh.expiration_unix_secs
                && exp <= now
            {
                return Err(AwsError::Credentials(
                    "container credentials endpoint returned already-expired credentials"
                        .to_owned(),
                ));
            }
            let mut guard = cache
                .lock()
                .map_err(|_| AwsError::Credentials("credential cache mutex poisoned".to_owned()))?;
            *guard = Some(fresh.clone());
            Ok(fresh)
        }
        Err(err) => {
            if let Some(cached) = fallback {
                return Ok(cached);
            }
            Err(err)
        }
    }
}

/// Builds the default credential provider from the environment.
///
/// Precedence:
/// 1. EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI` +
///    `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`),
/// 2. Amazon ECS / Fargate Task IAM Role (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`
///    pinned strictly to `169.254.170.2:80`),
/// 3. Static `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (+ optional
///    `AWS_SESSION_TOKEN`) ONLY when `allow_static_env` is explicitly `true`.
///
/// Never falls back to EC2 IMDS (`169.254.169.254`).
///
/// # Errors
///
/// Fails closed if no allowed credential source is configured.
pub fn default_credential_provider(
    allow_static_env: bool,
) -> Result<std::sync::Arc<dyn CredentialProvider>, AwsError> {
    if std::env::var_os("AWS_CONTAINER_CREDENTIALS_FULL_URI").is_some() {
        return Ok(std::sync::Arc::new(
            PodIdentityCredentialProvider::from_env_with_options(allow_static_env)?,
        ));
    }
    if std::env::var_os("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI").is_some() {
        return Ok(std::sync::Arc::new(EcsTaskCredentialProvider::from_env()?));
    }
    if allow_static_env {
        let access_key_id = std::env::var("AWS_ACCESS_KEY_ID").map_err(|_| {
            AwsError::Credentials(
                "neither EKS Pod Identity, ECS Task IAM Role, nor AWS_ACCESS_KEY_ID is configured (IMDS fallback is disabled)"
                    .to_owned(),
            )
        })?;
        let secret_access_key =
            Zeroizing::new(std::env::var("AWS_SECRET_ACCESS_KEY").map_err(|_| {
                AwsError::Credentials(
                    "AWS_SECRET_ACCESS_KEY is required when AWS_ACCESS_KEY_ID is set".to_owned(),
                )
            })?);
        validate_header_token("AWS_ACCESS_KEY_ID", &access_key_id)?;
        validate_header_token("AWS_SECRET_ACCESS_KEY", secret_access_key.as_str())?;
        let session_token = match std::env::var("AWS_SESSION_TOKEN") {
            Ok(v) if !v.is_empty() => {
                validate_header_token("AWS_SESSION_TOKEN", &v)?;
                Some(Zeroizing::new(v))
            }
            _ => None,
        };
        return Ok(std::sync::Arc::new(StaticCredentialProvider::new(
            AwsCredentials {
                access_key_id,
                secret_access_key,
                session_token,
                expiration_unix_secs: None,
            },
        )));
    }
    Err(AwsError::Credentials(
        "container IAM credentials (EKS Pod Identity AWS_CONTAINER_CREDENTIALS_FULL_URI or ECS Task Role AWS_CONTAINER_CREDENTIALS_RELATIVE_URI) are not set; IMDS and static env fallback are disabled"
            .to_owned(),
    ))
}

#[derive(Deserialize)]
struct PodIdentityJson {
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: String,
    #[serde(rename = "Token")]
    token: Option<String>,
    #[serde(rename = "Expiration")]
    expiration: Option<String>,
}

/// Validates that a credential field interpolated into HTTP headers or SigV4
/// contains only non-empty visible ASCII characters (`0x21..=0x7E`, zero CR/LF/controls).
fn validate_header_token(label: &str, value: &str) -> Result<(), AwsError> {
    if value.is_empty() || !value.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(AwsError::Credentials(format!(
            "Pod Identity / AWS {label} is empty or contains invalid characters"
        )));
    }
    Ok(())
}

/// Parses an EKS Pod Identity `/v1/credentials` JSON payload.
///
/// Requires `AccessKeyId`, `SecretAccessKey`, and a valid UTC `Expiration`.
pub(crate) fn parse_pod_identity_response(body: &[u8]) -> Result<AwsCredentials, AwsError> {
    let parsed: PodIdentityJson = serde_json::from_slice(body).map_err(|_| {
        AwsError::Credentials("malformed JSON response from Pod Identity agent".to_owned())
    })?;
    let secret_access_key = Zeroizing::new(parsed.secret_access_key);
    validate_header_token("AccessKeyId", &parsed.access_key_id)?;
    validate_header_token("SecretAccessKey", secret_access_key.as_str())?;
    let session_token = match parsed.token {
        Some(tok) if !tok.is_empty() => {
            let z = Zeroizing::new(tok);
            validate_header_token("Token", z.as_str())?;
            Some(z)
        }
        _ => None,
    };
    let raw_exp = parsed.expiration.as_deref().ok_or_else(|| {
        AwsError::Credentials(
            "Pod Identity response missing mandatory Expiration timestamp".to_owned(),
        )
    })?;
    let expiration_unix_secs = Some(parse_rfc3339_utc(raw_exp)?);
    Ok(AwsCredentials {
        access_key_id: parsed.access_key_id,
        secret_access_key,
        session_token,
        expiration_unix_secs,
    })
}

/// Parses a strict UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ` or with fractional
/// seconds) into Unix epoch seconds, enforcing exact month lengths and ASCII digits.
pub(crate) fn parse_rfc3339_utc(raw: &str) -> Result<u64, AwsError> {
    let s = raw.trim();
    let base = s
        .strip_suffix('Z')
        .or_else(|| s.strip_suffix('z'))
        .ok_or_else(|| {
            AwsError::Credentials(
                "Pod Identity Expiration must be a UTC ('Z') RFC 3339 timestamp".to_owned(),
            )
        })?;
    let main = match base.split_once('.') {
        Some((m, f)) => {
            if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AwsError::Credentials(
                    "invalid fractional seconds in Pod Identity Expiration".to_owned(),
                ));
            }
            m
        }
        None => base,
    };
    let b = main.as_bytes();
    if b.len() != 19
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(AwsError::Credentials(
            "invalid RFC 3339 format in Pod Identity Expiration".to_owned(),
        ));
    }
    let year: i64 = parse_ascii_digits(&main[0..4])? as i64;
    let month: u32 = parse_ascii_digits(&main[5..7])? as u32;
    let day: u32 = parse_ascii_digits(&main[8..10])? as u32;
    let hour: u64 = parse_ascii_digits(&main[11..13])?;
    let minute: u64 = parse_ascii_digits(&main[14..16])?;
    let second: u64 = parse_ascii_digits(&main[17..19])?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(AwsError::Credentials(
            "out-of-range calendar component in Expiration".to_owned(),
        ));
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(AwsError::Credentials(
            "invalid day-of-month in Expiration".to_owned(),
        ));
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(AwsError::Credentials(
            "pre-epoch Expiration timestamp".to_owned(),
        ));
    }
    let secs = (days as u64)
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(hour * 3600 + minute * 60 + second))
        .ok_or_else(|| AwsError::Credentials("Expiration timestamp overflow".to_owned()))?;
    Ok(secs)
}

fn parse_ascii_digits(s: &str) -> Result<u64, AwsError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AwsError::Credentials(
            "non-digit character in RFC 3339 Expiration".to_owned(),
        ));
    }
    s.parse::<u64>()
        .map_err(|_| AwsError::Credentials("invalid integer in RFC 3339 Expiration".to_owned()))
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_pod_identity_json_and_redacts_debug() {
        let json = br#"{
            "AccessKeyId": "ASIAEXAMPLE123",
            "SecretAccessKey": "SUPER-SECRET-KEY",
            "Token": "SESSION-TOKEN-VALUE",
            "Expiration": "2026-12-11T15:30:00Z"
        }"#;
        let creds = parse_pod_identity_response(json).expect("parse");
        assert_eq!(creds.access_key_id, "ASIAEXAMPLE123");
        assert_eq!(creds.secret_access_key.as_str(), "SUPER-SECRET-KEY");
        assert_eq!(
            creds.session_token.as_deref().map(String::as_str),
            Some("SESSION-TOKEN-VALUE")
        );
        assert_eq!(creds.expiration_unix_secs, Some(1_797_003_000));
        assert!(!creds.needs_refresh(1_797_002_000));
        assert!(creds.needs_refresh(1_797_002_700)); // within 300s margin
        assert!(creds.usable_for_fallback(1_797_002_900)); // 100s left > 30s grace
        assert!(!creds.usable_for_fallback(1_797_002_980)); // only 20s left

        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("SUPER-SECRET-KEY"));
        assert!(!dbg.contains("SESSION-TOKEN-VALUE"));

        // Missing Expiration MUST be rejected!
        let missing_exp = br#"{"AccessKeyId":"ASIA1","SecretAccessKey":"SEC1"}"#;
        assert!(parse_pod_identity_response(missing_exp).is_err());

        // CR/LF header injection in Token MUST be rejected!
        let crlf_tok = br#"{"AccessKeyId":"ASIA1","SecretAccessKey":"SEC1","Token":"a\r\nb","Expiration":"2026-12-11T15:30:00Z"}"#;
        assert!(parse_pod_identity_response(crlf_tok).is_err());
    }

    #[test]
    fn rejects_non_link_local_pod_identity_uri_including_imds_and_prod_loopback() {
        // IMDS 169.254.169.254 MUST be rejected!
        assert!(
            PodIdentityCredentialProvider::new(
                "http://169.254.169.254/latest/meta-data/",
                PathBuf::from("/tmp/tok")
            )
            .is_err()
        );
        // Loopback MUST be rejected in production mode (`allow_loopback = false`)!
        assert!(
            PodIdentityCredentialProvider::new(
                "http://127.0.0.1:8080/v1/credentials",
                PathBuf::from("/tmp/tok")
            )
            .is_err()
        );
        // Loopback permitted only when explicitly opted in for dev/tests:
        assert!(
            PodIdentityCredentialProvider::new_with_options(
                "http://127.0.0.1:8080/v1/credentials",
                PathBuf::from("/tmp/tok"),
                true
            )
            .is_ok()
        );
        // Official EKS Pod Identity agent link-local IPv4 & IPv6 accepted in prod:
        assert!(
            PodIdentityCredentialProvider::new(
                "http://169.254.170.23/v1/credentials",
                PathBuf::from("/tmp/tok")
            )
            .is_ok()
        );
        assert!(
            PodIdentityCredentialProvider::new(
                "http://[fd00:ec2::23]/v1/credentials",
                PathBuf::from("/tmp/tok")
            )
            .is_ok()
        );
    }

    #[test]
    fn parses_rfc3339_strict_calendar() {
        assert_eq!(
            parse_rfc3339_utc("2026-12-11T00:00:00.123456Z").expect("ts"),
            1_796_947_200
        );
        // Valid leap day
        assert!(parse_rfc3339_utc("2024-02-29T12:00:00Z").is_ok());
        // Invalid calendar dates / signs / leap seconds MUST be rejected:
        for bad in [
            "2026-02-29T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-12-11T00:00:60Z",
            "2026-+2-11T00:00:00Z",
            "2026-12-11T00:00:00+00:00",
        ] {
            assert!(parse_rfc3339_utc(bad).is_err(), "{bad} must fail");
        }
    }

    #[test]
    fn validates_ecs_task_credentials_relative_uri_strictly() {
        let ok =
            EcsTaskCredentialProvider::new("/v2/credentials/12345678-1234-1234-1234-123456789abc")
                .expect("valid ECS relative URI");
        assert_eq!(ok.endpoint.host(), "169.254.170.2");
        assert_eq!(ok.endpoint.authority(), "169.254.170.2:80");
        assert_eq!(
            ok.endpoint.request_target(),
            "/v2/credentials/12345678-1234-1234-1234-123456789abc"
        );

        let with_query =
            EcsTaskCredentialProvider::new("/v2/credentials?id=abc123").expect("query ok");
        assert_eq!(
            with_query.endpoint.request_target(),
            "/v2/credentials?id=abc123"
        );

        for bad in [
            "",
            "v2/credentials/abc",
            "//169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/",
            "/v2/credentials/abc\r\nX-Inject: 1",
            "/v2/credentials/abc def",
            "/v2/credentials/abc#frag",
            "/v2/credentials/@evil",
            "/v2/credentials\\evil",
        ] {
            assert!(
                EcsTaskCredentialProvider::new(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }

        // EKS Pod Identity FULL_URI must still reject the ECS IP (169.254.170.2)
        // and IMDS (169.254.169.254).
        assert!(
            PodIdentityCredentialProvider::new(
                "http://169.254.170.2/v2/credentials/abc",
                PathBuf::from("/tmp/tok")
            )
            .is_err()
        );
    }
}
