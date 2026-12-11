//! EKS Pod Identity credential provider with zeroized caching and zero IMDS fallback.
//!
//! Security invariants:
//! - Never falls back to EC2 IMDS (`169.254.169.254`), preventing accidental
//!   privilege escalation to the EKS worker node instance role.
//! - Restricts `AWS_CONTAINER_CREDENTIALS_FULL_URI` strictly to link-local EKS
//!   Pod Identity (`169.254.170.23`, `[fd00:ec2::23]`) or loopback (`127.0.0.1`,
//!   `[::1]`, `localhost`) hosts.
//! - Re-reads `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` on every refresh to follow
//!   Kubernetes projected ServiceAccount token rotation seamlessly.
//! - Wraps `secret_access_key`, `session_token`, and authorization tokens in
//!   `Zeroizing<String>` and never logs secret values.

use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::AwsError;
use crate::http::{HttpEndpoint, fetch_pod_identity_json};
use crate::sigv4::days_from_civil;

/// Proactively refresh cached Pod Identity credentials 5 minutes before expiration.
const CREDENTIAL_REFRESH_MARGIN_SECS: u64 = 300;
/// Maximum Pod Identity authorization token file size (64 KiB).
const MAX_TOKEN_FILE_BYTES: usize = 64 * 1024;
/// Default timeout for talking to the local EKS Pod Identity agent.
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
}

/// Source of AWS SigV4 credentials.
pub trait CredentialProvider: Send + Sync {
    /// Returns currently valid AWS credentials, refreshing transparently if needed.
    ///
    /// # Errors
    ///
    /// Fails closed if credentials cannot be obtained or parsed.
    fn credentials(&self) -> Result<AwsCredentials, AwsError>;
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
    /// Creates a provider from explicit URI and authorization token file path.
    ///
    /// Strictly enforces that `uri` targets only EKS Pod Identity link-local
    /// (`169.254.170.23`, `[fd00:ec2::23]`) or loopback (`127.0.0.1`, `[::1]`,
    /// `localhost`) addresses.
    ///
    /// # Errors
    ///
    /// Fails closed if `uri` is malformed or targets a disallowed host.
    pub fn new(uri: &str, token_file: PathBuf) -> Result<Self, AwsError> {
        let endpoint = HttpEndpoint::parse_pod_identity(uri)?;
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
        Self::new(&uri, token_file)
    }

    fn fetch_fresh(&self) -> Result<AwsCredentials, AwsError> {
        let raw_token = fs::read(&self.token_file).map_err(|err| {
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
        let token_str = String::from_utf8(raw_token).map_err(|_| {
            AwsError::Credentials("Pod Identity token file is not valid UTF-8".to_owned())
        })?;
        let token = Zeroizing::new(token_str.trim().to_owned());
        if token.is_empty() || token.contains('\r') || token.contains('\n') {
            return Err(AwsError::Credentials(
                "Pod Identity authorization token is empty or contains invalid characters"
                    .to_owned(),
            ));
        }
        let body = fetch_pod_identity_json(&self.endpoint, token.as_str(), self.timeout)?;
        parse_pod_identity_response(&body)
    }
}

impl CredentialProvider for PodIdentityCredentialProvider {
    fn credentials(&self) -> Result<AwsCredentials, AwsError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AwsError::Credentials("system clock is before Unix epoch".to_owned()))?
            .as_secs();

        let mut guard = self
            .cache
            .lock()
            .map_err(|_| AwsError::Credentials("credential cache mutex poisoned".to_owned()))?;
        if let Some(cached) = guard.as_ref()
            && !cached.needs_refresh(now)
        {
            return Ok(cached.clone());
        }

        let fresh = self.fetch_fresh()?;
        if let Some(exp) = fresh.expiration_unix_secs
            && exp <= now
        {
            return Err(AwsError::Credentials(
                "Pod Identity agent returned already-expired credentials".to_owned(),
            ));
        }
        *guard = Some(fresh.clone());
        Ok(fresh)
    }
}

/// Builds the default credential provider from the environment.
///
/// Always prefers EKS Pod Identity (`AWS_CONTAINER_CREDENTIALS_FULL_URI` +
/// `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`). Only when `allow_static_env` is
/// explicitly `true` (for operator workstation CLI / local `kind` dev tests)
/// will it accept `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (+ optional
/// `AWS_SESSION_TOKEN`). Never falls back to EC2 IMDS (`169.254.169.254`).
///
/// # Errors
///
/// Fails closed if no allowed credential source is configured.
pub fn default_credential_provider(
    allow_static_env: bool,
) -> Result<std::sync::Arc<dyn CredentialProvider>, AwsError> {
    if std::env::var_os("AWS_CONTAINER_CREDENTIALS_FULL_URI").is_some() {
        return Ok(std::sync::Arc::new(
            PodIdentityCredentialProvider::from_env()?,
        ));
    }
    if allow_static_env {
        let access_key_id = std::env::var("AWS_ACCESS_KEY_ID").map_err(|_| {
            AwsError::Credentials(
                "neither EKS Pod Identity nor AWS_ACCESS_KEY_ID is configured (IMDS fallback is disabled)"
                    .to_owned(),
            )
        })?;
        let secret_access_key = std::env::var("AWS_SECRET_ACCESS_KEY").map_err(|_| {
            AwsError::Credentials(
                "AWS_SECRET_ACCESS_KEY is required when AWS_ACCESS_KEY_ID is set".to_owned(),
            )
        })?;
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            return Err(AwsError::Credentials(
                "static AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY must be non-empty".to_owned(),
            ));
        }
        let session_token = std::env::var("AWS_SESSION_TOKEN")
            .ok()
            .filter(|v| !v.is_empty())
            .map(Zeroizing::new);
        return Ok(std::sync::Arc::new(StaticCredentialProvider::new(
            AwsCredentials {
                access_key_id,
                secret_access_key: Zeroizing::new(secret_access_key),
                session_token,
                expiration_unix_secs: None,
            },
        )));
    }
    Err(AwsError::Credentials(
        "EKS Pod Identity environment variables (AWS_CONTAINER_CREDENTIALS_FULL_URI, AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE) are not set; IMDS and static env fallback are disabled"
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

/// Parses an EKS Pod Identity `/v1/credentials` JSON payload.
pub(crate) fn parse_pod_identity_response(body: &[u8]) -> Result<AwsCredentials, AwsError> {
    let parsed: PodIdentityJson = serde_json::from_slice(body).map_err(|_| {
        AwsError::Credentials("malformed JSON response from Pod Identity agent".to_owned())
    })?;
    if parsed.access_key_id.is_empty() || parsed.secret_access_key.is_empty() {
        return Err(AwsError::Credentials(
            "Pod Identity response missing AccessKeyId or SecretAccessKey".to_owned(),
        ));
    }
    let expiration_unix_secs = match parsed.expiration.as_deref() {
        Some(raw) => Some(parse_rfc3339_utc(raw)?),
        None => None,
    };
    Ok(AwsCredentials {
        access_key_id: parsed.access_key_id,
        secret_access_key: Zeroizing::new(parsed.secret_access_key),
        session_token: parsed.token.filter(|t| !t.is_empty()).map(Zeroizing::new),
        expiration_unix_secs,
    })
}

/// Parses a UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ` or with fractional seconds)
/// into Unix epoch seconds.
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
    let (main, _frac) = match base.split_once('.') {
        Some((m, f)) => {
            if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(AwsError::Credentials(
                    "invalid fractional seconds in Pod Identity Expiration".to_owned(),
                ));
            }
            (m, Some(f))
        }
        None => (base, None),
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
    let year: i64 = main[0..4]
        .parse()
        .map_err(|_| AwsError::Credentials("invalid year in Expiration".to_owned()))?;
    let month: u32 = main[5..7]
        .parse()
        .map_err(|_| AwsError::Credentials("invalid month in Expiration".to_owned()))?;
    let day: u32 = main[8..10]
        .parse()
        .map_err(|_| AwsError::Credentials("invalid day in Expiration".to_owned()))?;
    let hour: u64 = main[11..13]
        .parse()
        .map_err(|_| AwsError::Credentials("invalid hour in Expiration".to_owned()))?;
    let minute: u64 = main[14..16]
        .parse()
        .map_err(|_| AwsError::Credentials("invalid minute in Expiration".to_owned()))?;
    let second: u64 = main[17..19]
        .parse()
        .map_err(|_| AwsError::Credentials("invalid second in Expiration".to_owned()))?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(AwsError::Credentials(
            "out-of-range calendar component in Expiration".to_owned(),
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

        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("SUPER-SECRET-KEY"));
        assert!(!dbg.contains("SESSION-TOKEN-VALUE"));
    }

    #[test]
    fn rejects_non_link_local_pod_identity_uri_including_imds() {
        // IMDS 169.254.169.254 MUST be rejected!
        assert!(
            PodIdentityCredentialProvider::new(
                "http://169.254.169.254/latest/meta-data/",
                PathBuf::from("/tmp/tok")
            )
            .is_err()
        );
        // Arbitrary remote host MUST be rejected!
        assert!(
            PodIdentityCredentialProvider::new(
                "https://evil.example.com/creds",
                PathBuf::from("/tmp/tok")
            )
            .is_err()
        );
        // Official EKS Pod Identity agent link-local IPv4 & IPv6 accepted:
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
    fn parses_rfc3339_fractional_utc() {
        assert_eq!(
            parse_rfc3339_utc("2026-12-11T00:00:00.123456Z").expect("ts"),
            1_796_947_200
        );
        assert!(parse_rfc3339_utc("2026-12-11T00:00:00+00:00").is_err());
    }
}
