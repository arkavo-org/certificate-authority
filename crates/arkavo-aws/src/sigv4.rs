//! AWS Signature Version 4 (`AWS4-HMAC-SHA256`) request signing using `aws-lc-rs`.
//!
//! Zero external date or AWS SDK dependencies: formats UTC timestamps directly
//! from `SystemTime` using Howard Hinnant's proleptic Gregorian civil-from-days
//! algorithm, and zeroizes all intermediate derived HMAC keys on drop.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::hmac;
use zeroize::Zeroizing;

use crate::AwsError;
use crate::creds::AwsCredentials;

/// Formatted UTC timestamp pair required for SigV4 headers and credential scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigV4Timestamp {
    /// `YYYYMMDD` (8 ASCII chars).
    pub date_stamp: String,
    /// `YYYYMMDD'T'HHMMSS'Z'` (16 ASCII chars).
    pub amz_date: String,
}

impl SigV4Timestamp {
    /// Returns the current UTC timestamp.
    ///
    /// # Errors
    ///
    /// Fails if system clock is before Unix epoch.
    pub fn now() -> Result<Self, AwsError> {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AwsError::Config("system clock is before Unix epoch".to_owned()))?
            .as_secs();
        Ok(Self::from_unix_secs(secs))
    }

    /// Formats `unix_secs` as UTC `YYYYMMDD` and `YYYYMMDD'T'HHMMSS'Z'`.
    #[must_use]
    pub fn from_unix_secs(unix_secs: u64) -> Self {
        let days = (unix_secs / 86_400) as i64;
        let sod = unix_secs % 86_400;
        let hour = sod / 3600;
        let minute = (sod % 3600) / 60;
        let second = sod % 60;
        let (year, month, day) = civil_from_days(days);
        let date_stamp = format!("{year:04}{month:02}{day:02}");
        let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
        Self {
            date_stamp,
            amz_date,
        }
    }
}

/// Signed request headers produced by [`sign_request`].
#[derive(Clone, Debug)]
pub struct SignedHeaders {
    /// `X-Amz-Date` header value.
    pub amz_date: String,
    /// `X-Amz-Content-Sha256` lowercase hex digest of the payload.
    pub content_sha256: String,
    /// `Authorization` header value (`AWS4-HMAC-SHA256 ...`).
    pub authorization: String,
    /// Optional `X-Amz-Security-Token` header value (wrapped in `Zeroizing`).
    pub security_token: Option<Zeroizing<String>>,
}

/// Computes AWS SigV4 headers for an HTTP request.
///
/// `extra_headers` should contain lowercase header names and trimmed values
/// (e.g., `("content-type", "application/x-amz-json-1.1")`, `("x-amz-target", "...")`).
/// `host`, `x-amz-date`, `x-amz-content-sha256`, and (when present) `x-amz-security-token`
/// are added and signed automatically.
///
/// # Errors
///
/// Fails if region, service, host, or credentials are empty.
#[allow(clippy::too_many_arguments)]
pub fn sign_request(
    method: &str,
    path: &str,
    query: &str,
    host: &str,
    region: &str,
    service: &str,
    extra_headers: &[(&str, &str)],
    payload: &[u8],
    creds: &AwsCredentials,
    timestamp: &SigV4Timestamp,
) -> Result<SignedHeaders, AwsError> {
    if region.is_empty() || service.is_empty() || host.is_empty() {
        return Err(AwsError::Config(
            "SigV4 requires non-empty host, region, and service".to_owned(),
        ));
    }
    if creds.access_key_id.is_empty() || creds.secret_access_key.is_empty() {
        return Err(AwsError::Credentials(
            "SigV4 credentials are empty".to_owned(),
        ));
    }

    let content_sha256 = sha256_hex(payload);
    let canonical_uri = canonicalize_uri(path);
    let canonical_query = canonicalize_query(query);

    let mut headers: Vec<(String, String)> = Vec::with_capacity(extra_headers.len() + 4);
    headers.push(("host".to_owned(), normalize_header_value(host)));
    headers.push(("x-amz-content-sha256".to_owned(), content_sha256.clone()));
    headers.push(("x-amz-date".to_owned(), timestamp.amz_date.clone()));
    if let Some(token) = &creds.session_token {
        headers.push((
            "x-amz-security-token".to_owned(),
            normalize_header_value(token.as_str()),
        ));
    }
    for &(name, value) in extra_headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "x-amz-content-sha256" | "x-amz-date" | "x-amz-security-token"
        ) {
            continue;
        }
        headers.push((lower, normalize_header_value(value)));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));

    let mut canonical_headers = String::new();
    let mut signed_headers = String::new();
    for (idx, (k, v)) in headers.iter().enumerate() {
        if idx > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(k);
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
    }

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{content_sha256}"
    );
    let credential_scope = format!("{}/{region}/{service}/aws4_request", timestamp.date_stamp);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{credential_scope}\n{}",
        timestamp.amz_date,
        sha256_hex(canonical_request.as_bytes())
    );

    let signature = derive_signature(
        creds.secret_access_key.as_str(),
        &timestamp.date_stamp,
        region,
        service,
        string_to_sign.as_bytes(),
    );
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    Ok(SignedHeaders {
        amz_date: timestamp.amz_date.clone(),
        content_sha256,
        authorization,
        security_token: creds.session_token.clone(),
    })
}

fn derive_signature(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    string_to_sign: &[u8],
) -> String {
    let mut initial = Zeroizing::new(Vec::with_capacity(4 + secret_key.len()));
    initial.extend_from_slice(b"AWS4");
    initial.extend_from_slice(secret_key.as_bytes());

    let k_date = hmac_sha256(&initial, date_stamp.as_bytes());
    let k_region = hmac_sha256(k_date.as_slice(), region.as_bytes());
    let k_service = hmac_sha256(k_region.as_slice(), service.as_bytes());
    let k_signing = hmac_sha256(k_service.as_slice(), b"aws4_request");
    let sig = hmac_sha256(k_signing.as_slice(), string_to_sign);
    hex_lower(sig.as_slice())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&signing_key, data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(tag.as_ref());
    out
}

/// Computes lowercase hex SHA-256 of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let d = digest::digest(&SHA256, data);
    hex_lower(d.as_ref())
}

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn normalize_header_value(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn canonicalize_uri(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(path.len() + 1);
    if !path.starts_with('/') {
        out.push('/');
    }
    for &b in path.as_bytes() {
        if b == b'/' || is_unreserved(b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn canonicalize_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (aws_uri_encode(k), aws_uri_encode(v)),
            None => (aws_uri_encode(part), String::new()),
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn aws_uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if is_unreserved(b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 -> `(year, month, day)`).
#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y, m as u32, d as u32)
}

/// Howard Hinnant's days-from-civil algorithm (`(year, month, day)` -> days since 1970-01-01).
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_roundtrips_leap_years_and_epoch() {
        let cases = [
            (0u64, "19700101", "19700101T000000Z"),
            (1_440_938_160, "20150830", "20150830T123600Z"),
            (1_709_164_800, "20240229", "20240229T000000Z"),
            (1_796_947_200, "20261211", "20261211T000000Z"),
            (2_147_483_647, "20380119", "20380119T031407Z"),
        ];
        for (unix, exp_date, exp_amz) in cases {
            let ts = SigV4Timestamp::from_unix_secs(unix);
            assert_eq!(ts.date_stamp, exp_date);
            assert_eq!(ts.amz_date, exp_amz);
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }

    #[test]
    fn official_aws_sigv4_iam_vector_derivation() {
        // Official AWS SigV4 documentation example:
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html
        let sig = derive_signature(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830",
            "us-east-1",
            "iam",
            b"AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\nf536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59",
        );
        assert_eq!(
            sig,
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn signs_kms_post_with_session_token() {
        let creds = AwsCredentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: Zeroizing::new(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            ),
            session_token: Some(Zeroizing::new("AQoDYXdzEJr///EXAMPLETOKEN".to_owned())),
            expiration_unix_secs: None,
        };
        let ts = SigV4Timestamp::from_unix_secs(1_796_947_200);
        let signed = sign_request(
            "POST",
            "/",
            "",
            "kms.us-east-1.amazonaws.com",
            "us-east-1",
            "kms",
            &[
                ("content-type", "application/x-amz-json-1.1"),
                ("x-amz-target", "TrentService.GetPublicKey"),
            ],
            br#"{"KeyId":"alias/test"}"#,
            &creds,
            &ts,
        )
        .expect("sign");

        assert!(signed.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261211/us-east-1/kms/aws4_request, "
        ));
        assert!(signed.authorization.contains(
            "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target, Signature="
        ));
        assert_eq!(signed.amz_date, "20261211T000000Z");
        assert!(signed.security_token.is_some());
    }
}
