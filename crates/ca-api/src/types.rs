//! Request and response bodies of the CA restricted API.
//!
//! JSON field names are part of the wire contract; see `docs/architecture.md`
//! §4.2.

use serde::{Deserialize, Serialize};

/// Media type of a COSE_Sign1 request body.
pub const COSE_SIGN1_MEDIA_TYPE: &str = "application/cose; cose-type=\"cose-sign1\"";
/// Media type of an error response (RFC 9457).
pub const PROBLEM_MEDIA_TYPE: &str = "application/problem+json";

/// Certificate profiles the CA offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Profile {
    /// Merkle Tree Certificate (draft-ietf-plants-merkle-tree-certs-09) for TLS
    /// server authentication. Subject key must be ML-DSA-44/65/87.
    #[serde(rename = "mtc-tls-server")]
    MtcTlsServer,
}

impl Profile {
    /// The wire name of the profile.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MtcTlsServer => "mtc-tls-server",
        }
    }
}

/// How the RA validated control of an identifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validation {
    /// Validation method, e.g. `http-01`, `dns-01`, `tls-alpn-01`.
    pub method: String,
    /// When validation completed, Unix seconds.
    pub validated_at: u64,
}

/// An identifier the RA validated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identifier {
    /// Identifier type. Only `dns` is defined.
    #[serde(rename = "type")]
    pub kind: String,
    /// The identifier value, e.g. a lower-case DNS name.
    pub value: String,
    /// How and when control was validated.
    pub validation: Validation,
}

/// Optional validity request.
///
/// A hint in the past, shorter than one hour, longer than seven days, or past
/// the CA anchor's notAfter is rejected. The CA does not clamp it. Without a
/// hint the CA uses seven days, ending no later than the anchor's notAfter.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidityHint {
    /// Requested notAfter, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
}

/// `POST /v1/issue` body (`op = "issue"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueRequest {
    /// Idempotency key, unique per client. Retries with the same key return the
    /// same issuance.
    pub request_id: String,
    /// Requested profile.
    pub profile: Profile,
    /// DER PKCS#10 CSR, base64url without padding.
    pub csr: String,
    /// Validated identifiers. Must equal the CSR's subjectAltName set.
    pub identifiers: Vec<Identifier>,
    /// Optional validity request.
    #[serde(default)]
    pub validity_hint: ValidityHint,
}

/// State of an issuance at the CA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IssuanceState {
    /// Accepted and durably appended to the issuance log; the certificate is
    /// waiting for the next checkpoint and cosignatures.
    Logged,
    /// The certificate is available.
    Issued,
    /// Policy refused the request. Nothing was logged.
    Rejected,
}

/// `POST /v1/issue` response (202).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueResponse {
    /// Opaque handle for status queries.
    pub issuance_id: String,
    /// Current state.
    pub state: IssuanceState,
    /// Certificate serial number, `0x`-prefixed lower-case hex.
    pub serial: String,
    /// MTC issuance log number (MTC profile only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_number: Option<u16>,
    /// MTC log index (MTC profile only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u64>,
    /// Suggested seconds before polling status.
    pub retry_after: u64,
}

/// `POST /v1/issue/status` body (`op = "issue-status"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusRequest {
    /// Handle from [`IssueResponse::issuance_id`].
    pub issuance_id: String,
}

/// `POST /v1/issue/status` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    /// Current state.
    pub state: IssuanceState,
    /// Serial number, `0x`-prefixed lower-case hex.
    pub serial: String,
    /// PEM standalone MTC certificate. Present when `issued`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    /// PEM landmark-relative certificate (MTC only), once a covering landmark
    /// has been allocated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landmark_certificate_pem: Option<String>,
    /// notBefore, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<u64>,
    /// notAfter, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
    /// Reason when `rejected`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// RFC 9457 problem details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// Problem type URI, e.g. `urn:arkavo:ca:error:unauthorized`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Short summary.
    pub title: String,
    /// HTTP status.
    pub status: u16,
    /// Human-readable detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Formats a serial number the way the API expects (`0x` + lower-case hex,
/// no leading zeros except for zero itself).
#[must_use]
pub fn format_serial(serial: u64) -> String {
    format!("{serial:#x}")
}

/// Parses an API serial number (`0x`-prefixed hex) that fits in 64 bits.
#[must_use]
pub fn parse_serial(text: &str) -> Option<u64> {
    let hex = text.strip_prefix("0x")?;
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_round_trip() {
        let s = (1u64 << 48) | 5;
        assert_eq!(format_serial(s), "0x1000000000005");
        assert_eq!(parse_serial(&format_serial(s)), Some(s));
        assert_eq!(parse_serial("12"), None);
        assert_eq!(parse_serial("0x"), None);
        assert_eq!(parse_serial("0x11111111111111111"), None);
    }

    #[test]
    fn profile_wire_names() -> Result<(), serde_json::Error> {
        assert_eq!(
            serde_json::to_string(&Profile::MtcTlsServer)?,
            "\"mtc-tls-server\""
        );
        assert!(serde_json::from_str::<Profile>("\"x509-tls-server\"").is_err());
        Ok(())
    }

    #[test]
    fn request_types_reject_unknown_fields() {
        assert!(
            serde_json::from_str::<StatusRequest>(r#"{"issuance_id":"id","extra":1}"#).is_err()
        );
        assert!(
            serde_json::from_str::<IssueRequest>(
                r#"{"request_id":"r","profile":"mtc-tls-server","csr":"AA","identifiers":[],"extra":true}"#
            )
            .is_err()
        );
    }
}
