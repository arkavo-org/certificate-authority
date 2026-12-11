//! Error types for the minimal AWS KMS and DynamoDB client.
//!
//! Error messages never include AWS secret access keys, session tokens,
//! Pod Identity authorization tokens, or raw signature bytes.

use thiserror::Error;

/// Errors produced by `arkavo-aws`.
#[derive(Debug, Error)]
pub enum AwsError {
    /// Invalid configuration (region, endpoint URL, key ID, CA bundle, or credential setup).
    #[error("aws configuration error: {0}")]
    Config(String),
    /// Credential acquisition failed (Pod Identity agent unavailable, expired, or misconfigured).
    #[error("aws credentials error: {0}")]
    Credentials(String),
    /// Cryptographic or FIPS 204 encoding error.
    #[error("aws crypto error: {0}")]
    Crypto(&'static str),
    /// Network, TLS, or HTTP transport error.
    #[error("aws transport error: {0}")]
    Transport(String),
    /// AWS JSON RPC service error (`__type` + sanitized status/code).
    #[error("aws service error ({status} {code}): {message}")]
    Service {
        /// HTTP status code returned by AWS.
        status: u16,
        /// Short AWS error type/code (e.g., `ConditionalCheckFailedException`, `AccessDeniedException`).
        code: String,
        /// Sanitized service message.
        message: String,
    },
    /// Unexpected or malformed JSON/response payload from AWS.
    #[error("aws protocol error: {0}")]
    Protocol(String),
}

impl AwsError {
    /// Returns `true` when this error is a transient network or AWS throttling/5xx failure
    /// safe to retry with bounded backoff.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Service { status, code, .. } => {
                *status == 429
                    || *status >= 500
                    || matches!(
                        code.as_str(),
                        "ThrottlingException"
                            | "Throttling"
                            | "ProvisionedThroughputExceededException"
                            | "RequestLimitExceeded"
                            | "LimitExceededException"
                            | "ServiceUnavailable"
                            | "InternalServerError"
                            | "KMSInternalException"
                            | "DependencyTimeoutException"
                    )
            }
            Self::Config(_) | Self::Credentials(_) | Self::Crypto(_) | Self::Protocol(_) => false,
        }
    }

    /// Returns `true` when DynamoDB rejected a conditional write precondition.
    #[must_use]
    pub fn is_conditional_check_failed(&self) -> bool {
        matches!(
            self,
            Self::Service { code, .. } if code == "ConditionalCheckFailedException"
        )
    }
}
