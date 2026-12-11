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
    /// TLS handshake or certificate verification error (never retried).
    #[error("aws tls error: {0}")]
    Tls(String),
    /// Network or HTTP transport error.
    #[error("aws transport error: {0}")]
    Transport(String),
    /// Ambiguous outcome on a non-idempotent request (e.g., transport failure or 5xx
    /// after request transmission on DynamoDB `UpdateItem` — server may have committed).
    #[error("aws ambiguous commit error: {0}")]
    Ambiguous(String),
    /// AWS JSON RPC service error (`__type` + sanitized status/code).
    #[error("aws service error ({status} {code}): {message}")]
    Service {
        /// HTTP status code returned by AWS.
        status: u16,
        /// Short AWS error type/code (e.g., `ConditionalCheckFailedException`, `AccessDeniedException`).
        code: String,
        /// Sanitized service message (control characters stripped).
        message: String,
    },
    /// Unexpected or malformed JSON/response payload from AWS.
    #[error("aws protocol error: {0}")]
    Protocol(String),
}

impl AwsError {
    /// Returns `true` when this error is a definite pre-commit AWS throttling response
    /// safe to retry even for non-idempotent conditional writes.
    #[must_use]
    pub fn is_throttling(&self) -> bool {
        matches!(
            self,
            Self::Service { status, code, .. }
                if *status == 429
                    || matches!(
                        code.as_str(),
                        "ThrottlingException"
                            | "Throttling"
                            | "ProvisionedThroughputExceededException"
                            | "RequestLimitExceeded"
                            | "LimitExceededException"
                    )
        )
    }

    /// Returns `true` when this error is safe to retry for **idempotent** operations
    /// (`GetPublicKey`, `Sign`, `GetItem`). Never retries TLS or config errors.
    #[must_use]
    pub fn is_retryable_idempotent(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Service { status, code, .. } => {
                self.is_throttling()
                    || *status >= 500
                    || matches!(
                        code.as_str(),
                        "ServiceUnavailable"
                            | "InternalServerError"
                            | "KMSInternalException"
                            | "DependencyTimeoutException"
                    )
            }
            Self::Config(_)
            | Self::Credentials(_)
            | Self::Crypto(_)
            | Self::Tls(_)
            | Self::Ambiguous(_)
            | Self::Protocol(_) => false,
        }
    }

    /// Returns `true` when AWS rejected the request due to an expired or invalidated
    /// temporary credential/session token, warranting a single cache invalidation + retry.
    #[must_use]
    pub fn is_expired_or_invalid_token(&self) -> bool {
        matches!(
            self,
            Self::Service { code, .. }
                if matches!(
                    code.as_str(),
                    "ExpiredTokenException"
                        | "ExpiredToken"
                        | "UnrecognizedClientException"
                        | "InvalidClientTokenId"
                        | "InvalidSignatureException"
                )
        )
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
