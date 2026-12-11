//! Minimal, hardened AWS client for Arkavo MTC PKI (`arkavo-ca`, `arkavo-mtc-ctl`,
//! and `activity-mtcd`).
//!
//! Deliberately avoids the full `aws-sdk-*` dependency tree and supports only:
//! - SigV4 (`AWS4-HMAC-SHA256`) signing via `aws-lc-rs`,
//! - EKS Pod Identity and Amazon ECS/Fargate Task IAM Role credential
//!   acquisition with zeroized caching and **no IMDS fallback**,
//! - Amazon Trust Services root CA pinning (embedded Amazon Root CA 1–4),
//! - AWS KMS ML-DSA `GetPublicKey` and `Sign` (`MessageType = "EXTERNAL_MU"`,
//!   `SigningAlgorithm = "ML_DSA_SHAKE_256"`), with pure-Rust FIPS 202 SHAKE256,
//! - Amazon DynamoDB strongly consistent `GetItem` and conditional `UpdateItem`
//!   with explicit `endpoint_url` support for PrivateLink Interface VPC Endpoints.

pub mod creds;
pub mod dynamodb;
pub mod error;
pub mod http;
pub mod kms;
pub mod roots;
pub mod shake256;
pub mod sigv4;

pub use creds::{
    AwsCredentials, CredentialProvider, EcsTaskCredentialProvider, PodIdentityCredentialProvider,
    StaticCredentialProvider, default_credential_provider,
};
pub use dynamodb::{
    DynamoDbClient, DynamoItem, DynamoUpdateOutcome, DynamoUpdateRequest, dynamo_str, dynamo_u64,
    get_dynamo_str, get_dynamo_u64,
};
pub use error::AwsError;
pub use http::{
    AwsHttpResponse, AwsJsonTransport, DEFAULT_AWS_TIMEOUT, HttpEndpoint, HttpsAwsTransport,
};
pub use kms::{KMS_SIGNING_ALGORITHM_ML_DSA, KmsClient, KmsPublicKeyInfo};
pub use roots::{amazon_trust_services_roots, root_store_from_pem, root_store_from_pem_file};
pub use shake256::{Shake256, ml_dsa_external_mu, shake256_64};
pub use sigv4::{SigV4Timestamp, SignedHeaders, hex_lower, sha256_hex, sign_request};
