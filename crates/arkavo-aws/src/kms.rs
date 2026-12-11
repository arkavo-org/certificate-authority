//! Minimal AWS KMS ML-DSA client (`GetPublicKey` and `Sign` with `EXTERNAL_MU`).
//!
//! Always uses `SigningAlgorithm = "ML_DSA_SHAKE_256"` and
//! `MessageType = "EXTERNAL_MU"` across every role so there is a single constant-size
//! code path with zero silent mode switch at 4 KiB.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::AwsError;
use crate::creds::CredentialProvider;
use crate::http::{
    AwsJsonTransport, DEFAULT_AWS_TIMEOUT, HttpsAwsTransport, post_json_with_retries,
};

const KMS_SERVICE: &str = "kms";
const KMS_CONTENT_TYPE: &str = "application/x-amz-json-1.1";
const KMS_TARGET_GET_PUBLIC_KEY: &str = "TrentService.GetPublicKey";
const KMS_TARGET_SIGN: &str = "TrentService.Sign";
/// Signing algorithm mandated for AWS KMS ML-DSA keys.
pub const KMS_SIGNING_ALGORITHM_ML_DSA: &str = "ML_DSA_SHAKE_256";

/// Public key metadata returned by AWS KMS `GetPublicKey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsPublicKeyInfo {
    /// Resolved KMS key ARN (`KeyId` returned by KMS).
    pub key_id: String,
    /// DER-encoded SubjectPublicKeyInfo bytes.
    pub spki_der: Vec<u8>,
    /// AWS KMS `KeySpec` (e.g., `"ML_DSA_44"`, `"ML_DSA_65"`, `"ML_DSA_87"`).
    pub key_spec: String,
    /// AWS KMS `KeyUsage` (must be `"SIGN_VERIFY"`).
    pub key_usage: String,
    /// Allowed KMS `SigningAlgorithms` (must contain `"ML_DSA_SHAKE_256"`).
    pub signing_algorithms: Vec<String>,
}

/// Minimal AWS KMS client bound to a single KMS Key ID / ARN.
pub struct KmsClient {
    key_id: String,
    transport: Arc<dyn AwsJsonTransport>,
}

impl KmsClient {
    /// Creates an HTTPS AWS KMS client pinned to Amazon Trust Services roots
    /// (or an explicit `ca_bundle`).
    ///
    /// # Errors
    ///
    /// Fails closed if `key_id` or `region` is invalid or TLS initialization fails.
    pub fn new(
        region: &str,
        key_id: &str,
        endpoint_url: Option<&str>,
        ca_bundle: Option<&Path>,
        timeout: Option<Duration>,
        creds: Arc<dyn CredentialProvider>,
    ) -> Result<Self, AwsError> {
        if key_id.trim().is_empty() {
            return Err(AwsError::Config("KMS key_id must not be empty".to_owned()));
        }
        let default_url = format!("https://kms.{region}.amazonaws.com");
        let url = endpoint_url.unwrap_or(&default_url);
        let transport = HttpsAwsTransport::new(
            region,
            url,
            ca_bundle,
            timeout.unwrap_or(DEFAULT_AWS_TIMEOUT),
            creds,
        )?;
        Ok(Self {
            key_id: key_id.to_owned(),
            transport: Arc::new(transport),
        })
    }

    /// Creates a client backed by a custom [`AwsJsonTransport`] (for tests).
    ///
    /// # Errors
    ///
    /// Fails if `key_id` is empty.
    pub fn with_transport(
        key_id: &str,
        transport: Arc<dyn AwsJsonTransport>,
    ) -> Result<Self, AwsError> {
        if key_id.trim().is_empty() {
            return Err(AwsError::Config("KMS key_id must not be empty".to_owned()));
        }
        Ok(Self {
            key_id: key_id.to_owned(),
            transport,
        })
    }

    /// Configured KMS Key ID / ARN.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Calls `TrentService.GetPublicKey` and validates `KeyUsage` and `SigningAlgorithms`.
    ///
    /// # Errors
    ///
    /// Fails closed on network/service error, invalid base64, or non-`SIGN_VERIFY` /
    /// non-`ML_DSA_SHAKE_256` keys.
    pub fn get_public_key(&self) -> Result<KmsPublicKeyInfo, AwsError> {
        #[derive(Serialize)]
        struct Req<'a> {
            #[serde(rename = "KeyId")]
            key_id: &'a str,
        }
        #[derive(Deserialize)]
        struct Resp {
            #[serde(rename = "KeyId")]
            key_id: String,
            #[serde(rename = "PublicKey")]
            public_key_b64: String,
            #[serde(rename = "KeySpec")]
            key_spec: String,
            #[serde(rename = "KeyUsage")]
            key_usage: String,
            #[serde(rename = "SigningAlgorithms", default)]
            signing_algorithms: Vec<String>,
        }

        let payload = serde_json::to_vec(&Req {
            key_id: &self.key_id,
        })
        .map_err(|err| AwsError::Protocol(err.to_string()))?;

        let raw = post_json_with_retries(
            self.transport.as_ref(),
            KMS_SERVICE,
            KMS_TARGET_GET_PUBLIC_KEY,
            KMS_CONTENT_TYPE,
            &payload,
            true,
        )?;
        let resp: Resp = serde_json::from_slice(&raw)
            .map_err(|_| AwsError::Protocol("malformed KMS GetPublicKey response".to_owned()))?;
        if resp.key_usage != "SIGN_VERIFY" {
            return Err(AwsError::Protocol(format!(
                "KMS key usage must be SIGN_VERIFY, got '{}'",
                resp.key_usage
            )));
        }
        if !resp
            .signing_algorithms
            .iter()
            .any(|alg| alg == KMS_SIGNING_ALGORITHM_ML_DSA)
        {
            return Err(AwsError::Protocol(format!(
                "KMS key does not advertise {KMS_SIGNING_ALGORITHM_ML_DSA}"
            )));
        }
        let spki_der = STANDARD
            .decode(&resp.public_key_b64)
            .map_err(|_| AwsError::Protocol("KMS PublicKey is not valid base64".to_owned()))?;
        Ok(KmsPublicKeyInfo {
            key_id: resp.key_id,
            spki_der,
            key_spec: resp.key_spec,
            key_usage: resp.key_usage,
            signing_algorithms: resp.signing_algorithms,
        })
    }

    /// Calls `TrentService.Sign` with `MessageType = "EXTERNAL_MU"` and
    /// `SigningAlgorithm = "ML_DSA_SHAKE_256"` over the 64-byte FIPS 204 $\mu$.
    ///
    /// Callers MUST verify the returned signature locally against the ceremony-pinned
    /// public key before using or persisting it.
    ///
    /// # Errors
    ///
    /// Fails closed on network/service error or invalid response encoding.
    pub fn sign_external_mu(&self, mu: &[u8; 64]) -> Result<Vec<u8>, AwsError> {
        #[derive(Serialize)]
        struct Req<'a> {
            #[serde(rename = "KeyId")]
            key_id: &'a str,
            #[serde(rename = "Message")]
            message_b64: String,
            #[serde(rename = "MessageType")]
            message_type: &'static str,
            #[serde(rename = "SigningAlgorithm")]
            signing_algorithm: &'static str,
        }
        #[derive(Deserialize)]
        struct Resp {
            #[serde(rename = "Signature")]
            signature_b64: String,
            #[serde(rename = "SigningAlgorithm")]
            signing_algorithm: Option<String>,
        }

        let payload = serde_json::to_vec(&Req {
            key_id: &self.key_id,
            message_b64: STANDARD.encode(mu),
            message_type: "EXTERNAL_MU",
            signing_algorithm: KMS_SIGNING_ALGORITHM_ML_DSA,
        })
        .map_err(|err| AwsError::Protocol(err.to_string()))?;

        let raw = post_json_with_retries(
            self.transport.as_ref(),
            KMS_SERVICE,
            KMS_TARGET_SIGN,
            KMS_CONTENT_TYPE,
            &payload,
            true,
        )?;
        let resp: Resp = serde_json::from_slice(&raw)
            .map_err(|_| AwsError::Protocol("malformed KMS Sign response".to_owned()))?;
        if let Some(alg) = resp.signing_algorithm.as_deref()
            && alg != KMS_SIGNING_ALGORITHM_ML_DSA
        {
            return Err(AwsError::Protocol(format!(
                "KMS Sign returned unexpected algorithm '{alg}'"
            )));
        }
        STANDARD
            .decode(&resp.signature_b64)
            .map_err(|_| AwsError::Protocol("KMS Signature is not valid base64".to_owned()))
    }
}
