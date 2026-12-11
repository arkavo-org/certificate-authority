//! Native AWS KMS ML-DSA signer backend (`aws-kms`).
//!
//! Uses FIPS 140-3 Level 3 HSM-backed AWS KMS ML-DSA keys (`ML_DSA_44` for
//! `SignerRole::CaCosigner`, `ML_DSA_87` for `SignerRole::LogOperator`) with:
//! - `SigningAlgorithm = "ML_DSA_SHAKE_256"` and `MessageType = "EXTERNAL_MU"`
//!   across every role (single constant-size code path, handles >4 KiB payloads),
//! - mandatory startup `GetPublicKey` constant-time verification against a
//!   ceremony-pinned SHA-256 hash (`pinned_spki_sha256`) BEFORE parsing SPKI DER,
//! - mandatory local ML-DSA verification (`MlDsaPublicKey::verify`) on every
//!   returned signature before handing it to callers,
//! - EKS Pod Identity credentials by default (zero EC2 IMDS fallback).

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use arkavo_aws::{KmsClient, default_credential_provider, ml_dsa_external_mu, sha256_hex};
use arkavo_ca_api::{MlDsaLevel, MlDsaPublicKey};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use serde::{Deserialize, Serialize};

use crate::fs_guard::check_hardened_file;
use crate::signer::{Signer, SignerBackend, SignerError, SignerRole};

/// Configuration for the native AWS KMS ML-DSA signer backend (`aws-kms`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsKmsConfig {
    /// AWS region (e.g., `"us-east-1"`).
    pub region: String,
    /// AWS KMS Key ARN or key ID for this role.
    pub key_id: String,
    /// Mandatory 64-char lowercase hex SHA-256 of the ceremony-pinned RFC 9881 SPKI DER.
    ///
    /// Startup calls `GetPublicKey` and refuses to boot if the returned SPKI
    /// hash differs from `pinned_spki_sha256`.
    pub pinned_spki_sha256: String,
    /// Optional explicit HTTPS endpoint URL (e.g., AWS PrivateLink Interface VPC Endpoint).
    #[serde(default)]
    pub endpoint_url: Option<String>,
    /// Optional custom PEM CA bundle overriding embedded Amazon Trust Services roots
    /// (must pass hardened `fs_guard` checks: non-symlink, non-writable, root/admin-owned).
    #[serde(default)]
    pub ca_bundle: Option<PathBuf>,
    /// Optional request timeout in seconds (default `15`).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Explicit opt-in allowing static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`
    /// env vars when EKS Pod Identity is absent (for local `kind`/dev testing only;
    /// refused outside `.test` without `--allow-documentation-pen`; IMDS is always disabled).
    #[serde(default)]
    pub allow_static_env_credentials: bool,
}

impl fmt::Debug for AwsKmsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsConfig")
            .field("region", &self.region)
            .field("key_id", &self.key_id)
            .field("pinned_spki_sha256", &self.pinned_spki_sha256)
            .field("endpoint_url", &self.endpoint_url)
            .field("ca_bundle", &self.ca_bundle)
            .field("timeout_secs", &self.timeout_secs)
            .field(
                "allow_static_env_credentials",
                &self.allow_static_env_credentials,
            )
            .finish()
    }
}

/// Role-bound native AWS KMS ML-DSA signer.
pub struct AwsKmsSigner {
    role: SignerRole,
    public_key: MlDsaPublicKey,
    client: KmsClient,
}

impl fmt::Debug for AwsKmsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsSigner")
            .field("role", &self.role)
            .field("key_id", &self.public_key.key_id())
            .field("kms_key_id", &self.client.key_id())
            .finish()
    }
}

impl AwsKmsSigner {
    /// Connects to AWS KMS, fetches and verifies the public key against
    /// `config.pinned_spki_sha256` and `role.level()`, and returns a bound signer.
    ///
    /// # Errors
    ///
    /// Fails closed if credentials are missing, `ca_bundle` fails `fs_guard`,
    /// `pinned_spki_sha256` is malformed or mismatched, KMS returns the wrong
    /// ML-DSA level or key usage, or the KMS endpoint is unreachable.
    pub fn open(role: SignerRole, config: &AwsKmsConfig) -> Result<Self, SignerError> {
        let timeout = match config.timeout_secs {
            Some(0) => {
                return Err(SignerError::Backend(
                    "aws-kms timeout_secs must be at least 1",
                ));
            }
            Some(secs) => Some(Duration::from_secs(secs)),
            None => None,
        };
        if let Some(ca_bundle) = &config.ca_bundle {
            check_hardened_file(ca_bundle, false).map_err(|err| {
                tracing::error!(role = %role, path = %ca_bundle.display(), error = %err.message(), "aws_kms.ca_bundle_rejected");
                SignerError::Backend("aws-kms ca_bundle failed hardened file checks")
            })?;
        }
        if config.allow_static_env_credentials {
            tracing::warn!(
                role = %role,
                "aws-kms allow_static_env_credentials is enabled; use EKS Pod Identity in production"
            );
        }
        let creds =
            default_credential_provider(config.allow_static_env_credentials).map_err(|err| {
                tracing::error!(role = %role, error = %err, "aws_kms.credentials_unavailable");
                SignerError::Backend("aws-kms credentials unavailable")
            })?;
        let client = KmsClient::new(
            &config.region,
            &config.key_id,
            config.endpoint_url.as_deref(),
            config.ca_bundle.as_deref(),
            timeout,
            creds,
        )
        .map_err(|err| {
            tracing::error!(role = %role, error = %err, "aws_kms.client_init_failed");
            SignerError::Backend("invalid aws-kms client configuration")
        })?;
        Self::open_with_client(role, &config.pinned_spki_sha256, client)
    }

    /// Initializes an [`AwsKmsSigner`] using a pre-constructed [`KmsClient`]
    /// (used directly by unit/integration tests).
    ///
    /// Checks `sha256(spki_der) == pinned_spki_sha256` in constant time BEFORE
    /// parsing the SPKI DER bytes.
    ///
    /// # Errors
    ///
    /// Fails closed on malformed or mismatched `pinned_spki_sha256`, wrong ML-DSA
    /// parameter set, non-canonical SPKI DER, or KMS failure.
    pub fn open_with_client(
        role: SignerRole,
        pinned_spki_sha256: &str,
        client: KmsClient,
    ) -> Result<Self, SignerError> {
        if !is_valid_sha256_hex(pinned_spki_sha256) {
            return Err(SignerError::Backend(
                "aws-kms pinned_spki_sha256 must be 64 lowercase hex characters",
            ));
        }

        let info = client.get_public_key().map_err(|err| {
            tracing::error!(role = %role, error = %err, "aws_kms.get_public_key_failed");
            SignerError::Backend("aws-kms GetPublicKey failed")
        })?;

        // Check ceremony-pinned SPKI hash BEFORE parsing untrusted ASN.1/DER bytes.
        let actual_pin = sha256_hex(&info.spki_der);
        if verify_slices_are_equal(actual_pin.as_bytes(), pinned_spki_sha256.as_bytes()).is_err() {
            tracing::error!(
                role = %role,
                expected_pin = %pinned_spki_sha256,
                actual_pin = %actual_pin,
                "aws_kms.spki_pin_mismatch"
            );
            return Err(SignerError::Backend(
                "aws-kms GetPublicKey SPKI SHA-256 does not match pinned_spki_sha256",
            ));
        }

        let expected_level = role.level();
        let expected_spec = kms_key_spec_for_level(expected_level);
        if info.key_spec != expected_spec {
            tracing::error!(
                role = %role,
                expected_spec = %expected_spec,
                actual_spec = %info.key_spec,
                "aws_kms.key_spec_mismatch"
            );
            return Err(SignerError::Backend(
                "aws-kms KeySpec does not match required ML-DSA role level",
            ));
        }

        let public_key = MlDsaPublicKey::from_spki_der(&info.spki_der)?;
        let actual_level = public_key.level();
        if actual_level != expected_level {
            return Err(SignerError::Level {
                role,
                expected: expected_level,
                actual: actual_level,
            });
        }

        Ok(Self {
            role,
            public_key,
            client,
        })
    }
}

impl Signer for AwsKmsSigner {
    fn role(&self) -> SignerRole {
        self.role
    }

    fn backend(&self) -> SignerBackend {
        SignerBackend::AwsKms
    }

    fn public_key(&self) -> &MlDsaPublicKey {
        &self.public_key
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
        let mu = ml_dsa_external_mu(self.public_key.raw(), b"", msg)
            .map_err(|_| SignerError::Backend("failed to compute FIPS 204 EXTERNAL_MU"))?;
        let sig = self.client.sign_external_mu(&mu).map_err(|err| {
            tracing::error!(role = %self.role, error = %err, "aws_kms.sign_failed");
            SignerError::Backend("aws-kms Sign(EXTERNAL_MU) failed")
        })?;
        if sig.len() != self.role.level().signature_len() {
            return Err(SignerError::SignatureLength);
        }
        // Mandatory local verification catches EXTERNAL_MU mismatch, key substitution,
        // or corrupted KMS responses before any signature is persisted or emitted.
        self.public_key.verify(msg, &sig).map_err(|_| {
            tracing::error!(role = %self.role, "aws_kms.local_verify_failed");
            SignerError::Backend("aws-kms signature failed local verification")
        })?;
        Ok(sig)
    }
}

/// Canonical AWS KMS `KeySpec` string for an [`MlDsaLevel`].
#[must_use]
pub const fn kms_key_spec_for_level(level: MlDsaLevel) -> &'static str {
    match level {
        MlDsaLevel::L44 => "ML_DSA_44",
        MlDsaLevel::L65 => "ML_DSA_65",
        MlDsaLevel::L87 => "ML_DSA_87",
    }
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use arkavo_aws::{AwsError, AwsHttpResponse, AwsJsonTransport};
    use arkavo_ca_api::MlDsaKey;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    struct MockKmsTransport {
        key: MlDsaKey,
        key_spec: String,
        expected_msg_by_mu: Mutex<Vec<([u8; 64], Vec<u8>)>>,
        corrupt_sig: bool,
        throttle_first_n: AtomicUsize,
    }

    impl MockKmsTransport {
        fn new(level: MlDsaLevel) -> Self {
            Self {
                key: MlDsaKey::generate(level).expect("gen"),
                key_spec: kms_key_spec_for_level(level).to_owned(),
                expected_msg_by_mu: Mutex::new(Vec::new()),
                corrupt_sig: false,
                throttle_first_n: AtomicUsize::new(0),
            }
        }

        fn register_message(&self, msg: &[u8]) {
            let mu = ml_dsa_external_mu(self.key.public_key().raw(), b"", msg).expect("mu");
            self.expected_msg_by_mu
                .lock()
                .expect("lock")
                .push((mu, msg.to_vec()));
        }

        fn spki_pin(&self) -> String {
            sha256_hex(&self.key.public_key().spki_der())
        }
    }

    impl AwsJsonTransport for MockKmsTransport {
        fn post_json(
            &self,
            service: &str,
            target: &str,
            content_type: &str,
            body: &[u8],
        ) -> Result<AwsHttpResponse, AwsError> {
            assert_eq!(service, "kms");
            assert_eq!(content_type, "application/x-amz-json-1.1");
            if self
                .throttle_first_n
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok()
            {
                return Ok(AwsHttpResponse {
                    status: 400,
                    body: br#"{"__type":"ThrottlingException","message":"Rate exceeded"}"#.to_vec(),
                });
            }

            let req: serde_json::Value = serde_json::from_slice(body).expect("json");
            match target {
                "TrentService.GetPublicKey" => {
                    let resp = serde_json::json!({
                        "KeyId": req["KeyId"],
                        "PublicKey": STANDARD.encode(self.key.public_key().spki_der()),
                        "KeySpec": self.key_spec,
                        "KeyUsage": "SIGN_VERIFY",
                        "SigningAlgorithms": ["ML_DSA_SHAKE_256"]
                    });
                    Ok(AwsHttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&resp).expect("resp"),
                    })
                }
                "TrentService.Sign" => {
                    assert_eq!(req["MessageType"], "EXTERNAL_MU");
                    assert_eq!(req["SigningAlgorithm"], "ML_DSA_SHAKE_256");
                    let mu_bytes = STANDARD
                        .decode(req["Message"].as_str().expect("Message"))
                        .expect("b64");
                    let mu: [u8; 64] = mu_bytes.try_into().expect("64 bytes mu");
                    let msg = self
                        .expected_msg_by_mu
                        .lock()
                        .expect("lock")
                        .iter()
                        .find(|(m, _)| *m == mu)
                        .map(|(_, data)| data.clone())
                        .expect("EXTERNAL_MU matches registered FIPS 204 mu");
                    let mut sig = self.key.sign(&msg).expect("sign");
                    if self.corrupt_sig {
                        sig[0] ^= 0xFF;
                    }
                    let resp = serde_json::json!({
                        "KeyId": req["KeyId"],
                        "Signature": STANDARD.encode(sig),
                        "SigningAlgorithm": "ML_DSA_SHAKE_256"
                    });
                    Ok(AwsHttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&resp).expect("resp"),
                    })
                }
                other => Err(AwsError::Protocol(format!("unexpected KMS target {other}"))),
            }
        }
    }

    #[test]
    fn signs_ca_cosigner_and_large_log_operator_payloads_via_external_mu() {
        let mock44 = Arc::new(MockKmsTransport::new(MlDsaLevel::L44));
        mock44.throttle_first_n.store(1, Ordering::SeqCst);
        let msg44 = b"oid/1.3.6.1.4.1.55555.1001.0.1\n1\nAAAA\n";
        mock44.register_message(msg44);
        let client44 =
            KmsClient::with_transport("arn:aws:kms:us-east-1:111122223333:key/ca", mock44.clone())
                .expect("client");
        let signer44 =
            AwsKmsSigner::open_with_client(SignerRole::CaCosigner, &mock44.spki_pin(), client44)
                .expect("open44");
        assert_eq!(signer44.backend(), SignerBackend::AwsKms);
        let sig44 = signer44.sign(msg44).expect("sign44");
        signer44
            .public_key()
            .verify(msg44, &sig44)
            .expect("verify44");

        let mock87 = Arc::new(MockKmsTransport::new(MlDsaLevel::L87));
        let large_msg = vec![0x5Au8; 8192];
        mock87.register_message(&large_msg);
        let client87 =
            KmsClient::with_transport("arn:aws:kms:us-east-1:111122223333:key/op", mock87.clone())
                .expect("client");
        let signer87 =
            AwsKmsSigner::open_with_client(SignerRole::LogOperator, &mock87.spki_pin(), client87)
                .expect("open87");
        let sig87 = signer87.sign(&large_msg).expect("sign87");
        signer87
            .public_key()
            .verify(&large_msg, &sig87)
            .expect("verify87");
    }

    #[test]
    fn refuses_pinned_spki_mismatch_and_wrong_key_spec() {
        let mock = Arc::new(MockKmsTransport::new(MlDsaLevel::L44));
        let wrong_pin = "0".repeat(64);
        let client =
            KmsClient::with_transport("arn:aws:kms:us-east-1:111122223333:key/ca", mock.clone())
                .expect("client");
        let err = AwsKmsSigner::open_with_client(SignerRole::CaCosigner, &wrong_pin, client)
            .expect_err("pin mismatch must fail");
        assert!(matches!(err, SignerError::Backend(_)));

        let client2 =
            KmsClient::with_transport("arn:aws:kms:us-east-1:111122223333:key/ca", mock.clone())
                .expect("client");
        let err2 =
            AwsKmsSigner::open_with_client(SignerRole::LogOperator, &mock.spki_pin(), client2)
                .expect_err("wrong level must fail");
        assert!(matches!(err2, SignerError::Backend(_)));
    }

    #[test]
    fn local_verification_rejects_corrupted_kms_signature() {
        let mut inner = MockKmsTransport::new(MlDsaLevel::L44);
        inner.corrupt_sig = true;
        let mock = Arc::new(inner);
        let msg = b"checkpoint";
        mock.register_message(msg);
        let client =
            KmsClient::with_transport("arn:aws:kms:us-east-1:111122223333:key/ca", mock.clone())
                .expect("client");
        let signer =
            AwsKmsSigner::open_with_client(SignerRole::CaCosigner, &mock.spki_pin(), client)
                .expect("open");
        let err = signer.sign(msg).expect_err("corrupt signature must fail");
        assert!(matches!(err, SignerError::Backend(_)));
    }
}
