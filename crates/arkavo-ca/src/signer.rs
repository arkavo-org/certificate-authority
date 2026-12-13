//! Role-bound ML-DSA signer. The trait cannot export a seed or PKCS#8.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arkavo_ca_api::{KeyError, MlDsaKey, MlDsaLevel, MlDsaPublicKey};
use serde::{Deserialize, Serialize};

pub use crate::signer_aws_kms::{AwsKmsConfig, AwsKmsSigner, kms_key_spec_for_level};
pub use crate::signer_envelope::{
    CommandKmsUnwrapper, DEFAULT_PBKDF2_ITERATIONS, EnvelopeSealedSigner, FileKekUnwrapper,
    KeyUnwrapper, MAX_PBKDF2_ITERATIONS, MIN_PBKDF2_ITERATIONS, SEALED_KEY_AAD_PREFIX,
    SEALED_KEY_VERSION, SealedKeyEnvelope, WrapMetadata, seal_key_with_kms_dek,
    seal_key_with_passphrase, unwrap_dek_with_kek, wrap_dek_with_kek, write_envelope_file,
};
pub use crate::signer_pkcs11::{MockPkcs11Session, Pkcs11Config, Pkcs11Session, Pkcs11Signer};

/// Why a signer could not be constructed or used.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    /// The key file could not be read or did not match the role.
    #[error("signer key: {0}")]
    Key(#[from] KeyError),
    /// The PKCS#8 parameter set is not the one this role is allowed to use.
    #[error("role {role} requires {expected}, file has {actual}")]
    Level {
        /// The role that was requested.
        role: SignerRole,
        /// The parameter set that role uses.
        expected: MlDsaLevel,
        /// The parameter set in the file.
        actual: MlDsaLevel,
    },
    /// The module returned a signature of the wrong length.
    #[error("signature length")]
    SignatureLength,
    /// Two configured identities share one public key.
    #[error("public key of {role} is also {other}")]
    SharedSpki {
        /// The identity being checked.
        role: String,
        /// The earlier identity with the same SPKI.
        other: String,
    },
    /// A configured identity has an empty SPKI.
    #[error("public key of {0} is empty")]
    EmptySpki(String),
    /// A signer backend (HSM, PKCS#11, or envelope KMS) rejected the operation.
    #[error("signer backend: {0}")]
    Backend(&'static str),
}

/// Signer backend selection (`software` | `pkcs11` | `kms-envelope` | `aws-kms`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignerBackend {
    /// Raw `0600` PKCS#8 PEM file on disk ([`SoftwareSigner`]).
    #[default]
    Software,
    /// PKCS#11 hardware/cloud HSM token ([`Pkcs11Signer`]) with non-exportable signing.
    Pkcs11,
    /// KMS-wrapped in-memory software signing ([`EnvelopeSealedSigner`]): the PKCS#8
    /// key is encrypted at rest under a KMS/KEK/passphrase-protected DEK and unwrapped
    /// into zeroized CA process memory at startup for local ML-DSA signing (this is
    /// **not** remote HSM signing).
    KmsEnvelope,
    /// Native AWS KMS ML-DSA HSM-backed remote signing ([`AwsKmsSigner`]) via `EXTERNAL_MU`.
    AwsKms,
}

impl SignerBackend {
    /// Resolve the backend shared by daemon startup and offline wiring checks.
    /// A single backend table implies its backend when no selector is supplied.
    ///
    /// # Errors
    /// Rejects multiple backend tables or a selector inconsistent with the table.
    pub fn resolve(
        explicit: Option<Self>,
        has_pkcs11: bool,
        has_envelope: bool,
        has_aws_kms: bool,
    ) -> Result<Self, &'static str> {
        let inferred = match (has_pkcs11, has_envelope, has_aws_kms) {
            (false, false, false) => return Ok(explicit.unwrap_or_default()),
            (true, false, false) => Self::Pkcs11,
            (false, true, false) => Self::KmsEnvelope,
            (false, false, true) => Self::AwsKms,
            _ => {
                return Err(
                    "signer cannot configure multiple backend tables (pkcs11, kms-envelope, aws-kms)",
                );
            }
        };
        if explicit.is_some_and(|backend| backend != inferred) {
            return Err("signer backend conflicts with configured backend table");
        }
        Ok(inferred)
    }

    /// Parses a CLI/config signer backend name (`software`, `pkcs11`, `kms-envelope`, `aws-kms`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "software" => Some(Self::Software),
            "pkcs11" => Some(Self::Pkcs11),
            "kms-envelope" => Some(Self::KmsEnvelope),
            "aws-kms" => Some(Self::AwsKms),
            _ => None,
        }
    }

    /// Canonical kebab-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::Pkcs11 => "pkcs11",
            Self::KmsEnvelope => "kms-envelope",
            Self::AwsKms => "aws-kms",
        }
    }
}

impl fmt::Display for SignerBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Envelope-sealed signer configuration (`kms-envelope`).
///
/// Note: `kms-envelope` performs **KMS-wrapped in-memory software signing**, not
/// remote HSM signing. The ML-DSA private key is decrypted into zeroized process
/// memory at startup using a DEK unwrapped via `passphrase_file`, `kek_file`, or
/// `kms_command`. For non-exportable hardware signing, use `pkcs11`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KmsEnvelopeConfig {
    /// Path to the `0600` JSON sealed-key envelope file.
    pub envelope_path: PathBuf,
    /// Optional `0600` passphrase file (for `passphrase-pbkdf2` envelopes).
    #[serde(default)]
    pub passphrase_file: Option<PathBuf>,
    /// Optional `0600` 32-byte local KEK file (for `kms-dek` envelopes wrapped with a local KEK).
    #[serde(default)]
    pub kek_file: Option<PathBuf>,
    /// Optional external KMS decrypt helper program (e.g., wrapper for AWS/GCP/Azure KMS).
    #[serde(default)]
    pub kms_command: Option<PathBuf>,
    /// Arguments passed to `kms_command`.
    #[serde(default)]
    pub kms_args: Vec<String>,
    /// Whether `kms_command` writes standard base64 DEK to stdout (default: raw 32 bytes).
    #[serde(default)]
    pub kms_base64_output: bool,
}

impl fmt::Debug for KmsEnvelopeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KmsEnvelopeConfig")
            .field("envelope_path", &self.envelope_path)
            .field("passphrase_file", &self.passphrase_file)
            .field("kek_file", &self.kek_file)
            .field("kms_command", &self.kms_command)
            .field("kms_args_len", &self.kms_args.len())
            .field("kms_base64_output", &self.kms_base64_output)
            .finish()
    }
}

/// Complete signer backend configuration for one [`SignerRole`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignerConfig {
    /// Software PKCS#8 PEM file (`0600`).
    Software {
        /// Path to the `0600` PKCS#8 PEM private key.
        path: PathBuf,
    },
    /// Feature-gated PKCS#11 HSM token.
    Pkcs11(Pkcs11Config),
    /// Envelope-sealed key unwrapped into zeroized memory on startup.
    KmsEnvelope(KmsEnvelopeConfig),
    /// Native AWS KMS ML-DSA remote signer (`EXTERNAL_MU`).
    AwsKms(AwsKmsConfig),
}

/// Constructs a role-bound [`Signer`] from [`SignerConfig`] without leaking key material.
///
/// # Errors
///
/// Fails closed if backend configuration is ambiguous/missing, permissions are
/// invalid, or the key cannot be opened for `role`.
pub fn open_signer(
    role: SignerRole,
    config: &SignerConfig,
) -> Result<Arc<dyn Signer>, SignerError> {
    match config {
        SignerConfig::Software { path } => {
            Ok(Arc::new(SoftwareSigner::open(role, path)?) as Arc<dyn Signer>)
        }
        SignerConfig::Pkcs11(cfg) => {
            Ok(Arc::new(Pkcs11Signer::open(role, cfg)?) as Arc<dyn Signer>)
        }
        SignerConfig::KmsEnvelope(cfg) => {
            let modes = usize::from(cfg.passphrase_file.is_some())
                + usize::from(cfg.kek_file.is_some())
                + usize::from(cfg.kms_command.is_some());
            if modes != 1 {
                return Err(SignerError::Backend(
                    "kms-envelope requires exactly one of passphrase_file, kek_file, or kms_command",
                ));
            }
            if let Some(passphrase_file) = &cfg.passphrase_file {
                let signer = EnvelopeSealedSigner::open_passphrase_file(
                    role,
                    &cfg.envelope_path,
                    passphrase_file,
                )?;
                return Ok(Arc::new(signer) as Arc<dyn Signer>);
            }
            if let Some(kek_file) = &cfg.kek_file {
                let unwrapper = FileKekUnwrapper::new(kek_file.clone());
                let signer = EnvelopeSealedSigner::open_with_unwrapper(
                    role,
                    &cfg.envelope_path,
                    &unwrapper,
                )?;
                return Ok(Arc::new(signer) as Arc<dyn Signer>);
            }
            if let Some(program) = &cfg.kms_command {
                let unwrapper = CommandKmsUnwrapper::new(
                    program.clone(),
                    cfg.kms_args.clone(),
                    cfg.kms_base64_output,
                );
                let signer = EnvelopeSealedSigner::open_with_unwrapper(
                    role,
                    &cfg.envelope_path,
                    &unwrapper,
                )?;
                return Ok(Arc::new(signer) as Arc<dyn Signer>);
            }
            Err(SignerError::Backend("unconfigured kms-envelope unwrapper"))
        }
        SignerConfig::AwsKms(cfg) => {
            Ok(Arc::new(AwsKmsSigner::open(role, cfg)?) as Arc<dyn Signer>)
        }
    }
}

/// Which messages this handle is allowed to sign.
///
/// The role is fixed at construction. `sign` does not take a role, so a
/// log-operator handle cannot be asked to sign a subtree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerRole {
    /// ML-DSA-44. `CosignedSubtree` and checkpoint signing only.
    CaCosigner,
    /// ML-DSA-87. Landmark-publication `COSE_Sign1` only.
    LogOperator,
}

impl std::fmt::Display for SignerRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::CaCosigner => "ca-cosigner",
            Self::LogOperator => "log-operator",
        })
    }
}

impl SignerRole {
    /// The only ML-DSA parameter set this role may hold.
    #[must_use]
    pub fn level(self) -> MlDsaLevel {
        match self {
            Self::CaCosigner => MlDsaLevel::L44,
            Self::LogOperator => MlDsaLevel::L87,
        }
    }
}

/// A signing handle that cannot hand back private key bytes.
pub trait Signer: Send + Sync {
    /// The role fixed when this handle was built.
    fn role(&self) -> SignerRole;
    /// The backend implementation backing this signer handle.
    fn backend(&self) -> SignerBackend {
        SignerBackend::Software
    }
    /// The public key. Callers compare SPKIs. They do not get a seed.
    fn public_key(&self) -> &MlDsaPublicKey;
    /// Pure ML-DSA over `msg`, empty context, hedged.
    ///
    /// `msg` is the full encoded input, never a prehash.
    ///
    /// # Errors
    ///
    /// Fails if the module fails or the signature length is wrong.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// Software backend. The PKCS#8 key stays private to this struct.
#[derive(Debug)]
pub struct SoftwareSigner {
    role: SignerRole,
    key: MlDsaKey,
}

impl SoftwareSigner {
    /// Loads a `0600` PEM file and refuses a parameter set other than [`SignerRole::level`].
    ///
    /// # Errors
    ///
    /// Fails if the file is missing, group- or world-readable, not ML-DSA, or the wrong level.
    pub fn open(role: SignerRole, path: &Path) -> Result<Self, SignerError> {
        let key = MlDsaKey::load_pem_file(path)?;
        let actual = key.level();
        let expected = role.level();
        if actual != expected {
            return Err(SignerError::Level {
                role,
                expected,
                actual,
            });
        }
        Ok(Self { role, key })
    }
}

impl Signer for SoftwareSigner {
    fn role(&self) -> SignerRole {
        self.role
    }

    fn backend(&self) -> SignerBackend {
        SignerBackend::Software
    }

    fn public_key(&self) -> &MlDsaPublicKey {
        self.key.public_key()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
        let sig = self.key.sign(msg)?;
        if sig.len() != self.role.level().signature_len() {
            return Err(SignerError::SignatureLength);
        }
        Ok(sig)
    }
}

/// Refuses to start when any two identities share a SubjectPublicKeyInfo.
///
/// `keys` includes signer roles, service TLS keys, and registered RA client keys.
///
/// # Errors
///
/// Fails on an empty SPKI or a repeated SPKI.
pub fn require_distinct_spkis<'a>(
    keys: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<(), SignerError> {
    let mut seen: Vec<(&'a str, &'a [u8])> = Vec::new();
    for (name, spki) in keys {
        if spki.is_empty() {
            return Err(SignerError::EmptySpki(name.to_owned()));
        }
        if let Some((other, _)) = seen.iter().find(|(_, prev)| *prev == spki) {
            return Err(SignerError::SharedSpki {
                role: name.to_owned(),
                other: (*other).to_owned(),
            });
        }
        seen.push((name, spki));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    fn write_role(dir: &Path, role: SignerRole) -> (SoftwareSigner, std::path::PathBuf) {
        let path = dir.join(format!("{role}.pem"));
        let key = MlDsaKey::generate(role.level()).expect("generate");
        key.write_pem_file(&path).expect("write pem");
        let signer = SoftwareSigner::open(role, &path).expect("open");
        (signer, path)
    }

    #[test]
    fn sign_verifies_and_trait_has_no_export() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (signer, _) = write_role(dir.path(), SignerRole::CaCosigner);
        fn as_signer(signer: &SoftwareSigner) -> &dyn Signer {
            signer
        }
        let handle = as_signer(&signer);
        assert_eq!(handle.role(), SignerRole::CaCosigner);
        let sig = handle.sign(b"known").expect("sign");
        assert_eq!(sig.len(), MlDsaLevel::L44.signature_len());
        handle.public_key().verify(b"known", &sig).expect("verify");
    }

    #[test]
    fn shared_spki_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (signer, _) = write_role(dir.path(), SignerRole::CaCosigner);
        let spki = signer.public_key().spki_der();
        let err = require_distinct_spkis([
            ("ca-cosigner", spki.as_slice()),
            ("service-tls", spki.as_slice()),
        ])
        .expect_err("shared");
        assert!(matches!(err, SignerError::SharedSpki { .. }));
        require_distinct_spkis([
            ("ca-cosigner", spki.as_slice()),
            ("log-operator", &[0x30, 0x00][..]),
        ])
        .expect("distinct");
    }

    #[test]
    fn non_0600_key_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        for mode in [0o644, 0o400, 0o700] {
            let path = dir.path().join(format!("key-{mode:04o}.pem"));
            let key = MlDsaKey::generate(MlDsaLevel::L87).expect("generate");
            let pem = key.to_pkcs8_pem().expect("pem");
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&path)
                .expect("create");
            file.write_all(pem.as_bytes()).expect("write");
            drop(file);
            let err = SoftwareSigner::open(SignerRole::LogOperator, &path).expect_err("mode");
            assert!(
                matches!(err, SignerError::Key(KeyError::Permissions(_))),
                "mode {mode:04o} should fail"
            );
        }
    }

    #[test]
    fn wrong_level_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("issuer.pem");
        let key = MlDsaKey::generate(MlDsaLevel::L65).expect("generate");
        key.write_pem_file(&path).expect("write");
        let err = SoftwareSigner::open(SignerRole::CaCosigner, &path).expect_err("level");
        assert!(matches!(
            err,
            SignerError::Level {
                role: SignerRole::CaCosigner,
                expected: MlDsaLevel::L44,
                actual: MlDsaLevel::L65
            }
        ));
    }
}
