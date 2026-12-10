//! Role-bound ML-DSA signer. The trait cannot export a seed or PKCS#8.

use arkavo_ca_api::{KeyError, MlDsaKey, MlDsaLevel, MlDsaPublicKey};
use std::path::Path;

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
