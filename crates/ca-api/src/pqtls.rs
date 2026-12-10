//! TLS 1.3 configurations restricted to post-quantum key exchange and ML-DSA
//! authentication, for Arkavo PKI service-to-service and service endpoints.
//!
//! - Protocol: TLS 1.3 only.
//! - Key exchange: `X25519MLKEM768` (draft-ietf-tls-ecdhe-mlkem), then
//!   `MLKEM1024`. No classical-only groups, so a peer that can't do hybrid/PQ
//!   key exchange fails the handshake (fail closed).
//! - Certificate and CertificateVerify signatures: ML-DSA-44/65/87
//!   (RFC 9881, draft-ietf-tls-mldsa).

use crate::keys::{KeyError, pem_decode_all, pem_decode_private, read_private_file};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::SigningKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::path::Path;
use std::sync::Arc;
use webpki::aws_lc_rs::{ML_DSA_44, ML_DSA_65, ML_DSA_87};

/// Names of the key exchange groups this module allows.
pub const ALLOWED_GROUPS: [&str; 2] = ["X25519MLKEM768", "MLKEM1024"];

static PQ_SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ML_DSA_44, ML_DSA_65, ML_DSA_87],
    mapping: &[
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
    ],
};

/// Errors building TLS configurations.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// Loading certificates or keys failed.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// rustls rejected the configuration.
    #[error("TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
    /// Building a verifier failed.
    #[error("TLS verifier: {0}")]
    Verifier(String),
}

#[derive(Debug)]
struct MlDsaKeyProvider;

impl KeyProvider for MlDsaKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        if !matches!(key_der, PrivateKeyDer::Pkcs8(_)) {
            return Err(rustls::Error::General(
                "only PKCS#8 ML-DSA private keys are allowed".into(),
            ));
        }
        let key = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(key_der)?;
        if key
            .choose_scheme(&[
                SignatureScheme::ML_DSA_44,
                SignatureScheme::ML_DSA_65,
                SignatureScheme::ML_DSA_87,
            ])
            .is_none()
        {
            return Err(rustls::Error::General(
                "non-ML-DSA TLS signing key rejected".into(),
            ));
        }
        Ok(key)
    }
}

/// The aws-lc-rs provider narrowed to TLS 1.3 suites, hybrid/PQ groups,
/// ML-DSA signing keys, and ML-DSA signature verification.
#[must_use]
pub fn provider() -> CryptoProvider {
    let base = aws_lc_rs::default_provider();
    CryptoProvider {
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::MLKEM1024,
        ],
        signature_verification_algorithms: PQ_SIGNATURE_ALGORITHMS,
        key_provider: &MlDsaKeyProvider,
        ..base
    }
}

/// Signature verification algorithms (ML-DSA only), for custom verifiers.
#[must_use]
pub fn signature_algorithms() -> WebPkiSupportedAlgorithms {
    PQ_SIGNATURE_ALGORITHMS
}

/// Whether a negotiated group name is one this module allows.
#[must_use]
pub fn is_pq_group(name: Option<rustls::NamedGroup>) -> bool {
    matches!(
        name,
        Some(rustls::NamedGroup::X25519MLKEM768 | rustls::NamedGroup::MLKEM1024)
    )
}

/// Reads all PEM `CERTIFICATE` blocks from a file.
///
/// # Errors
/// Fails on I/O or encoding errors, or if the file has no certificates.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let text = std::fs::read_to_string(path).map_err(|source| KeyError::Io {
        path: path.display().to_string(),
        source,
    })?;
    certs_from_pem(&text)
}

/// Parses all PEM `CERTIFICATE` blocks.
///
/// # Errors
/// Fails on encoding errors or if there are no certificates.
pub fn certs_from_pem(text: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs: Vec<_> = pem_decode_all(text, "CERTIFICATE")?
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    if certs.is_empty() {
        return Err(KeyError::Encoding("no PEM certificates").into());
    }
    Ok(certs)
}

/// Loads a PKCS#8 PEM private key file (mode must be 0600, non-symlink).
///
/// # Errors
/// Fails on I/O, permission or encoding errors.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let text = read_private_file(path)?;
    let der = pem_decode_private(&text, "PRIVATE KEY")?;
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        der.as_slice().to_vec(),
    )))
}

/// Builds a root store from PEM certificates.
///
/// # Errors
/// Fails if a certificate can't be added.
pub fn root_store(roots: &[CertificateDer<'static>]) -> Result<RootCertStore, TlsError> {
    let mut store = RootCertStore::empty();
    for root in roots {
        store.add(root.clone())?;
    }
    Ok(store)
}

/// Server configuration. With `client_roots`, clients must present a
/// certificate chaining to one of them (mutual TLS).
///
/// # Errors
/// Fails if rustls rejects the certificate, key or verifier.
pub fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: Option<RootCertStore>,
) -> Result<ServerConfig, TlsError> {
    let provider = Arc::new(provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut config = match client_roots {
        Some(roots) => {
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| TlsError::Verifier(e.to_string()))?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(chain, key)?
        }
        None => builder.with_no_client_auth().with_single_cert(chain, key)?,
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Client configuration trusting `roots`, optionally presenting a client
/// certificate.
///
/// # Errors
/// Fails if rustls rejects the configuration.
pub fn client_config(
    roots: RootCertStore,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, TlsError> {
    let provider = Arc::new(provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| TlsError::Verifier(e.to_string()))?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_webpki_verifier(verifier);
    let mut config = match identity {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_is_pq_only() {
        let p = provider();
        let names: Vec<_> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            vec![
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::MLKEM1024
            ]
        );
        assert!(
            p.cipher_suites
                .iter()
                .all(|s| s.version() == &rustls::version::TLS13)
        );
        assert_eq!(signature_algorithms().mapping.len(), 3);
    }

    #[test]
    fn key_provider_rejects_classical_and_accepts_mldsa() -> Result<(), Box<dyn std::error::Error>>
    {
        use ::aws_lc_rs::rand::SystemRandom;
        use ::aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};

        let p = provider();
        let ecdsa =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .map_err(|_| "ecdsa")?;
        let ecdsa_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ecdsa.as_ref().to_vec()));
        assert!(p.key_provider.load_private_key(ecdsa_der).is_err());

        let mldsa = crate::keys::MlDsaKey::generate(crate::keys::MlDsaLevel::L65)?;
        let mldsa_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(mldsa.to_pkcs8_der()?.to_vec()));
        assert!(p.key_provider.load_private_key(mldsa_der).is_ok());
        Ok(())
    }
}
