//! TLS 1.3 client limited to post-quantum key exchange and ML-DSA.

use std::sync::Arc;

use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::{ClientConfig, SignatureScheme};
use webpki::aws_lc_rs::{ML_DSA_44, ML_DSA_65, ML_DSA_87};

use crate::verify::MtcServerVerifier;

static PQ_SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ML_DSA_44, ML_DSA_65, ML_DSA_87],
    mapping: &[
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
    ],
};

fn provider() -> CryptoProvider {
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
        ..base
    }
}

/// Client configuration that verifies server certificates with `verifier`.
///
/// The handshake offers only TLS 1.3, `X25519MLKEM768` then `MLKEM1024`, and
/// ML-DSA-44, ML-DSA-65, and ML-DSA-87. No classical groups are offered.
///
/// # Errors
///
/// Returns the rustls error when the protocol list is rejected.
pub fn client_config(verifier: Arc<MtcServerVerifier>) -> Result<ClientConfig, rustls::Error> {
    let verifier: Arc<dyn ServerCertVerifier> = verifier;
    Ok(ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}
