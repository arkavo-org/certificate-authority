//! Embedded Amazon Trust Services root CAs (Amazon Root CA 1, 2, 3, 4)
//! and optional custom PEM CA bundle loading for AWS HTTPS endpoints.
//!
//! Restricting AWS KMS and DynamoDB TLS trust exclusively to Amazon Trust Services
//! removes dependency on OS `/etc/ssl/certs` (supporting minimal `distroless`/`scratch`
//! containers) and eliminates trust in unrelated WebPKI roots.

use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;

use crate::AwsError;

/// Official Amazon Trust Services root CA bundle (Amazon Root CA 1, 2, 3, 4).
const AMAZON_TRUST_SERVICES_ROOTS_PEM: &str = include_str!("amazon-trust-services-roots.pem");

/// Maximum custom CA bundle PEM file size (1 MiB).
const MAX_CA_BUNDLE_BYTES: usize = 1024 * 1024;

/// Builds a `rustls::RootCertStore` pinned exclusively to Amazon Root CA 1–4.
///
/// # Errors
///
/// Fails if any embedded root fails DER/X.509 parsing (covered by unit tests).
pub fn amazon_trust_services_roots() -> Result<RootCertStore, AwsError> {
    root_store_from_pem(AMAZON_TRUST_SERVICES_ROOTS_PEM)
}

/// Builds a `rustls::RootCertStore` from an explicit PEM certificate bundle file.
///
/// Intended for local TLS integration tests or enterprise private-PKI proxies.
///
/// # Errors
///
/// Fails if the file cannot be read, exceeds 1 MiB, or contains no valid certificates.
pub fn root_store_from_pem_file(path: &Path) -> Result<RootCertStore, AwsError> {
    let bytes = fs::read(path).map_err(|err| {
        AwsError::Config(format!(
            "failed to read CA bundle {}: {err}",
            path.display()
        ))
    })?;
    if bytes.len() > MAX_CA_BUNDLE_BYTES {
        return Err(AwsError::Config(format!(
            "CA bundle {} exceeds {MAX_CA_BUNDLE_BYTES} bytes",
            path.display()
        )));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| AwsError::Config(format!("CA bundle {} is not UTF-8", path.display())))?;
    root_store_from_pem(&text)
}

/// Parses one or more `-----BEGIN CERTIFICATE-----` blocks into a `RootCertStore`.
///
/// # Errors
///
/// Fails if PEM decoding fails or zero certificates are found.
pub fn root_store_from_pem(pem: &str) -> Result<RootCertStore, AwsError> {
    let ders = decode_pem_certificates(pem)?;
    if ders.is_empty() {
        return Err(AwsError::Config(
            "CA bundle contained no PEM certificates".to_owned(),
        ));
    }
    let mut store = RootCertStore::empty();
    for der in ders {
        store
            .add(der)
            .map_err(|_| AwsError::Config("invalid X.509 certificate in CA bundle".to_owned()))?;
    }
    Ok(store)
}

fn decode_pem_certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>, AwsError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let mut out = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == BEGIN {
            if in_block {
                return Err(AwsError::Config(
                    "nested BEGIN CERTIFICATE in PEM".to_owned(),
                ));
            }
            in_block = true;
            b64.clear();
        } else if line == END {
            if !in_block {
                return Err(AwsError::Config(
                    "unexpected END CERTIFICATE in PEM".to_owned(),
                ));
            }
            let der = STANDARD
                .decode(&b64)
                .map_err(|_| AwsError::Config("invalid base64 in PEM certificate".to_owned()))?;
            out.push(CertificateDer::from(der));
            in_block = false;
            b64.clear();
        } else if in_block {
            b64.push_str(line);
        }
    }
    if in_block {
        return Err(AwsError::Config(
            "unterminated CERTIFICATE block in PEM".to_owned(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::sigv4::sha256_hex;

    #[test]
    fn embedded_amazon_roots_match_verified_fingerprints() {
        let ders = decode_pem_certificates(AMAZON_TRUST_SERVICES_ROOTS_PEM).expect("decode");
        assert_eq!(ders.len(), 4);
        let hashes: Vec<String> = ders.iter().map(|d| sha256_hex(d.as_ref())).collect();
        assert_eq!(
            hashes,
            vec![
                "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e",
                "1ba5b2aa8c65401a82960118f80bec4f62304d83cec4713a19c39c011ea46db4",
                "18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4",
                "e35d28419ed02025cfa69038cd623962458da5c695fbdea3c22b0bfb25897092",
            ]
        );
        let store = amazon_trust_services_roots().expect("root store");
        assert_eq!(store.len(), 4);
    }
}
