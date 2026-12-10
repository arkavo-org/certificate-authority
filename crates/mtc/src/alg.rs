//! Algorithm identifiers used by Merkle Tree Certificates.

use aws_lc_rs::digest::{SHA256, digest};
use der::asn1::{BitString, ObjectIdentifier};
use der::{Decode, Encode};
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::Error;

/// `id-rdna-unsigned` from RFC 9925 §3.2.
pub const ID_RDNA_UNSIGNED: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.25.1");

/// `id-rdna-trustAnchorID` from `draft-ietf-tls-trust-anchor-ids-08` §4.1.
pub const ID_RDNA_TRUST_ANCHOR_ID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.25.3");

/// `id-alg-mtcProof` (`draft-ietf-plants-merkle-tree-certs-09` §6.2).
pub const ID_ALG_MTC_PROOF: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.67");

/// `id-alg-unsigned` (RFC 9925).
pub const ID_ALG_UNSIGNED: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.36");

/// `id-pe-mtcCertificationAuthority-SHA256` (`draft-ietf-plants-merkle-tree-certs-09` §5.5).
pub const ID_PE_MTC_CA_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.38");

/// `id-mtcTlogPrefixURLs` (`c2sp.org/mtc-tlog@v0.2.0`).
pub const ID_MTC_TLOG_PREFIX_URLS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.64829.2.2");

/// CAB Forum domain-validated policy.
pub const ID_CABF_DV: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.140.1.2.1");

/// TLS `trust_anchors` extension codepoint (`draft-ietf-tls-trust-anchor-ids-08`).
pub const TLS_EXT_TRUST_ANCHORS: u16 = 51764;

/// TLS 1.3 `SignatureScheme` codepoints for pure ML-DSA (`draft-ietf-tls-mldsa-06` §3.1).
pub const TLS_SCHEME_ML_DSA_44: u16 = 0x0904;
/// TLS 1.3 `SignatureScheme` for pure ML-DSA-65 (`draft-ietf-tls-mldsa-06` §3.1).
pub const TLS_SCHEME_ML_DSA_65: u16 = 0x0905;
/// TLS 1.3 `SignatureScheme` for pure ML-DSA-87 (`draft-ietf-tls-mldsa-06` §3.1).
pub const TLS_SCHEME_ML_DSA_87: u16 = 0x0906;

/// ML-DSA parameter set. AlgorithmIdentifier parameters are absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlDsaLevel {
    /// ML-DSA-44. OID arc 17, raw public key 1312 bytes.
    L44,
    /// ML-DSA-65. OID arc 18, raw public key 1952 bytes.
    L65,
    /// ML-DSA-87. OID arc 19, raw public key 2592 bytes.
    L87,
}

impl MlDsaLevel {
    /// All levels, smallest first.
    pub const ALL: [Self; 3] = [Self::L44, Self::L65, Self::L87];

    /// Raw public key length.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::L44 => 1312,
            Self::L65 => 1952,
            Self::L87 => 2592,
        }
    }

    /// DER AlgorithmIdentifier, parameters absent. The last byte is the OID's final arc.
    #[must_use]
    pub const fn algorithm_identifier_der(self) -> [u8; 13] {
        [
            0x30,
            0x0b,
            0x06,
            0x09,
            0x60,
            0x86,
            0x48,
            0x01,
            0x65,
            0x03,
            0x04,
            0x03,
            match self {
                Self::L44 => 0x11,
                Self::L65 => 0x12,
                Self::L87 => 0x13,
            },
        ]
    }

    /// AlgorithmIdentifier parsed from [`Self::algorithm_identifier_der`].
    ///
    /// # Errors
    ///
    /// Fails when the constant is not a valid AlgorithmIdentifier.
    pub fn algorithm_identifier(self) -> Result<AlgorithmIdentifierOwned, Error> {
        AlgorithmIdentifierOwned::from_der(&self.algorithm_identifier_der()).map_err(Error::from)
    }
}

/// `AlgorithmIdentifier` with `parameters` omitted.
#[must_use]
pub fn absent_parameters(oid: ObjectIdentifier) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid,
        parameters: None,
    }
}

/// Accept only a byte-for-byte ML-DSA AlgorithmIdentifier.
///
/// # Errors
///
/// Fails when the encoding is not one of the three constants.
pub fn require_ml_dsa(algorithm: &AlgorithmIdentifierOwned) -> Result<MlDsaLevel, Error> {
    let der = algorithm.to_der()?;
    for level in MlDsaLevel::ALL {
        if der == level.algorithm_identifier_der() {
            return Ok(level);
        }
    }
    Err(Error::Algorithm)
}

/// SubjectPublicKeyInfo for a raw ML-DSA public key.
///
/// # Errors
///
/// Fails when `raw` is not that level's public key length.
pub fn ml_dsa_spki(level: MlDsaLevel, raw: &[u8]) -> Result<SubjectPublicKeyInfoOwned, Error> {
    if raw.len() != level.public_key_len() {
        return Err(Error::Algorithm);
    }
    let subject_public_key = BitString::from_bytes(raw)?;
    if subject_public_key.as_bytes() != Some(raw) {
        return Err(Error::Algorithm);
    }
    Ok(SubjectPublicKeyInfoOwned {
        algorithm: level.algorithm_identifier()?,
        subject_public_key,
    })
}

/// SHA-256 of the SPKI DER encoding.
///
/// # Errors
///
/// Fails when the SPKI cannot be encoded.
pub fn spki_sha256(spki: &SubjectPublicKeyInfoOwned) -> Result<[u8; 32], Error> {
    let der = spki.to_der()?;
    let hash = digest(&SHA256, &der);
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_ref());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_identifiers_match_the_profile() -> Result<(), Error> {
        assert_eq!(MlDsaLevel::L44.algorithm_identifier_der()[12], 0x11);
        assert_eq!(MlDsaLevel::L65.algorithm_identifier_der()[12], 0x12);
        assert_eq!(MlDsaLevel::L87.algorithm_identifier_der()[12], 0x13);
        for level in MlDsaLevel::ALL {
            let ai = level.algorithm_identifier()?;
            assert!(ai.parameters.is_none());
            assert_eq!(ai.to_der()?, level.algorithm_identifier_der());
            assert_eq!(require_ml_dsa(&ai)?, level);
        }
        let mut with_null = MlDsaLevel::L44.algorithm_identifier_der().to_vec();
        with_null[1] = 0x0d;
        with_null.extend_from_slice(&[0x05, 0x00]);
        let parsed = AlgorithmIdentifierOwned::from_der(&with_null)?;
        assert!(require_ml_dsa(&parsed).is_err());
        Ok(())
    }

    #[test]
    fn spki_hashes_the_der() -> Result<(), Error> {
        let raw = vec![0u8; MlDsaLevel::L44.public_key_len()];
        let spki = ml_dsa_spki(MlDsaLevel::L44, &raw)?;
        let der = spki.to_der()?;
        assert_eq!(der.len(), 4 + 13 + 4 + 1 + raw.len());
        assert_eq!(&der[4..17], MlDsaLevel::L44.algorithm_identifier_der());
        assert_eq!(spki_sha256(&spki)?, digest(&SHA256, &der).as_ref());
        assert!(ml_dsa_spki(MlDsaLevel::L44, &[0u8; 16]).is_err());
        Ok(())
    }

    #[test]
    fn proof_and_unsigned_oids() {
        assert_eq!(ID_ALG_MTC_PROOF.to_string(), "1.3.6.1.5.5.7.6.67");
        assert_eq!(ID_ALG_UNSIGNED.to_string(), "1.3.6.1.5.5.7.6.36");
        assert!(absent_parameters(ID_ALG_MTC_PROOF).parameters.is_none());
        assert!(absent_parameters(ID_ALG_UNSIGNED).parameters.is_none());
    }

    #[test]
    fn aws_lc_spki_matches() -> Result<(), Error> {
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::signature::{KeyPair, ML_DSA_44_SIGNING, PqdsaKeyPair};

        let pair = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).map_err(|_| Error::Algorithm)?;
        let raw = pair.public_key().as_ref();
        let spki = ml_dsa_spki(MlDsaLevel::L44, raw)?;
        let der = pair.public_key().as_der().map_err(|_| Error::Algorithm)?;
        assert_eq!(spki.to_der()?.as_slice(), der.as_ref());
        Ok(())
    }
}
