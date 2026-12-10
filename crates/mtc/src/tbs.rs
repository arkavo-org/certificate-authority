//! `TBSCertificateLogEntry` (PLANTS §5.2.1).

use std::collections::HashSet;

use der::asn1::{BitString, OctetString};
use der::{Encode, Sequence};
use x509_cert::certificate::Version;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::Validity;

use crate::Error;
use crate::alg::require_ml_dsa;
use crate::derutil::{decode_canonical, sequence_contents, wrap_sequence};
use crate::trust_anchor::TrustAnchorId;

/// Log-entry body. `version` is explicit `[0]` and defaults to v1, which this profile rejects.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TbsCertificateLogEntry {
    /// v3, encoded as explicit `[0]`.
    #[asn1(context_specific = "0", default = "Default::default")]
    pub version: Version,
    /// CA trust-anchor distinguished name.
    pub issuer: Name,
    /// Certificate validity.
    pub validity: Validity,
    /// Empty for a domain-validated subscriber.
    pub subject: Name,
    /// ML-DSA AlgorithmIdentifier, parameters absent.
    pub subject_public_key_algorithm: AlgorithmIdentifierOwned,
    /// SHA-256 of the subject SPKI DER.
    pub subject_public_key_info_hash: OctetString,
    /// Unused by this profile.
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub issuer_unique_id: Option<BitString>,
    /// Unused by this profile.
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    pub subject_unique_id: Option<BitString>,
    /// X.509 extensions. An empty list is rejected; the field is omitted instead.
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    pub extensions: Option<Vec<Extension>>,
}

impl TbsCertificateLogEntry {
    /// DER contents octets, without the outer SEQUENCE tag and length.
    ///
    /// # Errors
    ///
    /// Fails when the entry is outside the profile or cannot be encoded.
    pub fn contents(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let der = self.to_der()?;
        Ok(sequence_contents(&der)?.to_vec())
    }

    /// Parse contents octets, wrapping them in a SEQUENCE for the DER decoder.
    ///
    /// # Errors
    ///
    /// Fails on trailing bytes, a non-canonical encoding, or a profile mismatch.
    pub fn from_contents(contents: &[u8]) -> Result<Self, Error> {
        let wrapped = wrap_sequence(contents)?;
        let value = decode_canonical::<Self>(&wrapped)?;
        value.check()?;
        Ok(value)
    }

    fn check(&self) -> Result<(), Error> {
        if self.version != Version::V3 {
            return Err(Error::Certificate);
        }
        if self.issuer_unique_id.is_some() || self.subject_unique_id.is_some() {
            return Err(Error::Certificate);
        }
        let _ = TrustAnchorId::from_distinguished_name(&self.issuer)?;
        if self.subject_public_key_info_hash.as_bytes().len() != 32 {
            return Err(Error::Invalid);
        }
        require_ml_dsa(&self.subject_public_key_algorithm)?;
        if let Some(extensions) = &self.extensions {
            if extensions.is_empty() {
                return Err(Error::Invalid);
            }
            let mut seen = HashSet::with_capacity(extensions.len());
            for ext in extensions {
                if !seen.insert(ext.extn_id) {
                    return Err(Error::Duplicate);
                }
            }
        }
        if self.validity.not_before.to_unix_duration() >= self.validity.not_after.to_unix_duration()
        {
            return Err(Error::Certificate);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use der::asn1::OctetString;
    use x509_cert::certificate::Version;
    use x509_cert::name::Name;
    use x509_cert::time::{Time, Validity};

    use super::*;
    use crate::alg::{MlDsaLevel, ml_dsa_spki, spki_sha256};
    use crate::trust_anchor::TrustAnchorId;

    fn sample() -> Result<TbsCertificateLogEntry, Error> {
        let spki = ml_dsa_spki(
            MlDsaLevel::L65,
            &vec![7u8; MlDsaLevel::L65.public_key_len()],
        )?;
        let not_before = Time::from(der::DateTime::new(2026, 1, 1, 0, 0, 0)?);
        let not_after = Time::from(der::DateTime::new(2026, 1, 8, 0, 0, 0)?);
        Ok(TbsCertificateLogEntry {
            version: Version::V3,
            issuer: TrustAnchorId::from_dotted("32473.1001")?.distinguished_name()?,
            validity: Validity::new(not_before, not_after),
            subject: Name::default(),
            subject_public_key_algorithm: spki.algorithm.clone(),
            subject_public_key_info_hash: OctetString::new(spki_sha256(&spki)?.as_slice())?,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        })
    }

    #[test]
    fn contents_round_trip_starts_with_explicit_version() -> Result<(), Error> {
        let tbs = sample()?;
        let contents = tbs.contents()?;
        assert_eq!(contents[0], 0xa0);
        let parsed = TbsCertificateLogEntry::from_contents(&contents)?;
        assert_eq!(parsed.to_der()?, tbs.to_der()?);
        let mut trailing = contents.clone();
        trailing.push(0x00);
        assert!(TbsCertificateLogEntry::from_contents(&trailing).is_err());
        Ok(())
    }

    #[test]
    fn rejects_invalid_issuer_and_duplicate_extensions() -> Result<(), Error> {
        let mut bad_issuer = sample()?;
        bad_issuer.issuer = Name::default();
        assert!(bad_issuer.contents().is_err());

        let mut dup_ext = sample()?;
        let ext = Extension {
            extn_id: der::asn1::ObjectIdentifier::new_unwrap("2.5.29.18"),
            critical: false,
            extn_value: OctetString::new(vec![0x30, 0x00])?,
        };
        dup_ext.extensions = Some(vec![ext.clone(), ext]);
        assert!(matches!(dup_ext.contents(), Err(Error::Duplicate)));
        Ok(())
    }
}
