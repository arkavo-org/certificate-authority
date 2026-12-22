//! Subscriber and CA certificates.

use std::collections::HashSet;

use const_oid::db::rfc5280::{
    ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES,
    ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME, ID_CE_SUBJECT_KEY_IDENTIFIER,
    ID_KP_SERVER_AUTH,
};
use der::asn1::{BitString, Ia5String, OctetString, Uint};
use der::flagset::FlagSet;
use der::{Decode, Encode, Sequence, Tag, Tagged};
use x509_cert::certificate::Version;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::certpolicy::PolicyInformation;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies, ExtendedKeyUsage, KeyUsage,
    KeyUsages, SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::name::Name;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};

use crate::Error;
use crate::alg::{
    ID_ALG_MTC_PROOF, ID_ALG_UNSIGNED, ID_CABF_DV, ID_MTC_TLOG_PREFIX_URLS, ID_PE_MTC_CA_SHA256,
    ID_RDNA_UNSIGNED, MlDsaLevel, absent_parameters, ml_dsa_spki, require_ml_dsa, spki_sha256,
};
use crate::derutil::decode_canonical;
use crate::log::{MtcLogEntry, MtcLogEntryBody};
use crate::proof::MtcProof;
use crate::subtree::{MIN_SERIAL, pack_serial, unpack_serial};
use crate::tbs::TbsCertificateLogEntry;
use crate::trust_anchor::TrustAnchorId;

/// X.509 subscriber certificate. `signatureValue` is a raw [`MtcProof`].
#[derive(Clone, Debug, PartialEq)]
pub struct SubscriberCertificate {
    /// Issuance log number, non-zero.
    pub log_number: u16,
    /// Zero-based index in that log.
    pub index: u64,
    /// Issuer trust anchor id.
    pub issuer: TrustAnchorId,
    /// `notBefore`.
    pub not_before: Time,
    /// `notAfter`.
    pub not_after: Time,
    /// Subject distinguished name, preserved verbatim per PLANTS §7.2.
    pub subject: Name,
    /// Ordered X.509 extensions as they appear in the certified TBS.
    pub extensions: Vec<Extension>,
    /// Subject public key.
    pub spki: SubjectPublicKeyInfoOwned,
    /// Proof embedded in `signatureValue`.
    pub proof: MtcProof,
}

/// RFC 9925 unsigned CA certificate with the Merkle Tree CA extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaCertificate {
    /// Positive big-endian serial bytes (1..=20 octets, RFC 5280 §4.1.2.2).
    pub serial: Vec<u8>,
    /// CA trust anchor id. Subject is this id; issuer is this id or RFC 9925 `id-rdna-unsigned`.
    pub id: TrustAnchorId,
    /// `notBefore`.
    pub not_before: Time,
    /// `notAfter`.
    pub not_after: Time,
    /// CA cosigner key. Must be ML-DSA-44.
    pub spki: SubjectPublicKeyInfoOwned,
    /// Inclusive lower bound from `MTCCertificationAuthority.minSerial`.
    pub min_serial: u64,
    /// Inclusive upper bound from `MTCCertificationAuthority.maxSerial`.
    pub max_serial: u64,
    /// CA prefix URLs. At least one.
    pub prefix_urls: Vec<String>,
}

impl SubscriberCertificate {
    /// Log entry certified by this certificate. Proof extensions are copied onto it.
    ///
    /// # Errors
    ///
    /// Fails when the certificate fields are outside the subscriber profile.
    pub fn log_entry(&self) -> Result<MtcLogEntry, Error> {
        Ok(MtcLogEntry {
            extensions: self.proof.extensions.clone(),
            body: MtcLogEntryBody::Tbs(Box::new(self.tbs()?)),
        })
    }

    /// DER-encode the certificate.
    ///
    /// # Errors
    ///
    /// Fails when the profile, serial, or subtree window is invalid.
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        let serial = pack_serial(self.log_number, self.index)?;
        require_window(&self.proof, self.index)?;
        let _ = self.log_entry()?.encode()?;
        let signature = absent_parameters(ID_ALG_MTC_PROOF);
        let proof = self.proof.encode()?;
        let extensions = if self.extensions.is_empty() {
            None
        } else {
            Some(self.extensions.clone())
        };
        OwnedCertificate {
            tbs_certificate: OwnedTbs {
                version: Version::V3,
                serial_number: u64_to_uint(serial)?,
                signature: signature.clone(),
                issuer: self.issuer.distinguished_name()?,
                validity: require_validity(self.not_before, self.not_after)?,
                subject: self.subject.clone(),
                subject_public_key_info: self.spki.clone(),
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions,
            },
            signature_algorithm: signature,
            signature: octet_bits(&proof)?,
        }
        .to_der()
        .map_err(Error::from)
    }

    /// Decode a subscriber certificate per PLANTS §7.2, rejecting trailing bytes.
    ///
    /// Preserves `subject` and ordered X.509 extensions verbatim for leaf hashing;
    /// subscriber policy enforcement (SAN, KeyUsage, EKU, flat hierarchy) runs
    /// separately in the relying party.
    ///
    /// # Errors
    ///
    /// Fails closed on a non-canonical encoding, duplicate or unknown critical
    /// extensions, or a proof whose subtree cannot contain `index`.
    pub fn from_der(bytes: &[u8]) -> Result<Self, Error> {
        let cert = decode_canonical::<OwnedCertificate>(bytes)?;
        require_v3(&cert.tbs_certificate)?;
        require_pair(
            &cert.tbs_certificate.signature,
            &cert.signature_algorithm,
            ID_ALG_MTC_PROOF,
        )?;
        let proof = MtcProof::decode(octet_aligned(&cert.signature)?)?;
        let serial = uint_to_u64(&cert.tbs_certificate.serial_number)?;
        let (log_number, index) = unpack_serial(serial)?;
        require_window(&proof, index)?;

        require_spki(&cert.tbs_certificate.subject_public_key_info)?;
        let extensions = match cert.tbs_certificate.extensions {
            Some(exts) if exts.is_empty() => return Err(Error::Certificate),
            Some(exts) => exts,
            None => Vec::new(),
        };
        let parsed = Self {
            log_number,
            index,
            issuer: TrustAnchorId::from_distinguished_name(&cert.tbs_certificate.issuer)?,
            not_before: cert.tbs_certificate.validity.not_before,
            not_after: cert.tbs_certificate.validity.not_after,
            subject: cert.tbs_certificate.subject,
            extensions,
            spki: cert.tbs_certificate.subject_public_key_info,
            proof,
        };
        require_validity(parsed.not_before, parsed.not_after)?;
        let _ = parsed.log_entry()?.encode()?;
        Ok(parsed)
    }

    fn tbs(&self) -> Result<TbsCertificateLogEntry, Error> {
        check_subscriber_extensions(&self.extensions)?;
        require_spki(&self.spki)?;
        let extensions = if self.extensions.is_empty() {
            None
        } else {
            Some(self.extensions.clone())
        };
        Ok(TbsCertificateLogEntry {
            version: Version::V3,
            issuer: self.issuer.distinguished_name()?,
            validity: require_validity(self.not_before, self.not_after)?,
            subject: self.subject.clone(),
            subject_public_key_algorithm: self.spki.algorithm.clone(),
            subject_public_key_info_hash: OctetString::new(spki_sha256(&self.spki)?.as_slice())?,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions,
        })
    }
}

impl CaCertificate {
    /// DER-encode the unsigned CA certificate.
    ///
    /// # Errors
    ///
    /// Fails when the SPKI is not ML-DSA-44 or a profile field is invalid.
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        if require_spki(&self.spki)? != MlDsaLevel::L44 {
            return Err(Error::Algorithm);
        }
        if self.min_serial < MIN_SERIAL || self.min_serial > self.max_serial {
            return Err(Error::Serial);
        }
        let signature = absent_parameters(ID_ALG_UNSIGNED);
        let name = self.id.distinguished_name()?;
        OwnedCertificate {
            tbs_certificate: OwnedTbs {
                version: Version::V3,
                serial_number: serial_bytes_to_uint(&self.serial)?,
                signature: signature.clone(),
                issuer: name.clone(),
                validity: require_validity(self.not_before, self.not_after)?,
                subject: name,
                subject_public_key_info: self.spki.clone(),
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: Some(ca_extensions(
                    &self.id,
                    self.min_serial,
                    self.max_serial,
                    &self.prefix_urls,
                )?),
            },
            signature_algorithm: signature,
            signature: octet_bits(&[])?,
        }
        .to_der()
        .map_err(Error::from)
    }

    /// Decode an unsigned CA certificate.
    ///
    /// # Errors
    ///
    /// Fails closed on trailing bytes, a non-empty signature, or a profile mismatch.
    pub fn from_der(bytes: &[u8]) -> Result<Self, Error> {
        let cert = decode_canonical::<OwnedCertificate>(bytes)?;
        require_v3(&cert.tbs_certificate)?;
        require_pair(
            &cert.tbs_certificate.signature,
            &cert.signature_algorithm,
            ID_ALG_UNSIGNED,
        )?;
        if !octet_aligned(&cert.signature)?.is_empty() {
            return Err(Error::Certificate);
        }
        let id = TrustAnchorId::from_distinguished_name(&cert.tbs_certificate.subject)?;
        if !is_unsigned_placeholder(&cert.tbs_certificate.issuer)
            && TrustAnchorId::from_distinguished_name(&cert.tbs_certificate.issuer)? != id
        {
            return Err(Error::Certificate);
        }
        if require_spki(&cert.tbs_certificate.subject_public_key_info)? != MlDsaLevel::L44 {
            return Err(Error::Algorithm);
        }
        let (min_serial, max_serial, prefix_urls) =
            read_ca_extensions(extensions_of(&cert.tbs_certificate), &id)?;
        let parsed = Self {
            serial: uint_to_serial_bytes(&cert.tbs_certificate.serial_number)?,
            id,
            not_before: cert.tbs_certificate.validity.not_before,
            not_after: cert.tbs_certificate.validity.not_after,
            spki: cert.tbs_certificate.subject_public_key_info,
            min_serial,
            max_serial,
            prefix_urls,
        };
        require_validity(parsed.not_before, parsed.not_after)?;
        Ok(parsed)
    }
}

/// Parse `MTCTlogPrefixURLs`. A bare `IA5String` is not this type.
///
/// # Errors
///
/// Fails when `extn_value` is not a non-empty SEQUENCE OF IA5String.
pub fn parse_prefix_urls(extn_value: &[u8]) -> Result<Vec<String>, Error> {
    let strings = decode_canonical::<Vec<Ia5String>>(extn_value)?;
    if strings.is_empty() {
        return Err(Error::Certificate);
    }
    let mut urls = Vec::with_capacity(strings.len());
    for string in strings {
        if string.as_str().is_empty() {
            return Err(Error::Certificate);
        }
        urls.push(string.as_str().to_owned());
    }
    Ok(urls)
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct OwnedTbs {
    #[asn1(context_specific = "0", default = "Default::default")]
    version: Version,
    serial_number: Uint,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    issuer_unique_id: Option<BitString>,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    subject_unique_id: Option<BitString>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Vec<Extension>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct OwnedCertificate {
    tbs_certificate: OwnedTbs,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct MtcCaParams {
    sig_alg: AlgorithmIdentifierOwned,
    min_serial: Uint,
    max_serial: Uint,
}

fn extensions_of(tbs: &OwnedTbs) -> &[Extension] {
    tbs.extensions.as_deref().unwrap_or(&[])
}

fn require_window(proof: &MtcProof, index: u64) -> Result<(), Error> {
    let subtree = tlog_core::Subtree::new(proof.start, proof.end)?;
    if subtree.contains(index) {
        Ok(())
    } else {
        Err(Error::Proof)
    }
}

fn require_v3(tbs: &OwnedTbs) -> Result<(), Error> {
    if tbs.version == Version::V3
        && tbs.issuer_unique_id.is_none()
        && tbs.subject_unique_id.is_none()
    {
        Ok(())
    } else {
        Err(Error::Certificate)
    }
}

fn require_pair(
    tbs_signature: &AlgorithmIdentifierOwned,
    outer: &AlgorithmIdentifierOwned,
    oid: der::asn1::ObjectIdentifier,
) -> Result<(), Error> {
    if tbs_signature.oid == oid
        && outer.oid == oid
        && tbs_signature.parameters.is_none()
        && outer.parameters.is_none()
        && tbs_signature == outer
    {
        Ok(())
    } else {
        Err(Error::Algorithm)
    }
}

fn require_validity(not_before: Time, not_after: Time) -> Result<Validity, Error> {
    if not_before.to_unix_duration() >= not_after.to_unix_duration() {
        return Err(Error::Certificate);
    }
    Ok(Validity::new(not_before, not_after))
}

fn require_spki(spki: &SubjectPublicKeyInfoOwned) -> Result<MlDsaLevel, Error> {
    let level = require_ml_dsa(&spki.algorithm)?;
    let Some(raw) = spki.subject_public_key.as_bytes() else {
        return Err(Error::Algorithm);
    };
    if ml_dsa_spki(level, raw)?.to_der()? != spki.to_der()? {
        return Err(Error::NonCanonical);
    }
    Ok(level)
}

fn u64_to_uint(value: u64) -> Result<Uint, Error> {
    if value == 0 {
        return Err(Error::Serial);
    }
    Uint::new(&value.to_be_bytes()).map_err(Error::from)
}

fn uint_to_u64(value: &Uint) -> Result<u64, Error> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(Error::Serial);
    }
    let mut buf = [0u8; 8];
    let start = buf.len().saturating_sub(bytes.len());
    buf[start..].copy_from_slice(bytes);
    let parsed = u64::from_be_bytes(buf);
    if parsed == 0 {
        return Err(Error::Serial);
    }
    Ok(parsed)
}

fn octet_bits(bytes: &[u8]) -> Result<BitString, Error> {
    let bits = BitString::from_bytes(bytes)?;
    if bits.as_bytes() != Some(bytes) {
        return Err(Error::Certificate);
    }
    Ok(bits)
}

fn octet_aligned(bits: &BitString) -> Result<&[u8], Error> {
    bits.as_bytes().ok_or(Error::Certificate)
}

fn serial_bytes_to_uint(bytes: &[u8]) -> Result<Uint, Error> {
    let first = bytes.iter().position(|b| *b != 0).ok_or(Error::Serial)?;
    let trimmed = &bytes[first..];
    if trimmed.len() > 20 {
        return Err(Error::Serial);
    }
    Uint::new(trimmed).map_err(Error::from)
}

fn uint_to_serial_bytes(value: &Uint) -> Result<Vec<u8>, Error> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 20 || bytes.iter().all(|b| *b == 0) {
        return Err(Error::Serial);
    }
    Ok(bytes.to_vec())
}

fn is_unsigned_placeholder(name: &Name) -> bool {
    let mut rdns = name.iter_rdn();
    let Some(rdn) = rdns.next() else {
        return false;
    };
    if rdns.next().is_some() {
        return false;
    }
    let mut attrs = rdn.iter();
    let Some(attr) = attrs.next() else {
        return false;
    };
    attrs.next().is_none()
        && attr.oid == ID_RDNA_UNSIGNED
        && attr.value.tag() == Tag::Utf8String
        && attr.value.value().is_empty()
}

fn extension(
    oid: der::asn1::ObjectIdentifier,
    critical: bool,
    value: impl Encode,
) -> Result<Extension, Error> {
    Ok(Extension {
        extn_id: oid,
        critical,
        extn_value: OctetString::new(value.to_der()?)?,
    })
}

/// Non-critical `AuthorityKeyIdentifier` carrying only `keyIdentifier = ca_id.contents()`
/// (RFC 9773 ARI + PLANTS-09 §5.5).
///
/// # Errors
///
/// Fails if the extension value cannot be DER-encoded.
pub fn authority_key_identifier(ca_id: &TrustAnchorId) -> Result<Extension, Error> {
    extension(
        ID_CE_AUTHORITY_KEY_IDENTIFIER,
        false,
        AuthorityKeyIdentifier {
            key_identifier: Some(OctetString::new(ca_id.contents())?),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        },
    )
}

/// Construct the ordered extensions used by the Arkavo TLS issuer (with ARI-ready AKI).
///
/// # Errors
/// Returns an error for missing or unencodable DNS names.
pub fn subscriber_extensions_with_aki(
    dns_names: &[String],
    ca_id: &TrustAnchorId,
) -> Result<Vec<Extension>, Error> {
    let mut exts = subscriber_extensions(dns_names)?;
    exts.push(authority_key_identifier(ca_id)?);
    Ok(exts)
}

/// Construct the ordered 4-extension DV TLS subscriber list (without AKI).
///
/// # Errors
/// Returns an error for missing or unencodable DNS names.
pub fn subscriber_extensions(dns_names: &[String]) -> Result<Vec<Extension>, Error> {
    if dns_names.is_empty() {
        return Err(Error::Certificate);
    }
    let mut names = Vec::with_capacity(dns_names.len());
    for name in dns_names {
        if name.is_empty() {
            return Err(Error::Certificate);
        }
        names.push(GeneralName::DnsName(Ia5String::new(name.as_str())?));
    }
    Ok(vec![
        extension(ID_CE_SUBJECT_ALT_NAME, true, SubjectAltName(names))?,
        extension(
            ID_CE_KEY_USAGE,
            true,
            KeyUsage(FlagSet::from(KeyUsages::DigitalSignature)),
        )?,
        extension(
            ID_CE_EXT_KEY_USAGE,
            false,
            ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH]),
        )?,
        extension(
            ID_CE_CERTIFICATE_POLICIES,
            false,
            CertificatePolicies(vec![PolicyInformation {
                policy_identifier: ID_CABF_DV,
                policy_qualifiers: None,
            }]),
        )?,
    ])
}

fn ca_extensions(
    id: &TrustAnchorId,
    min_serial: u64,
    max_serial: u64,
    prefix_urls: &[String],
) -> Result<Vec<Extension>, Error> {
    let params = MtcCaParams {
        sig_alg: MlDsaLevel::L44.algorithm_identifier()?,
        min_serial: u64_to_uint(min_serial)?,
        max_serial: u64_to_uint(max_serial)?,
    };
    Ok(vec![
        extension(
            ID_CE_BASIC_CONSTRAINTS,
            true,
            BasicConstraints {
                ca: true,
                path_len_constraint: None,
            },
        )?,
        extension(
            ID_CE_KEY_USAGE,
            true,
            KeyUsage(FlagSet::from(KeyUsages::KeyCertSign)),
        )?,
        extension(ID_PE_MTC_CA_SHA256, true, params)?,
        extension(
            ID_CE_SUBJECT_KEY_IDENTIFIER,
            false,
            SubjectKeyIdentifier(OctetString::new(id.contents())?),
        )?,
        extension(
            ID_MTC_TLOG_PREFIX_URLS,
            false,
            encode_prefix_urls(prefix_urls)?,
        )?,
    ])
}

fn encode_prefix_urls(urls: &[String]) -> Result<Vec<Ia5String>, Error> {
    if urls.is_empty() {
        return Err(Error::Certificate);
    }
    let mut strings = Vec::with_capacity(urls.len());
    for url in urls {
        if url.is_empty() {
            return Err(Error::Certificate);
        }
        strings.push(Ia5String::new(url.as_str())?);
    }
    Ok(strings)
}

fn assign<'a>(
    slot: &mut Option<&'a Extension>,
    ext: &'a Extension,
    critical: bool,
) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::Duplicate);
    }
    if ext.critical != critical {
        return Err(Error::Certificate);
    }
    *slot = Some(ext);
    Ok(())
}

fn parse_extension<'a, T>(ext: &'a Extension) -> Result<T, Error>
where
    T: Decode<'a, Error = der::Error> + Encode,
{
    decode_canonical(ext.extn_value.as_bytes())
}

fn check_subscriber_extensions(extensions: &[Extension]) -> Result<(), Error> {
    let mut seen = HashSet::with_capacity(extensions.len());
    for ext in extensions {
        if !seen.insert(ext.extn_id) {
            return Err(Error::Duplicate);
        }
        if ext.critical
            && ext.extn_id != ID_CE_SUBJECT_ALT_NAME
            && ext.extn_id != ID_CE_KEY_USAGE
            && ext.extn_id != ID_CE_BASIC_CONSTRAINTS
            && ext.extn_id != ID_CE_EXT_KEY_USAGE
        {
            return Err(Error::UnknownCritical);
        }
        // Unrecognized non-critical extensions (e.g., AuthorityKeyIdentifier,
        // PLANTS §5.2.1 issuerAlternativeName) are preserved verbatim for
        // PLANTS §7.2 leaf hashing and ignored per RFC 5280 §4.2.
    }
    Ok(())
}

fn read_ca_extensions(
    extensions: &[Extension],
    id: &TrustAnchorId,
) -> Result<(u64, u64, Vec<String>), Error> {
    let mut seen = HashSet::with_capacity(extensions.len());
    let mut basic = None;
    let mut usage = None;
    let mut mtc = None;
    let mut ski = None;
    let mut prefix = None;
    for ext in extensions {
        if !seen.insert(ext.extn_id) {
            return Err(Error::Duplicate);
        }
        if ext.extn_id == ID_CE_BASIC_CONSTRAINTS {
            assign(&mut basic, ext, true)?;
        } else if ext.extn_id == ID_CE_KEY_USAGE {
            assign(&mut usage, ext, true)?;
        } else if ext.extn_id == ID_PE_MTC_CA_SHA256 {
            assign(&mut mtc, ext, true)?;
        } else if ext.extn_id == ID_CE_SUBJECT_KEY_IDENTIFIER {
            assign(&mut ski, ext, false)?;
        } else if ext.extn_id == ID_MTC_TLOG_PREFIX_URLS {
            assign(&mut prefix, ext, false)?;
        } else if ext.critical {
            return Err(Error::UnknownCritical);
        }
        // Unrecognized non-critical extensions are ignored per RFC 5280 §4.2.
    }
    let basic = parse_extension::<BasicConstraints>(basic.ok_or(Error::Certificate)?)?;
    // Let's Encrypt's staging CA certificates carry `pathLenConstraint 0`. It
    // does not rule out a self-issued sub-CA, and nothing here relies on it:
    // the verifier refuses every intermediate and every CA leaf.
    if !basic.ca || basic.path_len_constraint.is_some_and(|len| len != 0) {
        return Err(Error::Certificate);
    }
    let usage = parse_extension::<KeyUsage>(usage.ok_or(Error::Certificate)?)?;
    if !usage.0.contains(KeyUsages::KeyCertSign) {
        return Err(Error::Certificate);
    }
    let params = parse_extension::<MtcCaParams>(mtc.ok_or(Error::Certificate)?)?;
    let min_serial = uint_to_u64(&params.min_serial)?;
    let max_serial = uint_to_u64(&params.max_serial)?;
    if require_ml_dsa(&params.sig_alg)? != MlDsaLevel::L44
        || min_serial < MIN_SERIAL
        || min_serial > max_serial
    {
        return Err(Error::Certificate);
    }
    if let Some(ski_ext) = ski {
        let ski = parse_extension::<SubjectKeyIdentifier>(ski_ext)?;
        if ski.0.as_bytes() != id.contents() {
            return Err(Error::Certificate);
        }
    }
    let prefix_urls = parse_prefix_urls(prefix.ok_or(Error::Certificate)?.extn_value.as_bytes())?;
    Ok((min_serial, max_serial, prefix_urls))
}

#[cfg(test)]
mod tests {
    use der::Encode;
    use der::asn1::OctetString;
    use tlog_core::{
        Hash, HashReader, Subtree, TlogError, stored_hashes_for_record_hash, subtree_hash,
        subtree_inclusion_proof,
    };
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

    use super::*;
    use crate::alg::{ID_ALG_MTC_PROOF, ID_ALG_UNSIGNED, MlDsaLevel, ml_dsa_spki};
    use crate::log::{MtcLogEntry, MtcLogEntryBody};
    use crate::proof::Cosignature;
    use crate::subtree::evaluate_inclusion;
    use crate::trust_anchor::TrustAnchorId;

    struct Mem {
        hashes: Vec<Hash>,
    }

    impl HashReader for Mem {
        fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
            let mut out = Vec::with_capacity(indexes.len());
            for index in indexes {
                let slot = usize::try_from(*index).map_err(|_| TlogError::BadMath)?;
                out.push(
                    self.hashes
                        .get(slot)
                        .copied()
                        .ok_or(TlogError::IndexesNotInTree)?,
                );
            }
            Ok(out)
        }
    }

    fn time_on(year: u16, month: u8, day: u8) -> Result<Time, Error> {
        Ok(Time::from(der::DateTime::new(year, month, day, 0, 0, 0)?))
    }

    fn sample_subscriber() -> Result<SubscriberCertificate, Error> {
        let mut certificate = SubscriberCertificate {
            log_number: 1,
            index: 1,
            issuer: TrustAnchorId::from_dotted("32473.1001")?,
            not_before: time_on(2026, 1, 1)?,
            not_after: time_on(2026, 1, 8)?,
            subject: Name::default(),
            extensions: subscriber_extensions(&["example.test".to_owned()])?,
            spki: ml_dsa_spki(
                MlDsaLevel::L65,
                &vec![9u8; MlDsaLevel::L65.public_key_len()],
            )?,
            proof: MtcProof {
                extensions: Vec::new(),
                start: 0,
                end: 4,
                inclusion_proof: Vec::new(),
                signatures: vec![
                    Cosignature {
                        cosigner_id: TrustAnchorId::from_dotted("32473.1")?,
                        signature: vec![0x01],
                    },
                    Cosignature {
                        cosigner_id: TrustAnchorId::from_dotted("32473.1001")?,
                        signature: vec![0x02],
                    },
                    Cosignature {
                        cosigner_id: TrustAnchorId::from_dotted("32473.1002")?,
                        signature: vec![0x03],
                    },
                ],
            },
        };
        let leaf = certificate.log_entry()?.record_hash()?;
        let null = MtcLogEntry {
            extensions: Vec::new(),
            body: MtcLogEntryBody::Null,
        }
        .record_hash()?;
        let leaves = [null, leaf, null, null];
        let mut storage = Mem { hashes: Vec::new() };
        for (index, hash) in leaves.into_iter().enumerate() {
            let n = u64::try_from(index).map_err(|_| Error::Invalid)?;
            storage
                .hashes
                .extend(stored_hashes_for_record_hash(n, hash, &storage)?);
        }
        let subtree = Subtree::new(0, 4)?;
        certificate.proof.inclusion_proof = subtree_inclusion_proof(&subtree, 1, &storage)?;
        assert!(!certificate.proof.inclusion_proof.is_empty());
        Ok(certificate)
    }

    #[test]
    fn subscriber_round_trip() -> Result<(), Error> {
        let certificate = sample_subscriber()?;
        let der_bytes = certificate.to_der()?;
        let parsed = SubscriberCertificate::from_der(&der_bytes)?;
        assert_eq!(parsed.extensions, certificate.extensions);
        assert_eq!(parsed.log_number, 1);
        assert_eq!(parsed.index, 1);
        assert!(parsed.proof.inclusion_proof == certificate.proof.inclusion_proof);

        let viewed = x509_cert::Certificate::from_der(&der_bytes)?;
        assert_eq!(viewed.signature_algorithm().oid, ID_ALG_MTC_PROOF);
        assert!(viewed.signature_algorithm().parameters.is_none());
        assert_eq!(viewed.tbs_certificate().signature().oid, ID_ALG_MTC_PROOF);
        assert!(viewed.tbs_certificate().signature().parameters.is_none());
        let signature = viewed.signature().as_bytes().ok_or(Error::Certificate)?;
        assert_eq!(signature, certificate.proof.encode()?.as_slice());
        assert_ne!(signature.first().copied(), Some(0x30));

        let record = parsed.log_entry()?.record_hash()?;
        assert!(record == certificate.log_entry()?.record_hash()?);
        let subtree = Subtree::new(parsed.proof.start, parsed.proof.end)?;
        let storage = rebuild_tree(&parsed)?;
        let root = subtree_hash(&subtree, &storage)?;
        assert!(evaluate_inclusion(&parsed.proof, parsed.index, record)? == root);
        let single = Subtree::new(parsed.index, parsed.index + 1)?;
        assert!(subtree_hash(&single, &storage)? == record);

        let mut trailing = der_bytes.clone();
        trailing.push(0xff);
        assert!(matches!(
            SubscriberCertificate::from_der(&trailing),
            Err(Error::Trailing)
        ));
        Ok(())
    }

    fn rebuild_tree(certificate: &SubscriberCertificate) -> Result<Mem, Error> {
        let leaf = certificate.log_entry()?.record_hash()?;
        let null = MtcLogEntry {
            extensions: Vec::new(),
            body: MtcLogEntryBody::Null,
        }
        .record_hash()?;
        let leaves = [null, leaf, null, null];
        let mut storage = Mem { hashes: Vec::new() };
        for (index, hash) in leaves.into_iter().enumerate() {
            let n = u64::try_from(index).map_err(|_| Error::Invalid)?;
            storage
                .hashes
                .extend(stored_hashes_for_record_hash(n, hash, &storage)?);
        }
        Ok(storage)
    }

    #[test]
    fn unknown_critical_extension_is_rejected() -> Result<(), Error> {
        let der_bytes = sample_subscriber()?.to_der()?;
        let mut owned = OwnedCertificate::from_der(&der_bytes)?;
        let extensions = owned
            .tbs_certificate
            .extensions
            .as_mut()
            .ok_or(Error::Certificate)?;
        extensions.push(Extension {
            extn_id: der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.64829.2.99"),
            critical: true,
            extn_value: OctetString::new(vec![0x05, 0x00])?,
        });
        assert!(matches!(
            SubscriberCertificate::from_der(&owned.to_der()?),
            Err(Error::UnknownCritical)
        ));

        // Critical CertificatePolicies must be rejected until a relying-party policy validator enforces it.
        let mut owned = OwnedCertificate::from_der(&der_bytes)?;
        let extensions = owned
            .tbs_certificate
            .extensions
            .as_mut()
            .ok_or(Error::Certificate)?;
        let cp = extensions
            .iter_mut()
            .find(|ext| ext.extn_id == ID_CE_CERTIFICATE_POLICIES)
            .ok_or(Error::Certificate)?;
        cp.critical = true;
        assert!(matches!(
            SubscriberCertificate::from_der(&owned.to_der()?),
            Err(Error::UnknownCritical)
        ));
        Ok(())
    }

    #[test]
    fn ca_certificate_round_trip() -> Result<(), Error> {
        let url = "https://127.0.0.1:8700/mtc/ca/32473.1001";
        let certificate = CaCertificate {
            serial: vec![1],
            id: TrustAnchorId::from_dotted("32473.1001")?,
            not_before: time_on(2026, 1, 1)?,
            not_after: time_on(2027, 1, 1)?,
            spki: ml_dsa_spki(
                MlDsaLevel::L44,
                &vec![3u8; MlDsaLevel::L44.public_key_len()],
            )?,
            min_serial: MIN_SERIAL,
            max_serial: crate::MAX_SERIAL,
            prefix_urls: vec![url.to_owned()],
        };
        let der_bytes = certificate.to_der()?;
        let parsed = CaCertificate::from_der(&der_bytes)?;
        assert_eq!(parsed.prefix_urls, [url.to_owned()]);
        assert_eq!(parsed.id.contents(), &[0x81, 0xfd, 0x59, 0x87, 0x69]);
        assert_eq!(parsed.min_serial, MIN_SERIAL);
        assert_eq!(parsed.max_serial, crate::MAX_SERIAL);

        let viewed = x509_cert::Certificate::from_der(&der_bytes)?;
        assert_eq!(viewed.signature_algorithm().oid, ID_ALG_UNSIGNED);
        assert!(viewed.signature_algorithm().parameters.is_none());
        assert_eq!(viewed.tbs_certificate().signature().oid, ID_ALG_UNSIGNED);
        assert_eq!(viewed.signature().as_bytes(), Some(&[][..]));
        let (critical, basic) = viewed
            .tbs_certificate()
            .get_extension::<BasicConstraints>()?
            .ok_or(Error::Certificate)?;
        assert!(critical && basic.ca && basic.path_len_constraint.is_none());
        let (critical, usage) = viewed
            .tbs_certificate()
            .get_extension::<KeyUsage>()?
            .ok_or(Error::Certificate)?;
        assert!(critical && usage.key_cert_sign() && !usage.crl_sign());
        assert!(!usage.digital_signature());

        assert!(parse_prefix_urls(&[0x16, 0x03, b'a', b'b', b'c']).is_err());
        assert!(parse_prefix_urls(&[0x30, 0x00]).is_err());
        let good_prefix = encode_prefix_urls(&[url.to_owned()])?.to_der()?;
        assert_eq!(parse_prefix_urls(&good_prefix)?, [url.to_owned()]);
        let mut trailing_prefix = good_prefix;
        trailing_prefix.push(0xff);
        assert!(parse_prefix_urls(&trailing_prefix).is_err());

        let mut owned = OwnedCertificate::from_der(&der_bytes)?;
        let extensions = owned
            .tbs_certificate
            .extensions
            .as_mut()
            .ok_or(Error::Certificate)?;
        let prefix = extensions
            .iter_mut()
            .find(|ext| ext.extn_id == ID_MTC_TLOG_PREFIX_URLS)
            .ok_or(Error::Certificate)?;
        prefix.extn_value = OctetString::new(vec![0x16, 0x03, b'a', b'b', b'c'])?;
        assert!(CaCertificate::from_der(&owned.to_der()?).is_err());

        let mut trailing = der_bytes;
        trailing.push(0xff);
        assert!(matches!(
            CaCertificate::from_der(&trailing),
            Err(Error::Trailing)
        ));
        Ok(())
    }

    /// Let's Encrypt's staging MTC CA certificates carry `pathLenConstraint 0`;
    /// `arkavo-ca` writes none. Both load, any other path length does not.
    #[test]
    fn ca_certificate_accepts_path_length_zero_only() -> Result<(), Error> {
        let der_bytes = CaCertificate {
            serial: vec![1],
            id: TrustAnchorId::from_dotted("32473.1001")?,
            not_before: time_on(2026, 1, 1)?,
            not_after: time_on(2027, 1, 1)?,
            spki: ml_dsa_spki(
                MlDsaLevel::L44,
                &vec![3u8; MlDsaLevel::L44.public_key_len()],
            )?,
            min_serial: MIN_SERIAL,
            max_serial: crate::MAX_SERIAL,
            prefix_urls: vec!["https://127.0.0.1:8700/mtc/ca/32473.1001".to_owned()],
        }
        .to_der()?;
        let with_basic = |ca: bool, path_len_constraint: Option<u8>| -> Result<Vec<u8>, Error> {
            let mut owned = OwnedCertificate::from_der(&der_bytes)?;
            let basic = owned
                .tbs_certificate
                .extensions
                .as_mut()
                .ok_or(Error::Certificate)?
                .iter_mut()
                .find(|ext| ext.extn_id == ID_CE_BASIC_CONSTRAINTS)
                .ok_or(Error::Certificate)?;
            let value = BasicConstraints {
                ca,
                path_len_constraint,
            };
            basic.extn_value = OctetString::new(value.to_der()?)?;
            owned.to_der().map_err(Error::from)
        };
        // The bytes in Let's Encrypt's 44947.6.2 certificate (issue #59).
        let zero = with_basic(true, Some(0))?;
        let published = [0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00];
        assert!(
            zero.windows(published.len())
                .any(|bytes| bytes == published)
        );
        assert_eq!(
            CaCertificate::from_der(&zero)?.id,
            CaCertificate::from_der(&der_bytes)?.id
        );
        for (ca, path_len) in [(true, Some(1)), (false, None), (false, Some(0))] {
            assert!(matches!(
                CaCertificate::from_der(&with_basic(ca, path_len)?),
                Err(Error::Certificate)
            ));
        }
        Ok(())
    }

    #[test]
    fn subscriber_allows_non_critical_extension_and_rejects_duplicate() -> Result<(), Error> {
        let mut cert = sample_subscriber()?;
        // Non-critical issuerAlternativeName (2.5.29.18) per PLANTS §5.2.1.
        let ian = Extension {
            extn_id: der::asn1::ObjectIdentifier::new_unwrap("2.5.29.18"),
            critical: false,
            extn_value: OctetString::new(vec![0x30, 0x00])?,
        };
        cert.extensions.push(ian.clone());
        let der_bytes = cert.to_der()?;
        let parsed = SubscriberCertificate::from_der(&der_bytes)?;
        assert_eq!(parsed.extensions, cert.extensions);

        // Duplicate non-critical extension must be rejected.
        let mut owned = OwnedCertificate::from_der(&der_bytes)?;
        owned
            .tbs_certificate
            .extensions
            .as_mut()
            .ok_or(Error::Certificate)?
            .push(ian);
        assert!(matches!(
            SubscriberCertificate::from_der(&owned.to_der()?),
            Err(Error::Duplicate)
        ));
        Ok(())
    }

    #[test]
    fn ca_certificate_supports_dynamic_bounds_wide_serial_and_unsigned_issuer() -> Result<(), Error>
    {
        use der::asn1::Any;
        use x509_cert::attr::AttributeTypeAndValue;
        use x509_cert::name::{RdnSequence, RelativeDistinguishedName};

        let url = "https://127.0.0.1:8700/mtc/ca/32473.1001";
        let custom_min = (2u64 << 48) | 42;
        let custom_max = (3u64 << 48) | 99;
        let certificate = CaCertificate {
            serial: vec![0x7f; 16],
            id: TrustAnchorId::from_dotted("32473.1001")?,
            not_before: time_on(2026, 1, 1)?,
            not_after: time_on(2027, 1, 1)?,
            spki: ml_dsa_spki(
                MlDsaLevel::L44,
                &vec![3u8; MlDsaLevel::L44.public_key_len()],
            )?,
            min_serial: custom_min,
            max_serial: custom_max,
            prefix_urls: vec![url.to_owned()],
        };
        let der_bytes = certificate.to_der()?;
        let mut owned = OwnedCertificate::from_der(&der_bytes)?;
        // Replace issuer with RFC 9925 §3.2 id-rdna-unsigned and drop optional SKI.
        let mut rdn = RelativeDistinguishedName::default();
        rdn.insert(AttributeTypeAndValue {
            oid: ID_RDNA_UNSIGNED,
            value: Any::new(Tag::Utf8String, Vec::new())?,
        })?;
        let mut rdns = RdnSequence::default();
        rdns.push(rdn);
        owned.tbs_certificate.issuer = Name::from_der(&rdns.to_der()?)?;
        owned
            .tbs_certificate
            .extensions
            .as_mut()
            .ok_or(Error::Certificate)?
            .retain(|ext| ext.extn_id != ID_CE_SUBJECT_KEY_IDENTIFIER);

        let parsed = CaCertificate::from_der(&owned.to_der()?)?;
        assert_eq!(parsed.serial, vec![0x7f; 16]);
        assert_eq!(parsed.min_serial, custom_min);
        assert_eq!(parsed.max_serial, custom_max);
        Ok(())
    }
}
