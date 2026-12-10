#![allow(clippy::expect_used)]

use std::sync::{Arc, OnceLock};

use aws_lc_rs::signature::{KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, PqdsaKeyPair};
use base64::Engine;
use der::{Decode, Encode};
use mtc::{
    CaCertificate, Cosignature, MAX_SERIAL, MIN_SERIAL, MlDsaLevel, MtcProof,
    SubscriberCertificate, TrustAnchorId, evaluate_inclusion, ml_dsa_spki, pack_serial,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::internal::msgs::codec::Codec;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, DigitallySignedStruct, NamedGroup, PeerIncompatible, SignatureScheme,
};
use tlog_core::{
    Hash, HashReader, Subtree, TlogError, stored_hashes_for_record_hash, subtree_inclusion_proof,
};
use x509_cert::time::Time;

use crate::{MtcServerVerifier, client_config};

const CA_ID: &str = "32473.1001";
const MIRROR_ID: &str = "32473.1002";
const PREFIX: &str = "https://127.0.0.1:8700/mtc/ca/32473.1001";
const DNS_NAME: &str = "mtc.example.test";
const ORIGIN: &str = "oid/1.3.6.1.4.1.32473.1001.0.1";
const SCHEME_ML_DSA_65: u16 = 0x0905;

struct Fixture {
    bundle: Vec<u8>,
    leaf: Vec<u8>,
    now: UnixTime,
    not_after: UnixTime,
    serial: u64,
    ca: PqdsaKeyPair,
    subscriber: PqdsaKeyPair,
}

struct Mem {
    hashes: Vec<Hash>,
}

impl HashReader for Mem {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        let mut out = Vec::with_capacity(indexes.len());
        for index in indexes {
            let slot = usize::try_from(*index).map_err(|_| TlogError::BadMath)?;
            let hash = self
                .hashes
                .get(slot)
                .copied()
                .ok_or(TlogError::IndexesNotInTree)?;
            out.push(hash);
        }
        Ok(out)
    }
}

#[test]
fn verifies_independently_encoded_standalone_certificate() -> Result<(), Box<dyn std::error::Error>>
{
    #[derive(serde::Deserialize)]
    struct Vector {
        certificate: String,
        entry: String,
        ca_spki: String,
        mirror_spki: String,
    }
    let vector: Vector =
        serde_json::from_str(include_str!("../tests/fixtures/standalone-openssl.json"))?;
    let base64 = base64::engine::general_purpose::STANDARD;
    let der = base64.decode(vector.certificate)?;
    let mut cert = SubscriberCertificate::from_der(&der)?;
    assert_eq!(cert.log_entry()?.encode()?, base64.decode(vector.entry)?);
    assert_eq!(cert.to_der()?, der);

    let mut ca = ca_certificate(&fixture().ca)?;
    ca.spki = x509_cert::SubjectPublicKeyInfo::from_der(&base64.decode(vector.ca_spki)?)?;
    let mirror = x509_cert::SubjectPublicKeyInfo::from_der(&base64.decode(vector.mirror_spki)?)?;
    let bundle = bundle_bytes(
        &ca,
        mirror.subject_public_key.as_bytes().ok_or("mirror key")?,
    )?;
    let verifier = MtcServerVerifier::from_bundle(&bundle)?;
    verify_at(&verifier, &der, DNS_NAME, fixture().now)?;
    cert.extensions.swap(0, 1);
    assert!(matches!(
        verify_at(&verifier, &cert.to_der()?, DNS_NAME, fixture().now),
        Err(rustls::Error::InvalidCertificate(
            CertificateError::BadSignature
        ))
    ));
    Ok(())
}

fn fixture() -> &'static Fixture {
    static CELL: OnceLock<Fixture> = OnceLock::new();
    CELL.get_or_init(|| build_fixture().expect("fixture"))
}

fn build_fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let ca = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING)?;
    let mirror = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING)?;
    let subscriber = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)?;
    let ca_certificate = ca_certificate(&ca)?;
    let (leaf, now, not_after) = subscriber_certificate(&ca, &mirror, &subscriber)?;
    let bundle = bundle_bytes(&ca_certificate, mirror.public_key().as_ref())?;
    MtcServerVerifier::from_bundle(&bundle)?;
    Ok(Fixture {
        bundle,
        leaf,
        now,
        not_after,
        serial: pack_serial(1, 0)?,
        ca,
        subscriber,
    })
}

fn ca_certificate(ca: &PqdsaKeyPair) -> Result<CaCertificate, Box<dyn std::error::Error>> {
    Ok(CaCertificate {
        serial: vec![1],
        id: TrustAnchorId::from_dotted(CA_ID)?,
        not_before: time_on(2026, 1, 1)?,
        not_after: time_on(2027, 1, 1)?,
        spki: ml_dsa_spki(MlDsaLevel::L44, ca.public_key().as_ref())?,
        min_serial: MIN_SERIAL,
        max_serial: MAX_SERIAL,
        prefix_urls: vec![PREFIX.to_owned()],
    })
}

fn subscriber_certificate(
    ca: &PqdsaKeyPair,
    mirror: &PqdsaKeyPair,
    subscriber: &PqdsaKeyPair,
) -> Result<(Vec<u8>, UnixTime, UnixTime), Box<dyn std::error::Error>> {
    let mut certificate = SubscriberCertificate {
        log_number: 1,
        index: 0,
        issuer: TrustAnchorId::from_dotted(CA_ID)?,
        not_before: time_on(2026, 6, 1)?,
        not_after: time_on(2026, 6, 8)?,
        subject: x509_cert::name::Name::default(),
        extensions: mtc::subscriber_extensions(&[DNS_NAME.to_owned()])?,
        spki: ml_dsa_spki(MlDsaLevel::L65, subscriber.public_key().as_ref())?,
        proof: MtcProof {
            extensions: Vec::new(),
            start: 0,
            end: 1,
            inclusion_proof: Vec::new(),
            signatures: Vec::new(),
        },
    };
    let leaf = certificate.log_entry()?.record_hash()?;
    let mut storage = Mem { hashes: Vec::new() };
    storage
        .hashes
        .extend(stored_hashes_for_record_hash(0, leaf, &storage)?);
    let subtree = Subtree::new(0, 1)?;
    certificate.proof.inclusion_proof = subtree_inclusion_proof(&subtree, 0, &storage)?;
    let hash = evaluate_inclusion(&certificate.proof, certificate.index, leaf)?;
    assert!(certificate.proof.inclusion_proof.is_empty());
    assert!(hash == leaf);
    let ca_signature = sign_message(ca, &subtree_message(CA_ID, &hash)?)?;
    let mirror_signature = sign_message(mirror, &subtree_message(MIRROR_ID, &hash)?)?;
    certificate.proof.signatures = vec![
        Cosignature {
            cosigner_id: TrustAnchorId::from_dotted(CA_ID)?,
            signature: ca_signature,
        },
        Cosignature {
            cosigner_id: TrustAnchorId::from_dotted(MIRROR_ID)?,
            signature: mirror_signature,
        },
    ];
    let der = certificate.to_der()?;
    let parsed = SubscriberCertificate::from_der(&der)?;
    let now = UnixTime::since_unix_epoch(time_on(2026, 6, 2)?.to_unix_duration());
    let not_after = UnixTime::since_unix_epoch(parsed.not_after.to_unix_duration());
    Ok((der, now, not_after))
}

fn bundle_bytes(
    ca: &CaCertificate,
    mirror_raw: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let lower_end = MIN_SERIAL.to_string();
    let upper_start = (u128::from(MAX_SERIAL) + 1).to_string();
    let upper_end = (1u128 << 64).to_string();
    assert_eq!(lower_end, "281474976710656");
    assert_eq!(upper_start, "1688849860263936");
    assert_eq!(upper_end, "18446744073709551616");
    let pem = der::pem::encode_string("CERTIFICATE", der::pem::LineEnding::LF, &ca.to_der()?)?;
    let bundle = serde_json::json!({
        "version": 1,
        "mtc_cas": [{
            "ca_id": CA_ID,
            "hash": "sha256",
            "ca_certificate_pem": pem,
            "log_prefix_urls": [PREFIX],
            "cosigners": [
                {
                    "id": CA_ID,
                    "role": "ca",
                    "algorithm": "ML-DSA-44",
                    "public_key_spki_b64": base64::engine::general_purpose::STANDARD.encode(ca.spki.to_der()?),
                },
                {
                    "id": MIRROR_ID,
                    "role": "mirror",
                    "algorithm": "ML-DSA-44",
                    "public_key_spki_b64": base64::engine::general_purpose::STANDARD.encode(ml_dsa_spki(MlDsaLevel::L44, mirror_raw)?.to_der()?),
                    "operator": "Arkavo Activity; same operator; not independent",
                },
            ],
            "policy": { "require": [CA_ID], "quorum": { "min": 1, "of": [MIRROR_ID] } },
            "revoked_ranges": [
                ["0", lower_end],
                [upper_start, upper_end],
            ],
        }],
    });
    Ok(serde_json::to_vec(&bundle)?)
}

/// `subtree/v1` message at timestamp 0 for log 1. Built here, not via the verifier.
fn subtree_message(id: &str, hash: &Hash) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let name = signed_note::KeyName::new(format!("oid/1.3.6.1.4.1.{id}"))?;
    Ok(tlog_cosignature::subtree_v1::build_cosigned_message(
        &name, 0, ORIGIN, 0, 1, hash,
    ))
}

fn sign_message(
    pair: &PqdsaKeyPair,
    message: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buffer = vec![0u8; pair.algorithm().signature_len()];
    let len = pair.sign(message, &mut buffer)?;
    buffer.truncate(len);
    Ok(buffer)
}

fn time_on(year: u16, month: u8, day: u8) -> Result<Time, Box<dyn std::error::Error>> {
    Ok(Time::from(der::DateTime::new(year, month, day, 0, 0, 0)?))
}

fn verify_at(
    verifier: &MtcServerVerifier,
    leaf: &[u8],
    name: &str,
    now: UnixTime,
) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
    let end = CertificateDer::from(leaf.to_vec());
    let server_name = ServerName::try_from(name).expect("dns name");
    verifier.verify_server_cert(&end, &[], &server_name, &[], now)
}

fn digitally_signed(scheme: u16, signature: &[u8]) -> DigitallySignedStruct {
    let len = u16::try_from(signature.len()).expect("signature length");
    let mut bytes = Vec::with_capacity(4 + signature.len());
    bytes.extend_from_slice(&scheme.to_be_bytes());
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(signature);
    DigitallySignedStruct::read_bytes(&bytes).expect("digitally signed struct")
}

#[test]
fn accepts_fixture_handshake_and_rejects_tls12() -> Result<(), Box<dyn std::error::Error>> {
    let fix = fixture();
    let verifier = MtcServerVerifier::from_bundle(&fix.bundle)?;
    verify_at(&verifier, &fix.leaf, DNS_NAME, fix.now).expect("accept");

    let message = b"mtc handshake";
    let signature = sign_message(&fix.subscriber, message)?;
    let dss = digitally_signed(SCHEME_ML_DSA_65, &signature);
    let leaf = CertificateDer::from(fix.leaf.clone());
    verifier
        .verify_tls13_signature(message, &leaf, &dss)
        .expect("handshake");
    let mut flipped = message.to_vec();
    flipped[0] ^= 0x01;
    let err = verifier
        .verify_tls13_signature(&flipped, &leaf, &dss)
        .expect_err("flipped message");
    assert!(matches!(
        err,
        rustls::Error::InvalidCertificate(CertificateError::BadSignature)
    ));
    let err = verifier
        .verify_tls12_signature(message, &leaf, &dss)
        .expect_err("tls 1.2");
    assert!(matches!(
        err,
        rustls::Error::PeerIncompatible(PeerIncompatible::Tls12NotOffered)
    ));
    Ok(())
}

#[test]
fn rejects_flipped_inclusion_proof() {
    let fix = fixture();
    let verifier = MtcServerVerifier::from_bundle(&fix.bundle).expect("bundle");
    let mut certificate = SubscriberCertificate::from_der(&fix.leaf).expect("leaf");
    // [0, 1) at index 0 has an empty inclusion proof, so the fixture has no
    // proof byte. Substitute one hash and flip its first byte.
    assert!(certificate.proof.inclusion_proof.is_empty());
    let mut hash = [0x5au8; 32];
    hash[0] ^= 0x01;
    certificate.proof.inclusion_proof = vec![Hash(hash)];
    let der = certificate.to_der().expect("re-encode");
    let err = verify_at(&verifier, &der, DNS_NAME, fix.now).expect_err("inclusion");
    assert!(matches!(
        err,
        rustls::Error::InvalidCertificate(CertificateError::BadSignature)
    ));
}

#[test]
fn rejects_certificate_without_quorum_signature() {
    let fix = fixture();
    let verifier = MtcServerVerifier::from_bundle(&fix.bundle).expect("bundle");
    let mut certificate = SubscriberCertificate::from_der(&fix.leaf).expect("leaf");
    assert_eq!(certificate.proof.signatures.len(), 2);
    certificate
        .proof
        .signatures
        .retain(|signature| signature.cosigner_id.dotted() == CA_ID);
    assert_eq!(certificate.proof.signatures.len(), 1);
    let der = certificate.to_der().expect("re-encode");
    let err = verify_at(&verifier, &der, DNS_NAME, fix.now).expect_err("quorum");
    assert!(matches!(
        err,
        rustls::Error::InvalidCertificate(CertificateError::BadSignature)
    ));
}

#[test]
fn rejects_revoked_range() -> Result<(), Box<dyn std::error::Error>> {
    let fix = fixture();
    let mut value: serde_json::Value = serde_json::from_slice(&fix.bundle)?;
    value["mtc_cas"][0]["revoked_ranges"]
        .as_array_mut()
        .expect("ranges")
        .push(serde_json::json!([
            fix.serial.to_string(),
            (fix.serial + 1).to_string(),
        ]));
    let verifier = MtcServerVerifier::from_bundle(&serde_json::to_vec(&value)?)?;
    let err = verify_at(&verifier, &fix.leaf, DNS_NAME, fix.now).expect_err("range");
    assert!(matches!(
        err,
        rustls::Error::InvalidCertificate(CertificateError::Revoked)
    ));
    Ok(())
}

#[test]
fn enforces_ca_anchor_validity_and_distinct_cosigner_keys() -> Result<(), Box<dyn std::error::Error>>
{
    let fix = fixture();
    let verifier = MtcServerVerifier::from_bundle(&fix.bundle)?;
    let before_ca = UnixTime::since_unix_epoch(time_on(2025, 12, 31)?.to_unix_duration());
    assert!(matches!(
        verify_at(&verifier, &fix.leaf, DNS_NAME, before_ca),
        Err(rustls::Error::InvalidCertificate(
            CertificateError::NotValidYet
        ))
    ));
    let after_ca = UnixTime::since_unix_epoch(
        time_on(2027, 1, 1)?.to_unix_duration() + std::time::Duration::from_secs(1),
    );
    assert!(matches!(
        verify_at(&verifier, &fix.leaf, DNS_NAME, after_ca),
        Err(rustls::Error::InvalidCertificate(CertificateError::Expired))
    ));

    // Reject a bundle where mirror shares the CA public key.
    let mut value: serde_json::Value = serde_json::from_slice(&fix.bundle)?;
    let ca_spki = value["mtc_cas"][0]["cosigners"][0]["public_key_spki_b64"].clone();
    value["mtc_cas"][0]["cosigners"][1]["public_key_spki_b64"] = ca_spki;
    assert!(MtcServerVerifier::from_bundle(&serde_json::to_vec(&value)?).is_err());
    Ok(())
}

#[test]
fn quorum_tolerates_one_bad_mirror_and_ignores_grease_large_arc()
-> Result<(), Box<dyn std::error::Error>> {
    let fix = fixture();
    let mirror2 = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING)?;
    let mirror2_id = "32473.1003";
    let mut value: serde_json::Value = serde_json::from_slice(&fix.bundle)?;
    value["mtc_cas"][0]["cosigners"]
        .as_array_mut()
        .expect("cosigners")
        .push(serde_json::json!({
            "id": mirror2_id,
            "role": "mirror",
            "algorithm": "ML-DSA-44",
            "public_key_spki_b64": base64::engine::general_purpose::STANDARD.encode(
                ml_dsa_spki(MlDsaLevel::L44, mirror2.public_key().as_ref())?.to_der()?
            ),
        }));
    value["mtc_cas"][0]["policy"]["quorum"]["of"]
        .as_array_mut()
        .expect("quorum of")
        .push(serde_json::json!(mirror2_id));
    let verifier = MtcServerVerifier::from_bundle(&serde_json::to_vec(&value)?)?;

    // Corrupt mirror 1's signature, add valid mirror 2 signature, and add a GREASE
    // cosigner whose RELATIVE-OID contains an arc >= 2^64 (TAI Appendix B).
    let mut cert = SubscriberCertificate::from_der(&fix.leaf)?;
    let leaf = cert.log_entry()?.record_hash()?;
    let hash = evaluate_inclusion(&cert.proof, cert.index, leaf)?;
    cert.proof.signatures[1].signature[0] ^= 0xff;
    cert.proof.signatures.push(Cosignature {
        cosigner_id: TrustAnchorId::from_dotted(mirror2_id)?,
        signature: sign_message(&mirror2, &subtree_message(mirror2_id, &hash)?)?,
    });
    let grease_id = TrustAnchorId::from_contents(&[
        0x81, 0xfd, 0x59, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
    ])?;
    cert.proof.signatures.push(Cosignature {
        cosigner_id: grease_id,
        signature: vec![0xaa; 16],
    });
    verify_at(&verifier, &cert.to_der()?, DNS_NAME, fix.now)?;
    Ok(())
}

#[test]
fn accepts_ari_aki_and_rejects_leaf_ca_basic_constraints() -> Result<(), Box<dyn std::error::Error>>
{
    use der::asn1::{ObjectIdentifier, OctetString};
    use x509_cert::ext::Extension;
    use x509_cert::ext::pkix::BasicConstraints;

    const ID_CE_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

    let fix = fixture();
    let mirror = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING)?;
    let ca_cert = ca_certificate(&fix.ca)?;
    let bundle = bundle_bytes(&ca_cert, mirror.public_key().as_ref())?;
    let verifier = MtcServerVerifier::from_bundle(&bundle)?;

    // Build an ARI-ready subscriber cert carrying AuthorityKeyIdentifier + IssuerAltName.
    let ca_id = TrustAnchorId::from_dotted(CA_ID)?;
    let mut exts = mtc::subscriber_extensions_with_aki(&[DNS_NAME.to_owned()], &ca_id)?;
    exts.push(Extension {
        extn_id: der::asn1::ObjectIdentifier::new_unwrap("2.5.29.18"),
        critical: false,
        extn_value: OctetString::new(vec![0x30, 0x00])?,
    });
    let mut cert = SubscriberCertificate {
        log_number: 1,
        index: 0,
        issuer: ca_id,
        not_before: time_on(2026, 6, 1)?,
        not_after: time_on(2026, 6, 8)?,
        subject: x509_cert::name::Name::default(),
        extensions: exts,
        spki: ml_dsa_spki(MlDsaLevel::L65, fix.subscriber.public_key().as_ref())?,
        proof: MtcProof {
            extensions: Vec::new(),
            start: 0,
            end: 1,
            inclusion_proof: Vec::new(),
            signatures: Vec::new(),
        },
    };
    let sign_cert = |c: &mut SubscriberCertificate| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let leaf = c.log_entry()?.record_hash()?;
        c.proof.signatures = vec![
            Cosignature {
                cosigner_id: TrustAnchorId::from_dotted(CA_ID)?,
                signature: sign_message(&fix.ca, &subtree_message(CA_ID, &leaf)?)?,
            },
            Cosignature {
                cosigner_id: TrustAnchorId::from_dotted(MIRROR_ID)?,
                signature: sign_message(&mirror, &subtree_message(MIRROR_ID, &leaf)?)?,
            },
        ];
        Ok(c.to_der()?)
    };
    let ari_der = sign_cert(&mut cert)?;
    verify_at(&verifier, &ari_der, DNS_NAME, fix.now)?;

    // Adding non-critical BasicConstraints(cA=TRUE) must fail flat-hierarchy policy check.
    cert.extensions.push(Extension {
        extn_id: ID_CE_BASIC_CONSTRAINTS,
        critical: false,
        extn_value: OctetString::new(
            BasicConstraints {
                ca: true,
                path_len_constraint: None,
            }
            .to_der()?,
        )?,
    });
    let ca_leaf_der = sign_cert(&mut cert)?;
    assert!(matches!(
        verify_at(&verifier, &ca_leaf_der, DNS_NAME, fix.now),
        Err(rustls::Error::InvalidCertificate(
            CertificateError::InvalidPurpose
        ))
    ));
    Ok(())
}

#[test]
fn rejects_wrong_name_and_expiry() {
    let fix = fixture();
    let verifier = MtcServerVerifier::from_bundle(&fix.bundle).expect("bundle");
    let err = verify_at(&verifier, &fix.leaf, "other.test", fix.now).expect_err("name");
    assert!(matches!(
        err,
        rustls::Error::InvalidCertificate(CertificateError::NotValidForName)
    ));
    // RFC 5280 §4.1.2.5 validity is inclusive: `not_after` is valid, `not_after + 1` is expired.
    verify_at(&verifier, &fix.leaf, DNS_NAME, fix.not_after).expect("inclusive not_after");
    let expired = UnixTime::since_unix_epoch(
        std::time::Duration::from_secs(fix.not_after.as_secs().saturating_add(1)),
    );
    let err = verify_at(&verifier, &fix.leaf, DNS_NAME, expired).expect_err("expired");
    assert!(matches!(
        err,
        rustls::Error::InvalidCertificate(CertificateError::Expired)
    ));
}

#[test]
fn rejects_ocsp_response_and_intermediates() {
    let fix = fixture();
    let verifier = MtcServerVerifier::from_bundle(&fix.bundle).expect("bundle");
    let leaf = CertificateDer::from(fix.leaf.clone());
    let name = ServerName::try_from(DNS_NAME).expect("dns name");
    let err = verifier
        .verify_server_cert(&leaf, &[], &name, &[0x01], fix.now)
        .expect_err("ocsp");
    assert!(matches!(
        err,
        rustls::Error::InvalidCertificate(CertificateError::InvalidOcspResponse)
    ));
    let intermediate = CertificateDer::from(vec![0x30, 0x00]);
    let err = verifier
        .verify_server_cert(&leaf, &[intermediate], &name, &[], fix.now)
        .expect_err("intermediates");
    assert!(matches!(
        err,
        rustls::Error::InvalidCertificate(CertificateError::BadEncoding)
    ));
}

#[test]
fn verifier_is_not_webpki_and_client_is_pq_only() {
    let verifier = MtcServerVerifier::from_bundle(&fixture().bundle).expect("bundle");
    let name = std::any::type_name::<MtcServerVerifier>();
    assert!(!name.contains("WebPkiServerVerifier"), "{name}");
    let value_name = std::any::type_name_of_val(&verifier);
    assert!(!value_name.contains("WebPkiServerVerifier"), "{value_name}");
    assert_eq!(
        verifier.supported_verify_schemes().as_slice(),
        [
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]
        .as_slice()
    );
    let config = client_config(Arc::new(verifier)).expect("client");
    let groups: Vec<_> = config
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert_eq!(groups.as_slice(), [NamedGroup::X25519MLKEM768].as_slice());
    assert!(
        config
            .crypto_provider()
            .cipher_suites
            .iter()
            .all(|suite| { suite.version() == &rustls::version::TLS13 })
    );
}

#[test]
fn rejects_incomplete_ranges_and_zero_quorum() {
    let mut value: serde_json::Value = serde_json::from_slice(&fixture().bundle).expect("json");
    value["mtc_cas"][0]["revoked_ranges"]
        .as_array_mut()
        .expect("ranges")
        .retain(|range| range[0] != "1688849860263936");
    let bytes = serde_json::to_vec(&value).expect("encode");
    assert!(MtcServerVerifier::from_bundle(&bytes).is_err());

    let mut value: serde_json::Value = serde_json::from_slice(&fixture().bundle).expect("json");
    value["mtc_cas"][0]["policy"]["quorum"]["min"] = serde_json::json!(0);
    let bytes = serde_json::to_vec(&value).expect("encode");
    assert!(MtcServerVerifier::from_bundle(&bytes).is_err());

    // Range endpoint above 2^64 must be rejected.
    let mut value: serde_json::Value = serde_json::from_slice(&fixture().bundle).expect("json");
    value["mtc_cas"][0]["revoked_ranges"]
        .as_array_mut()
        .expect("ranges")
        .push(serde_json::json!(["0", "18446744073709551617"]));
    let bytes = serde_json::to_vec(&value).expect("encode");
    assert!(MtcServerVerifier::from_bundle(&bytes).is_err());
}

#[test]
fn signed_bundle_enforces_signature_freshness_and_rollback()
-> Result<(), Box<dyn std::error::Error>> {
    use aws_lc_rs::signature::ML_DSA_87_SIGNING;
    use coset::{CoseSign1Builder, HeaderBuilder, TaggedCborSerializable, iana};

    let fix = fixture();
    let trust_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)?;
    let trust_spki = ml_dsa_spki(MlDsaLevel::L87, trust_key.public_key().as_ref())?.to_der()?;
    let other_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)?;
    let other_spki = ml_dsa_spki(MlDsaLevel::L87, other_key.public_key().as_ref())?.to_der()?;

    let now_secs = fix.now.as_secs();
    let issued_at = now_secs - 60;
    let expires_at = now_secs + 3600;
    let mut value: serde_json::Value = serde_json::from_slice(&fix.bundle)?;
    value["sequence"] = serde_json::json!(5);
    value["issued_at"] = serde_json::json!(issued_at);
    value["expires_at"] = serde_json::json!(expires_at);
    let payload = serde_json::to_vec(&value)?;

    let sign_bundle = |pair: &PqdsaKeyPair, bytes: &[u8]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let protected = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ML_DSA_87)
            .content_type("application/json".to_owned())
            .build();
        let sign1 = CoseSign1Builder::new()
            .protected(protected)
            .payload(bytes.to_vec())
            .try_create_signature(crate::TRUST_BUNDLE_AAD, |tbs| sign_message(pair, tbs))?
            .build();
        Ok(sign1.to_tagged_vec()?)
    };

    let cose = sign_bundle(&trust_key, &payload)?;

    // Valid signed bundle loads and verifies leaf.
    let verifier = MtcServerVerifier::from_signed_bundle(&cose, &trust_spki, 5, fix.now)?;
    assert_eq!(verifier.bundle_sequence(), Some(5));
    verify_at(&verifier, &fix.leaf, DNS_NAME, fix.now)?;

    // Expired bundle fails closed at TLS verification time even after loading.
    let past_expiry = UnixTime::since_unix_epoch(std::time::Duration::from_secs(expires_at + 1));
    assert!(matches!(
        verify_at(&verifier, &fix.leaf, DNS_NAME, past_expiry),
        Err(rustls::Error::InvalidCertificate(CertificateError::Expired))
    ));

    // Wrong trust key rejected.
    assert!(MtcServerVerifier::from_signed_bundle(&cose, &other_spki, 1, fix.now).is_err());

    // Rollback (sequence 5 < min_sequence 6) rejected.
    assert!(MtcServerVerifier::from_signed_bundle(&cose, &trust_spki, 6, fix.now).is_err());

    // Freshness window enforced at load time.
    let before_issued = UnixTime::since_unix_epoch(std::time::Duration::from_secs(issued_at - 1));
    assert!(MtcServerVerifier::from_signed_bundle(&cose, &trust_spki, 1, before_issued).is_err());
    assert!(MtcServerVerifier::from_signed_bundle(&cose, &trust_spki, 1, past_expiry).is_err());

    // Missing sequence/freshness metadata rejected by from_signed_bundle.
    let unsigned_meta_cose = sign_bundle(&trust_key, &fix.bundle)?;
    assert!(
        MtcServerVerifier::from_signed_bundle(&unsigned_meta_cose, &trust_spki, 1, fix.now)
            .is_err()
    );

    Ok(())
}
