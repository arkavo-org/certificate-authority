//! Relying-party checks for a Merkle Tree Certificate.

use aws_lc_rs::signature::{
    ML_DSA_44, ML_DSA_65, ML_DSA_87, UnparsedPublicKey, VerificationAlgorithm,
};
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use mtc::{
    CQRP_MAX_ACTIVE_LANDMARKS, LandmarkDocument, MlDsaLevel, MtcProof, SubscriberCertificate,
    TrustAnchorId, evaluate_inclusion, pack_serial, require_ml_dsa,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    PeerIncompatible, SignatureScheme,
};
use tlog_core::{Hash, HashReader};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName};

use crate::Error;
use crate::bundle::{self, Trust, TrustedSubtree};

const ID_KP_SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");

/// Verifies one MTC subscriber certificate against a pinned trust bundle.
#[derive(Clone, Debug)]
pub struct MtcServerVerifier {
    trust: Trust,
    /// What [`Self::with_issuer_hint`] sends in `certificate_authorities`.
    issuer_hint: Option<Vec<DistinguishedName>>,
}

impl MtcServerVerifier {
    /// Accept pre-authenticated, locally pinned `bundle.json` bytes.
    ///
    /// For network-distributed bundles, prefer [`Self::from_signed_bundle`]
    /// so the bundle's ML-DSA-87 trust-distribution signature, monotonic
    /// sequence number, and expiry window are verified before use.
    ///
    /// # Errors
    ///
    /// Returns a bundle error when the document is not a valid MTC trust bundle.
    pub fn from_bundle(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            trust: bundle::parse(bytes)?,
            issuer_hint: None,
        })
    }

    /// Verify and accept a `COSE_Sign1`-signed trust bundle (`bundle.cose`)
    /// signed by an ML-DSA-87 trust-distribution key (`trust_spki_der`),
    /// enforcing `sequence >= min_sequence` and `issued_at <= now <= expires_at`.
    ///
    /// # Errors
    ///
    /// Rejects invalid signatures, non-canonical CBOR, missing metadata,
    /// rollback (`sequence < min_sequence`), expired or not-yet-valid bundles,
    /// and any structural policy failure.
    pub fn from_signed_bundle(
        cose_bytes: &[u8],
        trust_spki_der: &[u8],
        min_sequence: u64,
        now: UnixTime,
    ) -> Result<Self, Error> {
        Ok(Self {
            trust: bundle::parse_signed(cose_bytes, trust_spki_der, min_sequence, now.as_secs())?,
            issuer_hint: None,
        })
    }

    /// Returns a verifier that names its CA in the ClientHello's
    /// `certificate_authorities` extension (RFC 9846 §4.3.4), so a server that
    /// holds both a classical chain and an MTC can tell that this client trusts
    /// the MTC's issuer. The name is the CA certificate's subject, which is also
    /// the issuer of every subscriber certificate, byte for byte.
    ///
    /// Off by default, and only for servers known to hold no landmark-relative
    /// certificate. `PLANTS-09` §8 says relying parties SHOULD NOT name an MTC CA
    /// there: standalone and landmark-relative certificates have the same issuer,
    /// so the server could answer with a landmark-relative certificate this
    /// verifier has no trusted subtree for. The handshake then fails closed; it
    /// is an availability risk, not a wrong acceptance. The draft's own signal is
    /// the `trust_anchors` extension, which rustls does not expose yet; use that
    /// and drop this once it does.
    ///
    /// rustls sends the name to every server reached with the same
    /// `ClientConfig`, in the clear, so an observer can see that this client
    /// trusts this CA. Keep a separate config for the servers that need it.
    /// A verifier built from another bundle starts without the hint: ask for it
    /// again after loading one.
    ///
    /// # Errors
    ///
    /// Fails when the CA name cannot be encoded.
    pub fn with_issuer_hint(&self) -> Result<Self, Error> {
        let name = self.trust.ca_id.distinguished_name()?.to_der()?;
        Ok(Self {
            trust: self.trust.clone(),
            issuer_hint: Some(vec![DistinguishedName::from(name)]),
        })
    }

    /// Monotonic bundle sequence number, if present in the loaded bundle.
    #[must_use]
    pub fn bundle_sequence(&self) -> Option<u64> {
        self.trust.sequence
    }

    /// Currently configured `PLANTS-09` §7.4-verified trusted landmark subtrees.
    #[must_use]
    pub fn trusted_subtrees(&self) -> &[TrustedSubtree] {
        &self.trust.trusted_subtrees
    }

    /// Verifies active landmark subtrees from an `mtc-tlog@v0.2.0` `/landmarks`
    /// document against a quorum-cosigned checkpoint and [`HashReader`]
    /// (`PLANTS-09` §7.4), returning the verified [`TrustedSubtree`]s.
    ///
    /// # Errors
    ///
    /// Fails closed if the checkpoint fails cosigner quorum verification, the
    /// reader cannot supply hashes, or any `verify_subtree_consistency_proof`
    /// fails.
    pub fn verify_landmarks_from_reader(
        &self,
        log_number: u16,
        landmarks: &LandmarkDocument,
        checkpoint_note: &[u8],
        hashes: &impl HashReader,
        now: UnixTime,
    ) -> Result<Vec<TrustedSubtree>, Error> {
        self.trust.verify_landmarks_from_reader(
            log_number,
            landmarks,
            checkpoint_note,
            hashes,
            now.as_secs(),
            CQRP_MAX_ACTIVE_LANDMARKS,
        )
    }

    /// Verifies a single landmark subtree consistency proof against a
    /// quorum-cosigned checkpoint (`PLANTS-09` §7.4).
    ///
    /// # Errors
    ///
    /// Fails closed on checkpoint quorum failure, invalid subtree bounds,
    /// expired landmark, or failed `verify_subtree_consistency_proof`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_subtree_proof(
        &self,
        log_number: u16,
        start: u64,
        end: u64,
        subtree_hash: Hash,
        consistency_proof: &[Hash],
        checkpoint_note: &[u8],
        expires_at: u64,
        now: UnixTime,
    ) -> Result<TrustedSubtree, Error> {
        self.trust.verify_subtree_proof(
            log_number,
            start,
            end,
            subtree_hash,
            consistency_proof,
            checkpoint_note,
            expires_at,
            Some(now.as_secs()),
        )
    }

    /// Returns a verifier configured with the given §7.4-verified
    /// [`TrustedSubtree`]s for this CA.
    ///
    /// # Errors
    ///
    /// Rejects subtrees belonging to another CA, duplicates, or counts above
    /// `2 * CQRP_MAX_ACTIVE_LANDMARKS`.
    pub fn with_trusted_subtrees(&self, subtrees: Vec<TrustedSubtree>) -> Result<Self, Error> {
        let mut trust = self.trust.clone();
        trust.replace_trusted_subtrees(subtrees)?;
        Ok(Self {
            trust,
            issuer_hint: self.issuer_hint.clone(),
        })
    }

    /// Verifies active landmark subtrees via [`Self::verify_landmarks_from_reader`]
    /// and returns a verifier configured with them.
    ///
    /// # Errors
    ///
    /// See [`Self::verify_landmarks_from_reader`] and [`Self::with_trusted_subtrees`].
    pub fn with_verified_landmarks(
        &self,
        log_number: u16,
        landmarks: &LandmarkDocument,
        checkpoint_note: &[u8],
        hashes: &impl HashReader,
        now: UnixTime,
    ) -> Result<Self, Error> {
        let subtrees =
            self.verify_landmarks_from_reader(log_number, landmarks, checkpoint_note, hashes, now)?;
        self.with_trusted_subtrees(subtrees)
    }

    fn check_revocation(&self, serial: u64) -> Result<(), TlsError> {
        if self.trust.revokes(serial) {
            return Err(invalid(CertificateError::Revoked));
        }
        Ok(())
    }

    fn verify_cosignatures(
        &self,
        cert: &SubscriberCertificate,
        hash: &tlog_core::Hash,
    ) -> Result<(), TlsError> {
        let origin = log_origin(&self.trust.ca_id, cert.log_number)?;
        let mut satisfied = vec![false; self.trust.require.len()];
        let mut quorum = 0usize;
        for signature in &cert.proof.signatures {
            let required = position(&self.trust.require, &signature.cosigner_id);
            let in_quorum = contains_id(&self.trust.quorum_of, &signature.cosigner_id);
            if required.is_none() && !in_quorum {
                continue;
            }
            let Some(raw) = self.trust.raw_key(&signature.cosigner_id) else {
                continue;
            };
            let message = cosigned_message(&signature.cosigner_id, &origin, &cert.proof, hash)?;
            if UnparsedPublicKey::new(&ML_DSA_44, raw)
                .verify(&message, &signature.signature)
                .is_err()
            {
                continue;
            }
            if let Some(index) = required {
                satisfied[index] = true;
            }
            if in_quorum {
                quorum = quorum.saturating_add(1);
            }
        }
        if satisfied.iter().any(|hit| !hit) || quorum < self.trust.quorum_min {
            return Err(invalid(CertificateError::BadSignature));
        }
        Ok(())
    }
}

impl ServerCertVerifier for MtcServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if !ocsp_response.is_empty() {
            return Err(invalid(CertificateError::InvalidOcspResponse));
        }
        if !intermediates.is_empty() {
            return Err(invalid(CertificateError::BadEncoding));
        }
        let now_secs = now.as_secs();
        if let Some(issued_at) = self.trust.issued_at
            && now_secs < issued_at
        {
            return Err(invalid(CertificateError::NotValidYet));
        }
        if let Some(expires_at) = self.trust.expires_at
            && now_secs > expires_at
        {
            return Err(invalid(CertificateError::Expired));
        }
        if now_secs < self.trust.ca_not_before {
            return Err(invalid(CertificateError::NotValidYet));
        }
        if now_secs > self.trust.ca_not_after {
            return Err(invalid(CertificateError::Expired));
        }
        let cert = SubscriberCertificate::from_der(end_entity.as_ref())
            .map_err(|_| invalid(CertificateError::BadEncoding))?;
        if cert.log_number == 0 {
            return Err(invalid(CertificateError::BadEncoding));
        }
        if cert.issuer != self.trust.ca_id {
            return Err(invalid(CertificateError::UnknownIssuer));
        }
        let serial = pack_serial(cert.log_number, cert.index)
            .map_err(|_| invalid(CertificateError::BadEncoding))?;
        self.check_revocation(serial)?;
        let leaf = cert
            .log_entry()
            .and_then(|entry| entry.record_hash())
            .map_err(|_| invalid(CertificateError::BadEncoding))?;
        let subtree = evaluate_inclusion(&cert.proof, cert.index, leaf)
            .map_err(|_| invalid(CertificateError::BadSignature))?;
        // PLANTS-09 §7.2 step 11: when `(log_number, start, end)` matches a
        // §7.4-verified trusted subtree for this CA, accept iff the derived
        // hash matches and fail immediately on mismatch without falling back
        // to cosignatures.
        if let Some(trusted_hash) = self.trust.trusted_subtree_hash(
            cert.log_number,
            cert.proof.start,
            cert.proof.end,
            now_secs,
        ) {
            if subtree != trusted_hash {
                return Err(invalid(CertificateError::BadSignature));
            }
        } else {
            // PLANTS-09 §7.2 step 12: verify cosignature quorum.
            self.verify_cosignatures(&cert, &subtree)?;
        }
        check_profile(end_entity.as_ref(), &cert, server_name, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        // Pure ML-DSA over the handshake bytes. Do not hash them first.
        let cert = SubscriberCertificate::from_der(cert.as_ref())
            .map_err(|_| invalid(CertificateError::BadEncoding))?;
        let Some(level) = level_for_scheme(dss.scheme) else {
            return Err(TlsError::PeerIncompatible(
                PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        };
        let spki_level = require_ml_dsa(&cert.spki.algorithm)
            .map_err(|_| invalid(CertificateError::BadEncoding))?;
        if spki_level != level {
            return Err(invalid(CertificateError::BadSignature));
        }
        let Some(raw) = cert.spki.subject_public_key.as_bytes() else {
            return Err(invalid(CertificateError::BadEncoding));
        };
        if UnparsedPublicKey::new(mldsa_algorithm(level), raw)
            .verify(message, dss.signature())
            .is_err()
        {
            return Err(invalid(CertificateError::BadSignature));
        }
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.issuer_hint.as_deref()
    }
}

fn check_profile(
    der_bytes: &[u8],
    cert: &SubscriberCertificate,
    server_name: &ServerName<'_>,
    now: UnixTime,
) -> Result<(), TlsError> {
    check_lifetime(cert, now)?;
    let parsed = x509_cert::Certificate::from_der(der_bytes)
        .map_err(|_| invalid(CertificateError::BadEncoding))?;
    check_basic_constraints(&parsed)?;
    check_dns(&parsed, server_name)?;
    check_key_usage(&parsed)?;
    check_extended_key_usage(&parsed)?;
    Ok(())
}

fn check_basic_constraints(cert: &x509_cert::Certificate) -> Result<(), TlsError> {
    let Some((_critical, bc)) = cert
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .map_err(|_| invalid(CertificateError::BadEncoding))?
    else {
        return Ok(());
    };
    if bc.ca {
        return Err(invalid(CertificateError::InvalidPurpose));
    }
    Ok(())
}

fn check_lifetime(cert: &SubscriberCertificate, now: UnixTime) -> Result<(), TlsError> {
    let now = now.as_secs();
    if now < cert.not_before.to_unix_duration().as_secs() {
        return Err(invalid(CertificateError::NotValidYet));
    }
    if now > cert.not_after.to_unix_duration().as_secs() {
        return Err(invalid(CertificateError::Expired));
    }
    Ok(())
}

fn check_dns(cert: &x509_cert::Certificate, server_name: &ServerName<'_>) -> Result<(), TlsError> {
    let ServerName::DnsName(expected) = server_name else {
        return Err(invalid(CertificateError::NotValidForName));
    };
    let Some((critical, san)) = cert
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .map_err(|_| invalid(CertificateError::BadEncoding))?
    else {
        return Err(invalid(CertificateError::BadEncoding));
    };
    // RFC 5280 §4.2.1.6: SAN MUST be critical when the subject field is empty.
    if cert.tbs_certificate().subject().is_empty() && !critical {
        return Err(invalid(CertificateError::BadEncoding));
    }
    let presented = expected.as_ref();
    let matched = san.0.iter().any(|name| match name {
        GeneralName::DnsName(dns) => dns.as_str().eq_ignore_ascii_case(presented),
        _ => false,
    });
    if matched {
        Ok(())
    } else {
        Err(invalid(CertificateError::NotValidForName))
    }
}

fn check_key_usage(cert: &x509_cert::Certificate) -> Result<(), TlsError> {
    let Some((critical, usage)) = cert
        .tbs_certificate()
        .get_extension::<KeyUsage>()
        .map_err(|_| invalid(CertificateError::BadEncoding))?
    else {
        return Err(invalid(CertificateError::BadEncoding));
    };
    if !critical {
        return Err(invalid(CertificateError::BadEncoding));
    }
    if only_digital_signature(&usage) {
        Ok(())
    } else {
        Err(invalid(CertificateError::InvalidPurpose))
    }
}

fn only_digital_signature(usage: &KeyUsage) -> bool {
    usage.digital_signature()
        && !usage.non_repudiation()
        && !usage.key_encipherment()
        && !usage.data_encipherment()
        && !usage.key_agreement()
        && !usage.key_cert_sign()
        && !usage.crl_sign()
        && !usage.encipher_only()
        && !usage.decipher_only()
}

fn check_extended_key_usage(cert: &x509_cert::Certificate) -> Result<(), TlsError> {
    let Some((_critical, usage)) = cert
        .tbs_certificate()
        .get_extension::<ExtendedKeyUsage>()
        .map_err(|_| invalid(CertificateError::BadEncoding))?
    else {
        return Err(invalid(CertificateError::BadEncoding));
    };
    if usage.0.as_slice() == [ID_KP_SERVER_AUTH] {
        Ok(())
    } else {
        Err(invalid(CertificateError::InvalidPurpose))
    }
}

fn log_origin(ca_id: &TrustAnchorId, log_number: u16) -> Result<String, TlsError> {
    let origin = format!("oid/1.3.6.1.4.1.{}.0.{log_number}", ca_id.dotted());
    if origin.is_empty() || origin.len() > 255 {
        return Err(invalid(CertificateError::BadSignature));
    }
    Ok(origin)
}

fn cosigned_message(
    id: &TrustAnchorId,
    origin: &str,
    proof: &MtcProof,
    hash: &tlog_core::Hash,
) -> Result<Vec<u8>, TlsError> {
    let name = signed_note::KeyName::new(format!("oid/1.3.6.1.4.1.{}", id.dotted()))
        .map_err(|_| invalid(CertificateError::BadSignature))?;
    Ok(tlog_cosignature::subtree_v1::build_cosigned_message(
        &name,
        0,
        origin,
        proof.start,
        proof.end,
        hash,
    ))
}

fn level_for_scheme(scheme: SignatureScheme) -> Option<MlDsaLevel> {
    match scheme {
        SignatureScheme::ML_DSA_44 => Some(MlDsaLevel::L44),
        SignatureScheme::ML_DSA_65 => Some(MlDsaLevel::L65),
        SignatureScheme::ML_DSA_87 => Some(MlDsaLevel::L87),
        _ => None,
    }
}

fn mldsa_algorithm(level: MlDsaLevel) -> &'static dyn VerificationAlgorithm {
    match level {
        MlDsaLevel::L44 => &ML_DSA_44,
        MlDsaLevel::L65 => &ML_DSA_65,
        MlDsaLevel::L87 => &ML_DSA_87,
    }
}

fn position(ids: &[TrustAnchorId], id: &TrustAnchorId) -> Option<usize> {
    ids.iter().position(|candidate| candidate == id)
}

fn contains_id(ids: &[TrustAnchorId], id: &TrustAnchorId) -> bool {
    ids.iter().any(|candidate| candidate == id)
}

fn invalid(error: CertificateError) -> TlsError {
    TlsError::InvalidCertificate(error)
}
