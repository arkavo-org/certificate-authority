//! Authenticated `/landmarks` publication envelope (`COSE_Sign1`, ML-DSA-87).
//!
//! Carries the exact `c2sp.org/mtc-tlog@v0.2.0` `/landmarks` bytes directly as
//! the attached payload (no JSON wrapper), bound to the target log origin via
//! domain-separated external AAD (`arkavo-mtc-landmarks-v1\n` || `log_origin`).
//!
//! Protected headers are strictly `alg = ML-DSA-87 (-50)`, `kid` (log-operator
//! key ID, UTF-8), and `content_type = "text/plain"`. Unprotected headers,
//! detached payloads, and non-canonical CBOR are rejected fail-closed.

use coset::{
    CoseSign1, CoseSign1Builder, HeaderBuilder, RegisteredLabel, RegisteredLabelWithPrivate,
    TaggedCborSerializable, iana,
};

use crate::envelope::EnvelopeError;
use crate::keys::{MlDsaKey, MlDsaLevel, MlDsaPublicKey};

/// Protected `content_type` header for signed `/landmarks` envelopes.
pub const LANDMARKS_COSE_CONTENT_TYPE: &str = "text/plain";

/// Domain-separation prefix for `/landmarks` `COSE_Sign1` external AAD.
///
/// The full external AAD is `LANDMARKS_AAD_PREFIX || log_origin.as_bytes()`,
/// cryptographically separating landmark publications from trust bundles
/// (`arkavo-mtc-trust-bundle-v1`) and RA–CA API request envelopes (empty AAD).
pub const LANDMARKS_AAD_PREFIX: &[u8] = b"arkavo-mtc-landmarks-v1\n";

/// Maximum accepted byte length of a `COSE_Sign1`-wrapped `/landmarks` document.
pub const MAX_LANDMARKS_COSE_BYTES: usize = 256 * 1024;

/// Builds the domain-separated external AAD binding a `/landmarks` signature
/// to `log_origin`.
///
/// # Errors
///
/// Fails if `log_origin` is empty, longer than 255 bytes, or contains ASCII
/// whitespace/control characters.
pub fn landmarks_aad(log_origin: &str) -> Result<Vec<u8>, EnvelopeError> {
    if log_origin.is_empty()
        || log_origin.len() > 255
        || log_origin.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(EnvelopeError::Malformed("log origin"));
    }
    let mut aad = Vec::with_capacity(LANDMARKS_AAD_PREFIX.len() + log_origin.len());
    aad.extend_from_slice(LANDMARKS_AAD_PREFIX);
    aad.extend_from_slice(log_origin.as_bytes());
    Ok(aad)
}

/// Signs exact `mtc-tlog@v0.2.0` `/landmarks` bytes using a caller-supplied
/// ML-DSA-87 signing callback (such as a non-exporting `Signer` handle).
///
/// # Errors
///
/// Fails if `log_origin` or `key_id` is invalid, the signing callback fails,
/// the signature length is not ML-DSA-87, or CBOR encoding fails.
pub fn sign_landmarks_with<E>(
    log_origin: &str,
    key_id: &str,
    mtc_tlog_bytes: &[u8],
    sign_fn: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<Vec<u8>, EnvelopeError> {
    if key_id.is_empty()
        || mtc_tlog_bytes.is_empty()
        || mtc_tlog_bytes.len() > MAX_LANDMARKS_COSE_BYTES
    {
        return Err(EnvelopeError::Malformed("landmarks payload"));
    }
    let aad = landmarks_aad(log_origin)?;
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::ML_DSA_87)
        .key_id(key_id.as_bytes().to_vec())
        .content_type(LANDMARKS_COSE_CONTENT_TYPE.to_owned())
        .build();
    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(mtc_tlog_bytes.to_vec())
        .try_create_signature(&aad, |tbs| {
            let sig = sign_fn(tbs).map_err(|_| EnvelopeError::BadSignature)?;
            if sig.len() != MlDsaLevel::L87.signature_len() {
                return Err(EnvelopeError::BadSignature);
            }
            Ok(sig)
        })?
        .build();
    let encoded = sign1
        .to_tagged_vec()
        .map_err(|_| EnvelopeError::Malformed("cbor"))?;
    if encoded.len() > MAX_LANDMARKS_COSE_BYTES {
        return Err(EnvelopeError::Malformed("landmarks envelope too large"));
    }
    Ok(encoded)
}

/// Signs exact `mtc-tlog@v0.2.0` `/landmarks` bytes with an ML-DSA-87 [`MlDsaKey`].
///
/// # Errors
///
/// Fails if `key` is not ML-DSA-87 or signing/encoding fails.
pub fn sign_landmarks(
    key: &MlDsaKey,
    log_origin: &str,
    mtc_tlog_bytes: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    if key.level() != MlDsaLevel::L87 {
        return Err(EnvelopeError::BadSignature);
    }
    sign_landmarks_with(
        log_origin,
        &key.public_key().key_id(),
        mtc_tlog_bytes,
        |tbs| key.sign(tbs),
    )
}

/// Verifies a tagged ML-DSA-87 `COSE_Sign1` `/landmarks` envelope against
/// `expected_log_origin` and `expected_key`, returning the exact `mtc-tlog`
/// payload bytes.
///
/// Callers MUST subsequently parse and validate the returned bytes with
/// `mtc::LandmarkDocument::parse` (and verify derived subtrees against a
/// quorum-cosigned checkpoint per `PLANTS-09` §7.4 before trusting them).
///
/// # Errors
///
/// Fails closed on oversized inputs, non-ML-DSA-87 keys, unprotected or
/// unexpected headers, wrong `kid` or `content_type`, detached payload,
/// non-canonical CBOR, or signature mismatch.
pub fn verify_landmarks(
    cose_bytes: &[u8],
    expected_log_origin: &str,
    expected_key: &MlDsaPublicKey,
) -> Result<Vec<u8>, EnvelopeError> {
    if cose_bytes.is_empty() || cose_bytes.len() > MAX_LANDMARKS_COSE_BYTES {
        return Err(EnvelopeError::Malformed("landmarks envelope size"));
    }
    if expected_key.level() != MlDsaLevel::L87 {
        return Err(EnvelopeError::BadSignature);
    }
    let aad = landmarks_aad(expected_log_origin)?;
    let sign1 = CoseSign1::from_tagged_slice(cose_bytes)
        .map_err(|_| EnvelopeError::Malformed("not a tagged COSE_Sign1"))?;
    if !sign1.unprotected.is_empty() {
        return Err(EnvelopeError::Malformed("unprotected header not allowed"));
    }
    let header = &sign1.protected.header;
    if !header.crit.is_empty()
        || !header.iv.is_empty()
        || !header.partial_iv.is_empty()
        || !header.counter_signatures.is_empty()
        || !header.rest.is_empty()
    {
        return Err(EnvelopeError::Malformed("unexpected protected header"));
    }
    if header.alg
        != Some(RegisteredLabelWithPrivate::Assigned(
            iana::Algorithm::ML_DSA_87,
        ))
    {
        return Err(EnvelopeError::BadSignature);
    }
    match &header.content_type {
        Some(RegisteredLabel::Text(ct)) if ct == LANDMARKS_COSE_CONTENT_TYPE => {}
        _ => return Err(EnvelopeError::Malformed("content type")),
    }
    let kid = std::str::from_utf8(&header.key_id).map_err(|_| EnvelopeError::Malformed("kid"))?;
    if kid != expected_key.key_id() {
        return Err(EnvelopeError::UnknownKey);
    }
    let payload = sign1
        .payload
        .as_ref()
        .ok_or(EnvelopeError::Malformed("detached payload"))?;
    if payload.is_empty() {
        return Err(EnvelopeError::Malformed("empty payload"));
    }
    let canonical = CoseSign1Builder::new()
        .protected(header.clone())
        .payload(payload.clone())
        .signature(sign1.signature.clone())
        .build()
        .to_tagged_vec()
        .map_err(|_| EnvelopeError::Malformed("cbor"))?;
    if canonical.as_slice() != cose_bytes {
        return Err(EnvelopeError::Malformed("non-canonical cbor"));
    }
    sign1
        .verify_signature(&aad, |sig, tbs| {
            if sig.len() != MlDsaLevel::L87.signature_len() {
                return Err(EnvelopeError::BadSignature);
            }
            expected_key
                .verify(tbs, sig)
                .map_err(|_| EnvelopeError::BadSignature)
        })
        .map_err(|_| EnvelopeError::BadSignature)?;
    Ok(payload.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "oid/1.3.6.1.4.1.32473.1001.0.1";
    const SAMPLE_DOC: &[u8] = b"1\n4 1700604800\n0 0\n";

    #[test]
    fn round_trip_and_domain_separation() -> Result<(), EnvelopeError> {
        let key = MlDsaKey::generate(MlDsaLevel::L87)?;
        let other = MlDsaKey::generate(MlDsaLevel::L87)?;
        let cose = sign_landmarks(&key, ORIGIN, SAMPLE_DOC)?;
        let verified = verify_landmarks(&cose, ORIGIN, key.public_key())?;
        assert_eq!(verified.as_slice(), SAMPLE_DOC);

        // Wrong log origin fails signature verification (AAD mismatch).
        assert!(matches!(
            verify_landmarks(&cose, "oid/1.3.6.1.4.1.32473.1001.0.2", key.public_key()),
            Err(EnvelopeError::BadSignature)
        ));

        // Wrong key fails kid check.
        assert!(matches!(
            verify_landmarks(&cose, ORIGIN, other.public_key()),
            Err(EnvelopeError::UnknownKey)
        ));

        // Tampered payload byte fails signature check.
        let mut tampered = cose.clone();
        if let Some(pos) = tampered
            .windows(SAMPLE_DOC.len())
            .position(|w| w == SAMPLE_DOC)
        {
            tampered[pos] = b'2';
        }
        assert!(matches!(
            verify_landmarks(&tampered, ORIGIN, key.public_key()),
            Err(EnvelopeError::BadSignature)
        ));

        // Untagged COSE is rejected.
        let untagged =
            crate::envelope::reencode_untagged(&cose).ok_or(EnvelopeError::Malformed("test"))?;
        assert!(matches!(
            verify_landmarks(&untagged, ORIGIN, key.public_key()),
            Err(EnvelopeError::Malformed(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_non_l87_keys_and_unprotected_headers() -> Result<(), Box<dyn std::error::Error>> {
        let l44 = MlDsaKey::generate(MlDsaLevel::L44)?;
        assert!(sign_landmarks(&l44, ORIGIN, SAMPLE_DOC).is_err());

        let l87 = MlDsaKey::generate(MlDsaLevel::L87)?;
        let cose = sign_landmarks(&l87, ORIGIN, SAMPLE_DOC)?;
        assert!(verify_landmarks(&cose, ORIGIN, l44.public_key()).is_err());

        let mut parsed = CoseSign1::from_tagged_slice(&cose)
            .map_err(|_| EnvelopeError::Malformed("test parse"))?;
        parsed.unprotected.iv = vec![1, 2, 3];
        let modified = parsed
            .to_tagged_vec()
            .map_err(|_| EnvelopeError::Malformed("test encode"))?;
        assert!(matches!(
            verify_landmarks(&modified, ORIGIN, l87.public_key()),
            Err(EnvelopeError::Malformed(_))
        ));
        Ok(())
    }
}
