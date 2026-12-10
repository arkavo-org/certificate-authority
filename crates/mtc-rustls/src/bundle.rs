//! Version-1 relying-party trust bundle.

use std::collections::HashSet;

use aws_lc_rs::signature::{ML_DSA_44, ML_DSA_87, UnparsedPublicKey};
use base64::Engine;
use coset::{
    CoseSign1, CoseSign1Builder, RegisteredLabel, RegisteredLabelWithPrivate,
    TaggedCborSerializable, iana,
};
use der::{Decode, Encode};
use mtc::{
    CQRP_MAX_ACTIVE_LANDMARKS, CaCertificate, LandmarkDocument, MlDsaLevel, TrustAnchorId,
    landmark_subtrees, ml_dsa_spki, require_ml_dsa,
};
use serde::Deserialize;
use signed_note::{KeyName, Note, SignatureType, compute_key_id};
use tlog_checkpoint::CheckpointText;
use tlog_core::{
    HASH_SIZE, Hash, HashReader, Subtree, subtree_consistency_proof, subtree_hash,
    verify_subtree_consistency_proof,
};
use x509_cert::ext::pkix::SubjectKeyIdentifier;

use crate::Error;

/// Domain-separation external AAD for signed MTC trust bundles (`COSE_Sign1`).
pub const TRUST_BUNDLE_AAD: &[u8] = b"arkavo-mtc-trust-bundle-v1";
const SERIAL_SPACE_END: u128 = 1u128 << 64;
const MAX_BUNDLE_BYTES: usize = 256 * 1024;
const ML_DSA_44_SIG_LEN: usize = 2420;
const ML_DSA_87_SIG_LEN: usize = 4627;
const MAX_FUTURE_CHECKPOINT_SECS: u64 = 60;
const MAX_TRUSTED_SUBTREES: usize = CQRP_MAX_ACTIVE_LANDMARKS * 2;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleFile {
    version: u64,
    #[serde(default)]
    sequence: Option<u64>,
    #[serde(default)]
    issued_at: Option<u64>,
    #[serde(default)]
    expires_at: Option<u64>,
    mtc_cas: Vec<MtcCaJson>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MtcCaJson {
    ca_id: String,
    hash: String,
    ca_certificate_pem: String,
    log_prefix_urls: Vec<String>,
    cosigners: Vec<CosignerJson>,
    policy: PolicyJson,
    revoked_ranges: Vec<[String; 2]>,
    #[serde(default)]
    trusted_landmark_sets: Vec<TrustedLandmarkSetJson>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedLandmarkSetJson {
    log_number: u16,
    checkpoint_note: String,
    subtrees: Vec<TrustedSubtreeProofJson>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedSubtreeProofJson {
    start: u64,
    end: u64,
    hash_b64: String,
    consistency_proof_b64: Vec<String>,
    expires_at: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CosignerJson {
    id: String,
    role: String,
    algorithm: String,
    public_key_spki_b64: String,
    /// Informational. The verifier does not treat it as a policy input.
    #[serde(default)]
    #[allow(dead_code)]
    operator: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyJson {
    require: Vec<String>,
    quorum: QuorumJson,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuorumJson {
    min: u64,
    of: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Ca,
    Mirror,
}

struct ParsedCosigner {
    id: TrustAnchorId,
    role: Role,
    raw: Vec<u8>,
    spki_der: Vec<u8>,
}

#[derive(Clone, Debug)]
pub(crate) struct Cosigner {
    pub(crate) id: TrustAnchorId,
    pub(crate) raw: Vec<u8>,
}

#[derive(Clone, Debug)]
struct Range {
    start: u128,
    end: u128,
}

/// A `PLANTS-09` §7.4-verified landmark subtree proven consistent with a
/// quorum-cosigned checkpoint for a specific CA.
///
/// Fields are private so callers cannot construct a trusted subtree without
/// passing cryptographic checkpoint quorum and `verify_subtree_consistency_proof`
/// checks.
#[derive(Clone, Debug, PartialEq)]
pub struct TrustedSubtree {
    pub(crate) ca_id: TrustAnchorId,
    pub(crate) log_number: u16,
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) hash: Hash,
    pub(crate) expires_at: u64,
}

impl TrustedSubtree {
    /// CA trust anchor ID this subtree belongs to.
    #[must_use]
    pub fn ca_id(&self) -> &TrustAnchorId {
        &self.ca_id
    }

    /// Issuance log number (`>= 1`).
    #[must_use]
    pub const fn log_number(&self) -> u16 {
        self.log_number
    }

    /// Inclusive start index of the subtree.
    #[must_use]
    pub const fn start(&self) -> u64 {
        self.start
    }

    /// Exclusive end index of the subtree.
    #[must_use]
    pub const fn end(&self) -> u64 {
        self.end
    }

    /// Verified SHA-256 subtree hash.
    #[must_use]
    pub const fn hash(&self) -> Hash {
        self.hash
    }

    /// Expiration timestamp of the covering landmark (Unix seconds).
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Trust anchors and revocation policy from one bundle.
#[derive(Clone, Debug)]
pub(crate) struct Trust {
    pub(crate) sequence: Option<u64>,
    pub(crate) issued_at: Option<u64>,
    pub(crate) expires_at: Option<u64>,
    pub(crate) ca_id: TrustAnchorId,
    pub(crate) ca_raw: Vec<u8>,
    pub(crate) ca_not_before: u64,
    pub(crate) ca_not_after: u64,
    pub(crate) mirrors: Vec<Cosigner>,
    pub(crate) require: Vec<TrustAnchorId>,
    pub(crate) quorum_of: Vec<TrustAnchorId>,
    pub(crate) quorum_min: usize,
    revoked: Vec<Range>,
    pub(crate) trusted_subtrees: Vec<TrustedSubtree>,
}

impl Trust {
    /// Raw ML-DSA-44 key for the CA or a listed mirror.
    pub(crate) fn raw_key(&self, id: &TrustAnchorId) -> Option<&[u8]> {
        if id == &self.ca_id {
            return Some(self.ca_raw.as_slice());
        }
        self.mirrors
            .iter()
            .find(|cosigner| &cosigner.id == id)
            .map(|cosigner| cosigner.raw.as_slice())
    }

    /// Half-open union of every revoked range, compared as integers.
    pub(crate) fn revokes(&self, serial: u64) -> bool {
        let serial = u128::from(serial);
        self.revoked
            .iter()
            .any(|range| range.start <= serial && serial < range.end)
    }

    /// Returns the verified subtree hash for `(log_number, start, end)` if
    /// present and still active at `now_secs`.
    pub(crate) fn trusted_subtree_hash(
        &self,
        log_number: u16,
        start: u64,
        end: u64,
        now_secs: u64,
    ) -> Option<Hash> {
        self.trusted_subtrees
            .iter()
            .find(|sub| {
                sub.log_number == log_number
                    && sub.start == start
                    && sub.end == end
                    && now_secs <= sub.expires_at
            })
            .map(|sub| sub.hash)
    }

    /// Verifies a signed-note checkpoint for `log_number` against this bundle's
    /// cosigner policy (`require` + `quorum_min` distinct `quorum_of` keys).
    pub(crate) fn verify_checkpoint_note(
        &self,
        log_number: u16,
        checkpoint_note: &[u8],
        max_timestamp: Option<u64>,
    ) -> Result<(u64, Hash), Error> {
        if log_number == 0 {
            return Err(Error::Bundle("checkpoint log number"));
        }
        let origin = format!("oid/1.3.6.1.4.1.{}.0.{log_number}", self.ca_id.dotted());
        if origin.len() > 255 {
            return Err(Error::Bundle("checkpoint origin"));
        }
        let note =
            Note::from_bytes(checkpoint_note).map_err(|_| Error::Bundle("checkpoint note"))?;
        let text = CheckpointText::from_bytes(note.text())
            .map_err(|_| Error::Bundle("checkpoint text"))?;
        if text.origin() != origin || !text.extension().is_empty() {
            return Err(Error::Bundle("checkpoint origin"));
        }
        let size = text.size();
        let root = *text.hash();
        let mut satisfied = vec![false; self.require.len()];
        let mut seen_quorum: HashSet<Vec<u8>> = HashSet::new();
        for sig in note.signatures() {
            let Some(dotted) = sig.name().as_str().strip_prefix("oid/1.3.6.1.4.1.") else {
                continue;
            };
            let Ok(id) = TrustAnchorId::from_dotted(dotted) else {
                continue;
            };
            let required_pos = self.require.iter().position(|req| req == &id);
            let in_quorum = self.quorum_of.iter().any(|member| member == &id);
            if required_pos.is_none() && !in_quorum {
                continue;
            }
            let Some(raw_key) = self.raw_key(&id) else {
                continue;
            };
            let key_name = KeyName::new(format!("oid/1.3.6.1.4.1.{}", id.dotted()))
                .map_err(|_| Error::Bundle("cosigner key name"))?;
            let expected_id = compute_key_id(&key_name, &[SignatureType::MlDsa44 as u8], raw_key);
            if sig.id() != expected_id {
                continue;
            }
            let blob = sig.signature();
            if blob.len() != 8 + ML_DSA_44_SIG_LEN {
                continue;
            }
            let mut ts_bytes = [0u8; 8];
            ts_bytes.copy_from_slice(&blob[..8]);
            let timestamp = u64::from_be_bytes(ts_bytes);
            if timestamp == 0 {
                continue;
            }
            if let Some(limit) = max_timestamp
                && timestamp > limit
            {
                continue;
            }
            let msg = tlog_cosignature::subtree_v1::build_cosigned_message(
                &key_name, timestamp, &origin, 0, size, &root,
            );
            if UnparsedPublicKey::new(&ML_DSA_44, raw_key)
                .verify(&msg, &blob[8..])
                .is_err()
            {
                continue;
            }
            if let Some(pos) = required_pos {
                satisfied[pos] = true;
            }
            if in_quorum {
                seen_quorum.insert(id.contents().to_vec());
            }
        }
        if satisfied.iter().any(|hit| !hit) || seen_quorum.len() < self.quorum_min {
            return Err(Error::Bundle("checkpoint cosigner quorum"));
        }
        Ok((size, root))
    }

    /// Verifies a single subtree consistency proof against a quorum-cosigned
    /// reference checkpoint (`PLANTS-09` §7.4).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_subtree_proof(
        &self,
        log_number: u16,
        start: u64,
        end: u64,
        hash: Hash,
        proof: &[Hash],
        checkpoint_note: &[u8],
        expires_at: u64,
        now_secs: Option<u64>,
    ) -> Result<TrustedSubtree, Error> {
        let max_ts = now_secs.map(|now| now.saturating_add(MAX_FUTURE_CHECKPOINT_SECS));
        let (size, root) = self.verify_checkpoint_note(log_number, checkpoint_note, max_ts)?;
        self.verify_subtree_against_checkpoint(
            log_number, size, root, start, end, hash, proof, expires_at, now_secs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_subtree_against_checkpoint(
        &self,
        log_number: u16,
        checkpoint_size: u64,
        checkpoint_root: Hash,
        start: u64,
        end: u64,
        hash: Hash,
        proof: &[Hash],
        expires_at: u64,
        now_secs: Option<u64>,
    ) -> Result<TrustedSubtree, Error> {
        if expires_at == 0 || start >= end || end > checkpoint_size {
            return Err(Error::Bundle("trusted subtree bounds"));
        }
        if let Some(now) = now_secs
            && expires_at < now
        {
            return Err(Error::Bundle("expired landmark subtree"));
        }
        let subtree = Subtree::new(start, end).map_err(|_| Error::Bundle("invalid subtree"))?;
        verify_subtree_consistency_proof(proof, checkpoint_size, checkpoint_root, &subtree, hash)
            .map_err(|_| Error::Bundle("subtree consistency proof"))?;
        Ok(TrustedSubtree {
            ca_id: self.ca_id.clone(),
            log_number,
            start,
            end,
            hash,
            expires_at,
        })
    }

    /// Derives and verifies active landmark subtrees from an `mtc-tlog@v0.2.0`
    /// `/landmarks` document, a quorum-cosigned checkpoint, and a tile/log
    /// [`HashReader`] per `PLANTS-09` §7.4.
    ///
    /// Active landmarks exceeding `CQRP_MAX_ACTIVE_LANDMARKS` or with
    /// `tree_size > checkpoint.size()` are discarded newest-first per §7.4.
    /// Any cryptographic proof mismatch fails closed.
    pub(crate) fn verify_landmarks_from_reader(
        &self,
        log_number: u16,
        landmarks: &LandmarkDocument,
        checkpoint_note: &[u8],
        hashes: &impl HashReader,
        now_secs: u64,
        max_active_landmarks: usize,
    ) -> Result<Vec<TrustedSubtree>, Error> {
        if now_secs == 0 {
            return Err(Error::Bundle("landmark verification clock"));
        }
        let (ref_size, ref_root) = self.verify_checkpoint_note(
            log_number,
            checkpoint_note,
            Some(now_secs.saturating_add(MAX_FUTURE_CHECKPOINT_SECS)),
        )?;
        let cap = max_active_landmarks.min(CQRP_MAX_ACTIVE_LANDMARKS);
        let intervals = landmarks.active_intervals(now_secs, cap);
        let mut verified = Vec::with_capacity(intervals.len() * 2);
        let mut seen: HashSet<(u16, u64, u64)> = HashSet::new();
        for (landmark, prev_tree_size) in intervals {
            if landmark.tree_size > ref_size {
                // PLANTS-09 §7.4: discard this landmark and all newer landmarks
                // when the reference checkpoint does not yet cover them.
                break;
            }
            let subtrees = landmark_subtrees(prev_tree_size, landmark.tree_size)?;
            for subtree in subtrees {
                let sub_hash = subtree_hash(&subtree, hashes)
                    .map_err(|_| Error::Bundle("landmark subtree hash"))?;
                let proof = subtree_consistency_proof(ref_size, &subtree, hashes)
                    .map_err(|_| Error::Bundle("landmark consistency proof"))?;
                let trusted = self.verify_subtree_against_checkpoint(
                    log_number,
                    ref_size,
                    ref_root,
                    subtree.lo(),
                    subtree.hi(),
                    sub_hash,
                    &proof,
                    landmark.expiry,
                    Some(now_secs),
                )?;
                if !seen.insert((trusted.log_number, trusted.start, trusted.end)) {
                    return Err(Error::Bundle("duplicate trusted subtree"));
                }
                verified.push(trusted);
            }
        }
        Ok(verified)
    }

    pub(crate) fn replace_trusted_subtrees(
        &mut self,
        subtrees: Vec<TrustedSubtree>,
    ) -> Result<(), Error> {
        if subtrees.len() > MAX_TRUSTED_SUBTREES {
            return Err(Error::Bundle("too many trusted subtrees"));
        }
        let mut seen: HashSet<(u16, u64, u64)> = HashSet::with_capacity(subtrees.len());
        for sub in &subtrees {
            if sub.ca_id != self.ca_id || sub.log_number == 0 || sub.start >= sub.end {
                return Err(Error::Bundle("trusted subtree mismatch"));
            }
            if !seen.insert((sub.log_number, sub.start, sub.end)) {
                return Err(Error::Bundle("duplicate trusted subtree"));
            }
        }
        self.trusted_subtrees = subtrees;
        Ok(())
    }
}

/// Parse `bundle.json` version 1.
///
/// # Errors
///
/// Rejects a bundle that is not the v0 CA trust document, including
/// `quorum.min < 1` and a missing reserved serial range.
pub(crate) fn parse(bytes: &[u8]) -> Result<Trust, Error> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(Error::Bundle("bundle too large"));
    }
    let file: BundleFile = serde_json::from_slice(bytes)?;
    if file.version != 1 {
        return Err(Error::Bundle("version"));
    }
    if file.sequence == Some(0) {
        return Err(Error::Bundle("sequence"));
    }
    if file.issued_at.is_some() != file.expires_at.is_some() {
        return Err(Error::Bundle("bundle validity"));
    }
    if let (Some(issued_at), Some(expires_at)) = (file.issued_at, file.expires_at)
        && (issued_at == 0 || issued_at >= expires_at)
    {
        return Err(Error::Bundle("bundle validity"));
    }
    let [ca] = <[MtcCaJson; 1]>::try_from(file.mtc_cas).map_err(|_| Error::Bundle("mtc cas"))?;
    let mut trust = parse_ca(ca)?;
    trust.sequence = file.sequence;
    trust.issued_at = file.issued_at;
    trust.expires_at = file.expires_at;
    Ok(trust)
}

/// Verify and parse a `COSE_Sign1`-signed trust bundle with ML-DSA-87,
/// enforcing monotonic `sequence >= min_sequence` and freshness
/// `issued_at <= now_secs <= expires_at`.
pub(crate) fn parse_signed(
    cose_bytes: &[u8],
    trust_spki_der: &[u8],
    min_sequence: u64,
    now_secs: u64,
) -> Result<Trust, Error> {
    if cose_bytes.len() > MAX_BUNDLE_BYTES {
        return Err(Error::Bundle("bundle too large"));
    }
    let raw_key = mldsa_raw(trust_spki_der, MlDsaLevel::L87)?;
    let sign1 =
        CoseSign1::from_tagged_slice(cose_bytes).map_err(|_| Error::Bundle("cose envelope"))?;
    if !sign1.unprotected.is_empty() {
        return Err(Error::Bundle("cose unprotected header"));
    }
    let header = &sign1.protected.header;
    if !header.crit.is_empty()
        || !header.iv.is_empty()
        || !header.partial_iv.is_empty()
        || !header.counter_signatures.is_empty()
        || !header.rest.is_empty()
    {
        return Err(Error::Bundle("cose protected header"));
    }
    if header.alg
        != Some(RegisteredLabelWithPrivate::Assigned(
            iana::Algorithm::ML_DSA_87,
        ))
    {
        return Err(Error::Bundle("cose algorithm"));
    }
    match &header.content_type {
        Some(RegisteredLabel::Text(ct)) if ct == "application/json" => {}
        _ => return Err(Error::Bundle("cose content type")),
    }
    let payload = sign1
        .payload
        .as_ref()
        .ok_or(Error::Bundle("cose detached payload"))?;
    let canonical = CoseSign1Builder::new()
        .protected(header.clone())
        .payload(payload.clone())
        .signature(sign1.signature.clone())
        .build()
        .to_tagged_vec()
        .map_err(|_| Error::Bundle("cose cbor"))?;
    if canonical.as_slice() != cose_bytes {
        return Err(Error::Bundle("cose non-canonical cbor"));
    }
    sign1
        .verify_signature(TRUST_BUNDLE_AAD, |sig, tbs| {
            if sig.len() != ML_DSA_87_SIG_LEN {
                return Err(Error::Bundle("cose signature"));
            }
            UnparsedPublicKey::new(&ML_DSA_87, &raw_key)
                .verify(tbs, sig)
                .map_err(|_| Error::Bundle("cose signature"))
        })
        .map_err(|_| Error::Bundle("cose signature"))?;
    let trust = parse(payload)?;
    let sequence = trust.sequence.ok_or(Error::Bundle("missing sequence"))?;
    let issued_at = trust.issued_at.ok_or(Error::Bundle("missing issued_at"))?;
    let expires_at = trust
        .expires_at
        .ok_or(Error::Bundle("missing expires_at"))?;
    if sequence < min_sequence {
        return Err(Error::Bundle("bundle rollback"));
    }
    if now_secs < issued_at || now_secs > expires_at {
        return Err(Error::Bundle("bundle expired or not yet valid"));
    }
    Ok(trust)
}

fn parse_ca(ca: MtcCaJson) -> Result<Trust, Error> {
    if ca.hash != "sha256" {
        return Err(Error::Bundle("ca hash"));
    }
    let ca_id = anchor(&ca.ca_id)?;
    require_nonempty(&ca.log_prefix_urls, "log prefix urls")?;
    let cosigners = parse_cosigners(&ca.cosigners)?;
    let (require, quorum_of, quorum_min) = parse_policy(&ca.policy, &ca_id, &cosigners)?;
    let revoked = parse_ranges(&ca.revoked_ranges)?;
    let certificate_der = one_certificate(&ca.ca_certificate_pem)?;
    let anchor_cert = CaCertificate::from_der(&certificate_der)?;
    if anchor_cert.id != ca_id {
        return Err(Error::Bundle("ca id"));
    }
    check_x509(&certificate_der, &anchor_cert)?;
    require_reserved(
        &revoked,
        u128::from(anchor_cert.min_serial),
        u128::from(anchor_cert.max_serial),
    )?;
    if anchor_cert.prefix_urls != ca.log_prefix_urls {
        return Err(Error::Bundle("log prefix urls"));
    }
    let certificate_spki = anchor_cert.spki.to_der()?;
    let ca_key = ca_cosigner(&cosigners, &ca_id)?;
    if ca_key.spki_der != certificate_spki {
        return Err(Error::Bundle("ca spki"));
    }
    let ca_raw = ca_key.raw.clone();
    let ca_not_before = anchor_cert.not_before.to_unix_duration().as_secs();
    let ca_not_after = anchor_cert.not_after.to_unix_duration().as_secs();
    let mirrors = cosigners
        .into_iter()
        .filter(|cosigner| cosigner.role == Role::Mirror)
        .map(|cosigner| Cosigner {
            id: cosigner.id,
            raw: cosigner.raw,
        })
        .collect();
    let mut trust = Trust {
        sequence: None,
        issued_at: None,
        expires_at: None,
        ca_id,
        ca_raw,
        ca_not_before,
        ca_not_after,
        mirrors,
        require,
        quorum_of,
        quorum_min,
        revoked,
        trusted_subtrees: Vec::new(),
    };
    if !ca.trusted_landmark_sets.is_empty() {
        let verified = verify_bundle_landmark_sets(&trust, &ca.trusted_landmark_sets)?;
        trust.replace_trusted_subtrees(verified)?;
    }
    Ok(trust)
}

fn verify_bundle_landmark_sets(
    trust: &Trust,
    sets: &[TrustedLandmarkSetJson],
) -> Result<Vec<TrustedSubtree>, Error> {
    let mut all = Vec::new();
    for set in sets {
        if set.subtrees.is_empty() {
            return Err(Error::Bundle("empty trusted landmark set"));
        }
        let (size, root) =
            trust.verify_checkpoint_note(set.log_number, set.checkpoint_note.as_bytes(), None)?;
        for entry in &set.subtrees {
            let hash = decode_hash_b64(&entry.hash_b64)?;
            let mut proof = Vec::with_capacity(entry.consistency_proof_b64.len());
            for item in &entry.consistency_proof_b64 {
                proof.push(decode_hash_b64(item)?);
            }
            let verified = trust.verify_subtree_against_checkpoint(
                set.log_number,
                size,
                root,
                entry.start,
                entry.end,
                hash,
                &proof,
                entry.expires_at,
                None,
            )?;
            all.push(verified);
            if all.len() > MAX_TRUSTED_SUBTREES {
                return Err(Error::Bundle("too many trusted subtrees"));
            }
        }
    }
    Ok(all)
}

fn decode_hash_b64(encoded: &str) -> Result<Hash, Error> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| Error::Bundle("subtree hash base64"))?;
    let bytes =
        <[u8; HASH_SIZE]>::try_from(raw).map_err(|_| Error::Bundle("subtree hash length"))?;
    Ok(Hash(bytes))
}

fn parse_cosigners(cosigners: &[CosignerJson]) -> Result<Vec<ParsedCosigner>, Error> {
    let mut parsed: Vec<ParsedCosigner> = Vec::with_capacity(cosigners.len());
    for cosigner in cosigners {
        if cosigner.algorithm != "ML-DSA-44" {
            return Err(Error::Bundle("cosigner algorithm"));
        }
        let id = anchor(&cosigner.id)?;
        if parsed.iter().any(|existing| existing.id == id) {
            return Err(Error::Bundle("duplicate cosigner"));
        }
        let spki_der = base64::engine::general_purpose::STANDARD
            .decode(&cosigner.public_key_spki_b64)
            .map_err(|_| Error::Bundle("cosigner spki"))?;
        let raw = mldsa44_raw(&spki_der)?;
        if parsed.iter().any(|existing| existing.raw == raw) {
            return Err(Error::Bundle("duplicate cosigner key"));
        }
        parsed.push(ParsedCosigner {
            id,
            role: role(&cosigner.role)?,
            raw,
            spki_der,
        });
    }
    let ca_count = parsed
        .iter()
        .filter(|cosigner| cosigner.role == Role::Ca)
        .count();
    if ca_count != 1 {
        return Err(Error::Bundle("ca cosigner"));
    }
    Ok(parsed)
}

fn parse_policy(
    policy: &PolicyJson,
    ca_id: &TrustAnchorId,
    cosigners: &[ParsedCosigner],
) -> Result<(Vec<TrustAnchorId>, Vec<TrustAnchorId>, usize), Error> {
    let quorum_min = usize::try_from(policy.quorum.min).map_err(|_| Error::Bundle("quorum min"))?;
    if quorum_min < 1 || quorum_min > policy.quorum.of.len() {
        return Err(Error::Bundle("quorum min"));
    }
    let require = unique_anchors(&policy.require)?;
    if !require.iter().any(|id| id == ca_id) {
        return Err(Error::Bundle("require"));
    }
    if require.iter().any(|id| !known(cosigners, id)) {
        return Err(Error::Bundle("require"));
    }
    let quorum_of = unique_anchors(&policy.quorum.of)?;
    if quorum_of.iter().any(|id| !is_mirror(cosigners, id)) {
        return Err(Error::Bundle("quorum"));
    }
    Ok((require, quorum_of, quorum_min))
}

fn check_x509(der_bytes: &[u8], ca: &CaCertificate) -> Result<(), Error> {
    let viewed = x509_cert::Certificate::from_der(der_bytes)?;
    let tbs = viewed.tbs_certificate();
    if tbs.subject().to_der()? != ca.id.distinguished_name()?.to_der()? {
        return Err(Error::Bundle("subject"));
    }
    if tbs.subject_public_key_info().to_der()? != ca.spki.to_der()? {
        return Err(Error::Bundle("ca spki"));
    }
    if let Some((critical, ski)) = tbs.get_extension::<SubjectKeyIdentifier>()?
        && (critical || ski.0.as_bytes() != ca.id.contents())
    {
        return Err(Error::Bundle("subject key identifier"));
    }
    Ok(())
}

fn require_reserved(ranges: &[Range], min_serial: u128, max_serial: u128) -> Result<(), Error> {
    let upper = max_serial
        .checked_add(1)
        .ok_or(Error::Bundle("max serial"))?;
    require_exact(ranges, 0, min_serial)?;
    if upper < SERIAL_SPACE_END {
        require_exact(ranges, upper, SERIAL_SPACE_END)?;
    }
    Ok(())
}

fn require_exact(ranges: &[Range], start: u128, end: u128) -> Result<(), Error> {
    if start >= end
        || !ranges
            .iter()
            .any(|range| range.start == start && range.end == end)
    {
        return Err(Error::Bundle("revoked ranges"));
    }
    Ok(())
}

fn parse_ranges(ranges: &[[String; 2]]) -> Result<Vec<Range>, Error> {
    ranges.iter().map(parse_range).collect()
}

fn parse_range(pair: &[String; 2]) -> Result<Range, Error> {
    let start = parse_bound(&pair[0])?;
    let end = parse_bound(&pair[1])?;
    if start >= end || end > SERIAL_SPACE_END {
        return Err(Error::Bundle("revoked ranges"));
    }
    Ok(Range { start, end })
}

/// Decimal integer with no leading zero, wide enough for `2^64`.
fn parse_bound(text: &str) -> Result<u128, Error> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Bundle("revoked range endpoint"));
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(Error::Bundle("revoked range endpoint"));
    }
    text.parse()
        .map_err(|_| Error::Bundle("revoked range endpoint"))
}

fn one_certificate(pem: &str) -> Result<Vec<u8>, Error> {
    if pem.matches("-----BEGIN CERTIFICATE-----").count() != 1 {
        return Err(Error::Bundle("ca certificate pem"));
    }
    let (label, document) = der::Document::from_pem(pem)?;
    if label != "CERTIFICATE" {
        return Err(Error::Bundle("ca certificate pem"));
    }
    Ok(document.into_vec())
}

fn mldsa44_raw(spki_der: &[u8]) -> Result<Vec<u8>, Error> {
    mldsa_raw(spki_der, MlDsaLevel::L44)
}

fn mldsa_raw(spki_der: &[u8], expected: MlDsaLevel) -> Result<Vec<u8>, Error> {
    let spki = x509_cert::SubjectPublicKeyInfo::from_der(spki_der)?;
    if require_ml_dsa(&spki.algorithm)? != expected {
        return Err(Error::Bundle("cosigner algorithm"));
    }
    let Some(raw) = spki.subject_public_key.as_bytes() else {
        return Err(Error::Bundle("cosigner spki"));
    };
    if ml_dsa_spki(expected, raw)?.to_der()? != spki_der {
        return Err(Error::Bundle("cosigner spki"));
    }
    Ok(raw.to_vec())
}

fn anchor(text: &str) -> Result<TrustAnchorId, Error> {
    let id = TrustAnchorId::from_dotted(text)?;
    if id.dotted() != text {
        return Err(Error::Bundle("trust anchor id"));
    }
    Ok(id)
}

fn role(text: &str) -> Result<Role, Error> {
    match text {
        "ca" => Ok(Role::Ca),
        "mirror" => Ok(Role::Mirror),
        _ => Err(Error::Bundle("cosigner role")),
    }
}

fn unique_anchors(ids: &[String]) -> Result<Vec<TrustAnchorId>, Error> {
    let mut parsed: Vec<TrustAnchorId> = Vec::with_capacity(ids.len());
    for id in ids {
        let id = anchor(id)?;
        if parsed.iter().any(|existing| existing == &id) {
            return Err(Error::Bundle("duplicate id"));
        }
        parsed.push(id);
    }
    Ok(parsed)
}

fn known(cosigners: &[ParsedCosigner], id: &TrustAnchorId) -> bool {
    cosigners.iter().any(|cosigner| &cosigner.id == id)
}

fn is_mirror(cosigners: &[ParsedCosigner], id: &TrustAnchorId) -> bool {
    cosigners
        .iter()
        .any(|cosigner| &cosigner.id == id && cosigner.role == Role::Mirror)
}

fn ca_cosigner<'a>(
    cosigners: &'a [ParsedCosigner],
    ca_id: &TrustAnchorId,
) -> Result<&'a ParsedCosigner, Error> {
    cosigners
        .iter()
        .find(|cosigner| cosigner.role == Role::Ca && &cosigner.id == ca_id)
        .ok_or(Error::Bundle("ca cosigner"))
}

fn require_nonempty(values: &[String], message: &'static str) -> Result<(), Error> {
    if values.is_empty() || values.iter().any(String::is_empty) {
        return Err(Error::Bundle(message));
    }
    Ok(())
}
