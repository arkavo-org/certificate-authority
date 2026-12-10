//! Version-1 relying-party trust bundle.

use aws_lc_rs::signature::{ML_DSA_87, UnparsedPublicKey};
use base64::Engine;
use coset::{
    CoseSign1, CoseSign1Builder, RegisteredLabel, RegisteredLabelWithPrivate,
    TaggedCborSerializable, iana,
};
use der::{Decode, Encode};
use mtc::{CaCertificate, MlDsaLevel, TrustAnchorId, ml_dsa_spki, require_ml_dsa};
use serde::Deserialize;
use x509_cert::ext::pkix::SubjectKeyIdentifier;

use crate::Error;

/// Domain-separation external AAD for signed MTC trust bundles (`COSE_Sign1`).
pub const TRUST_BUNDLE_AAD: &[u8] = b"arkavo-mtc-trust-bundle-v1";
const SERIAL_SPACE_END: u128 = 1u128 << 64;
const MAX_BUNDLE_BYTES: usize = 256 * 1024;
const ML_DSA_87_SIG_LEN: usize = 4627;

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
    if header.alg != Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ML_DSA_87)) {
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
    Ok(Trust {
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
    })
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
