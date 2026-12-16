//! COSE_Sign1 request envelope for the CA restricted API.
//!
//! A request is a tagged COSE_Sign1 (RFC 9052 §4.2) with protected headers
//! `alg` (ML-DSA, RFC 9964), `kid` (the client key ID, UTF-8) and content type
//! `application/json`, and an attached JSON [`Claims`] payload. The signature
//! uses an empty external AAD.
//!
//! [`verify_request`] fails closed: an unknown `kid`, an `alg` that doesn't
//! match the registered key, unprotected `alg`/`kid`, a detached payload, a
//! wrong audience or operation, a stale, future or over-long validity window,
//! or a replayed `jti` all reject the request.

use crate::keys::{KeyError, MlDsaKey, MlDsaLevel, MlDsaPublicKey};
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use coset::{
    CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder, RegisteredLabelWithPrivate,
    TaggedCborSerializable, iana,
};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::Mutex;

/// Maximum accepted length in bytes of the base64url `jti` claim.
const MAX_JTI_LEN: usize = 128;
/// Maximum accepted length in bytes of the `iss` claim.
const MAX_ISS_LEN: usize = 128;
/// Default maximum number of tracked nonces in [`ReplayGuard`] across all clients.
const DEFAULT_MAX_ENTRIES: usize = 100_000;
/// Default maximum number of tracked nonces per client `kid` so one noisy or
/// compromised RA cannot exhaust the replay guard for other registered RAs.
const DEFAULT_MAX_ENTRIES_PER_KID: usize = 25_000;
/// Default grace retention past `exp` (seconds) to close 1-second boundary races
/// and small backward clock adjustments.
const DEFAULT_GRACE_SECS: u64 = 60;

/// JSON content type carried in the protected header.
pub const PAYLOAD_CONTENT_TYPE: &str = "application/json";

/// Errors from building or verifying an envelope. The variants are deliberately
/// coarse so error responses don't help an attacker.
#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    /// The COSE structure is malformed or uses unsupported headers.
    #[error("malformed request envelope: {0}")]
    Malformed(&'static str),
    /// The key ID is not registered.
    #[error("unknown client key")]
    UnknownKey,
    /// The signature is invalid or the algorithm doesn't match the key.
    #[error("invalid signature")]
    BadSignature,
    /// Audience, operation or validity window checks failed.
    #[error("request rejected: {0}")]
    Rejected(&'static str),
    /// The `jti` was already used.
    #[error("replayed request")]
    Replay,
    /// The request is new, but the replay guard can't remember it now. The same
    /// request may be sent again later.
    #[error("replay guard is full")]
    ReplayCapacity,
    /// Signing failed.
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// Restricted API operation, bound into the signed claims so a signature for
/// one route can't be replayed on another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operation {
    /// `POST /v1/issue`.
    #[serde(rename = "issue")]
    Issue,
    /// `POST /v1/issue/status`.
    #[serde(rename = "issue-status")]
    IssueStatus,
}

/// Signed claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    /// Client identifier (informational; authorization uses the key).
    pub iss: String,
    /// CA name, e.g. `oid/1.3.6.1.4.1.32473.1001`.
    pub aud: String,
    /// Issued at, Unix seconds.
    pub iat: u64,
    /// Expiry, Unix seconds.
    pub exp: u64,
    /// Unique request nonce, ≥ 128 bits, base64url.
    pub jti: String,
    /// Operation.
    pub op: Operation,
    /// Operation-specific body.
    pub body: serde_json::Value,
}

/// Verifier settings.
#[derive(Clone, Debug)]
pub struct VerifierPolicy {
    /// Expected `aud`.
    pub audience: String,
    /// Allowed clock skew for `iat`, seconds.
    pub max_skew: u64,
    /// Maximum `exp - iat`, seconds.
    pub max_lifetime: u64,
    /// ML-DSA levels accepted for client keys.
    pub allowed_levels: Vec<MlDsaLevel>,
}

impl VerifierPolicy {
    /// Defaults from the contract: 60 s skew, 120 s lifetime, ML-DSA-87 only.
    #[must_use]
    pub fn new(audience: impl Into<String>) -> Self {
        Self {
            audience: audience.into(),
            max_skew: 60,
            max_lifetime: 120,
            allowed_levels: vec![MlDsaLevel::L87],
        }
    }
}

#[derive(Debug, Default)]
struct ReplayState {
    seen: HashMap<(String, String), u64>,
    per_kid: HashMap<String, usize>,
    expiry: BinaryHeap<Reverse<(u64, (String, String))>>,
    max_now: u64,
}

/// Remembers `jti` values past their `exp` to reject replays, enforcing both
/// per-`kid` and global capacity limits so one client cannot starve others.
#[derive(Debug)]
pub struct ReplayGuard {
    state: Mutex<ReplayState>,
    max_entries: usize,
    max_entries_per_kid: usize,
    grace_secs: u64,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::with_per_kid_limit(
            DEFAULT_MAX_ENTRIES,
            DEFAULT_MAX_ENTRIES_PER_KID,
            DEFAULT_GRACE_SECS,
        )
    }
}

impl ReplayGuard {
    /// Creates a guard with explicit total capacity and post-`exp` grace retention.
    #[must_use]
    pub fn with_limits(max_entries: usize, grace_secs: u64) -> Self {
        Self::with_per_kid_limit(max_entries, max_entries, grace_secs)
    }

    /// Creates a guard with explicit total capacity, per-`kid` capacity, and post-`exp` grace.
    #[must_use]
    pub fn with_per_kid_limit(
        max_entries: usize,
        max_entries_per_kid: usize,
        grace_secs: u64,
    ) -> Self {
        Self {
            state: Mutex::new(ReplayState::default()),
            max_entries,
            max_entries_per_kid: max_entries_per_kid.min(max_entries),
            grace_secs,
        }
    }

    /// Grace retention window past `exp` in seconds.
    #[must_use]
    pub const fn grace_secs(&self) -> u64 {
        self.grace_secs
    }

    /// Seeds an already-persisted `(kid, jti, retain_until)` entry during startup
    /// recovery without extending `retain_until` a second time.
    ///
    /// Expired entries (`retain_until < now`) are ignored and return `true`.
    /// Returns `false` if the guard is full or poisoned (fail closed).
    pub fn seed(&self, kid: &str, jti: &str, retain_until: u64, now: u64) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        state.max_now = state.max_now.max(now);
        if retain_until < state.max_now {
            return true;
        }
        let key = (kid.to_string(), jti.to_string());
        if state.seen.contains_key(&key) {
            return true;
        }
        let kid_count = state.per_kid.get(kid).copied().unwrap_or(0);
        if kid_count >= self.max_entries_per_kid || state.seen.len() >= self.max_entries {
            return false;
        }
        state.seen.insert(key.clone(), retain_until);
        *state.per_kid.entry(kid.to_string()).or_insert(0) += 1;
        state.expiry.push(Reverse((retain_until, key)));
        true
    }

    /// Records `(kid, jti)`; returns `false` if it was already present or the
    /// guard is full/poisoned (fail closed).
    pub fn check_and_insert(&self, kid: &str, jti: &str, exp: u64, now: u64) -> bool {
        self.try_insert(kid, jti, exp, now).is_ok()
    }

    /// Records `(kid, jti)` and says why it could not.
    ///
    /// # Errors
    /// Returns [`EnvelopeError::Replay`] if the pair was already present, and
    /// [`EnvelopeError::ReplayCapacity`] if the guard is full or poisoned.
    pub fn try_insert(
        &self,
        kid: &str,
        jti: &str,
        exp: u64,
        now: u64,
    ) -> Result<(), EnvelopeError> {
        let Ok(mut state) = self.state.lock() else {
            return Err(EnvelopeError::ReplayCapacity); // poisoned: fail closed
        };
        state.max_now = state.max_now.max(now);
        let cutoff = state.max_now;
        while let Some(Reverse((retain_until, _))) = state.expiry.peek() {
            if *retain_until >= cutoff {
                break;
            }
            if let Some(Reverse((until, expired_key))) = state.expiry.pop()
                && state.seen.get(&expired_key).copied() == Some(until)
            {
                state.seen.remove(&expired_key);
                if let Some(count) = state.per_kid.get_mut(&expired_key.0) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        state.per_kid.remove(&expired_key.0);
                    }
                }
            }
        }
        let key = (kid.to_string(), jti.to_string());
        if state.seen.contains_key(&key) {
            return Err(EnvelopeError::Replay);
        }
        let kid_count = state.per_kid.get(kid).copied().unwrap_or(0);
        if kid_count >= self.max_entries_per_kid || state.seen.len() >= self.max_entries {
            return Err(EnvelopeError::ReplayCapacity);
        }
        let retain_until = exp.saturating_add(self.grace_secs);
        state.seen.insert(key.clone(), retain_until);
        *state.per_kid.entry(kid.to_string()).or_insert(0) += 1;
        state.expiry.push(Reverse((retain_until, key)));
        Ok(())
    }
}

/// A verified request.
#[derive(Clone, Debug)]
pub struct VerifiedRequest {
    /// The client key ID that signed it.
    pub kid: String,
    /// The verified claims.
    pub claims: Claims,
    /// SHA-256 of the exact request bytes, for audit records.
    pub request_sha256: [u8; 32],
}

impl VerifiedRequest {
    /// Deserializes the body.
    ///
    /// # Errors
    /// Fails if the body doesn't match `T`.
    pub fn body<T: for<'de> Deserialize<'de>>(&self) -> Result<T, EnvelopeError> {
        serde_json::from_value(self.claims.body.clone())
            .map_err(|_| EnvelopeError::Malformed("request body"))
    }
}

/// Builds and signs a request envelope using `key.public_key().key_id()` as the COSE `kid`.
/// `exp = now + 60`.
///
/// # Errors
/// Fails if serialization, randomness or signing fails.
pub fn sign_request<T: Serialize>(
    key: &MlDsaKey,
    iss: &str,
    aud: &str,
    op: Operation,
    body: &T,
    now: u64,
) -> Result<Vec<u8>, EnvelopeError> {
    let kid = key.public_key().key_id();
    sign_request_with_kid(key, &kid, iss, aud, op, body, now)
}

/// Builds and signs a request envelope with an explicit COSE protected `kid`.
/// `exp = now + 60`.
///
/// # Errors
/// Fails if `kid` is empty, or serialization, randomness, or signing fails.
pub fn sign_request_with_kid<T: Serialize>(
    key: &MlDsaKey,
    kid: &str,
    iss: &str,
    aud: &str,
    op: Operation,
    body: &T,
    now: u64,
) -> Result<Vec<u8>, EnvelopeError> {
    if kid.is_empty() {
        return Err(EnvelopeError::Malformed("kid"));
    }
    let mut nonce = [0u8; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| EnvelopeError::Malformed("rng"))?;
    let claims = Claims {
        iss: iss.to_string(),
        aud: aud.to_string(),
        iat: now,
        exp: now
            .checked_add(60)
            .ok_or(EnvelopeError::Malformed("timestamp overflow"))?,
        jti: URL_SAFE_NO_PAD.encode(nonce),
        op,
        body: serde_json::to_value(body).map_err(|_| EnvelopeError::Malformed("body"))?,
    };
    let payload = serde_json::to_vec(&claims).map_err(|_| EnvelopeError::Malformed("claims"))?;
    let protected = HeaderBuilder::new()
        .algorithm_label(cose_alg(key.level()))
        .key_id(kid.as_bytes().to_vec())
        .content_type(PAYLOAD_CONTENT_TYPE.to_string())
        .build();
    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(payload)
        .try_create_signature(b"", |tbs| key.sign(tbs))?
        .build();
    sign1
        .to_tagged_vec()
        .map_err(|_| EnvelopeError::Malformed("cbor"))
}

/// Verifies a request envelope.
///
/// `lookup` maps a key ID to the registered public key.
///
/// # Errors
/// See the module documentation.
pub fn verify_request(
    bytes: &[u8],
    lookup: impl Fn(&str) -> Option<MlDsaPublicKey>,
    policy: &VerifierPolicy,
    guard: &ReplayGuard,
    expected: Operation,
    now: u64,
) -> Result<VerifiedRequest, EnvelopeError> {
    let sign1 = CoseSign1::from_tagged_slice(bytes)
        .map_err(|_| EnvelopeError::Malformed("not a tagged COSE_Sign1"))?;
    // Only protected headers may carry parameters; unprotected headers are
    // forbidden so outer request bytes and `request_sha256` are non-malleable
    // and RFC 9052 §3.1 `crit` placement is strictly enforced.
    if !sign1.unprotected.is_empty() {
        return Err(EnvelopeError::Malformed("unprotected header not allowed"));
    }
    let header = &sign1.protected.header;
    if !header.crit.is_empty() {
        return Err(EnvelopeError::Malformed("critical headers not supported"));
    }
    if !header.iv.is_empty()
        || !header.partial_iv.is_empty()
        || !header.counter_signatures.is_empty()
        || !header.rest.is_empty()
    {
        return Err(EnvelopeError::Malformed("unexpected protected header"));
    }
    match &header.content_type {
        Some(coset::RegisteredLabel::Text(t)) if t == PAYLOAD_CONTENT_TYPE => {}
        _ => return Err(EnvelopeError::Malformed("content type")),
    }
    let kid = std::str::from_utf8(&header.key_id)
        .map_err(|_| EnvelopeError::Malformed("kid"))?
        .to_string();
    let key = lookup(&kid).ok_or(EnvelopeError::UnknownKey)?;
    if !policy.allowed_levels.contains(&key.level()) {
        return Err(EnvelopeError::BadSignature);
    }
    if header.alg != Some(cose_alg(key.level())) {
        return Err(EnvelopeError::BadSignature);
    }
    let payload = sign1
        .payload
        .as_ref()
        .ok_or(EnvelopeError::Malformed("detached payload"))?;
    // Enforce canonical deterministic CBOR encoding so `request_sha256` and
    // outer wire bytes are strictly non-malleable.
    let canonical = CoseSign1Builder::new()
        .protected(header.clone())
        .payload(payload.clone())
        .signature(sign1.signature.clone())
        .build()
        .to_tagged_vec()
        .map_err(|_| EnvelopeError::Malformed("cbor"))?;
    if canonical.as_slice() != bytes {
        return Err(EnvelopeError::Malformed("non-canonical cbor"));
    }
    sign1
        .verify_signature(b"", |sig, tbs| key.verify(tbs, sig))
        .map_err(|_| EnvelopeError::BadSignature)?;

    let claims: Claims =
        serde_json::from_slice(payload).map_err(|_| EnvelopeError::Malformed("claims"))?;
    if claims.iss.is_empty() || claims.iss.len() > MAX_ISS_LEN {
        return Err(EnvelopeError::Rejected("issuer"));
    }
    if claims.aud != policy.audience {
        return Err(EnvelopeError::Rejected("audience"));
    }
    if claims.op != expected {
        return Err(EnvelopeError::Rejected("operation"));
    }
    let max_age = policy.max_skew.saturating_add(policy.max_lifetime);
    if claims.iat > now.saturating_add(policy.max_skew) || now > claims.iat.saturating_add(max_age)
    {
        return Err(EnvelopeError::Rejected("issued-at outside window"));
    }
    if claims.exp < claims.iat || claims.exp - claims.iat > policy.max_lifetime || claims.exp < now
    {
        return Err(EnvelopeError::Rejected("expiry"));
    }
    if claims.jti.len() > MAX_JTI_LEN
        || URL_SAFE_NO_PAD
            .decode(&claims.jti)
            .map(|n| n.len() < 16)
            .unwrap_or(true)
    {
        return Err(EnvelopeError::Rejected("jti"));
    }
    guard.try_insert(&kid, &claims.jti, claims.exp, now)?;
    let d = digest::digest(&digest::SHA256, bytes);
    let mut request_sha256 = [0u8; 32];
    request_sha256.copy_from_slice(d.as_ref());
    Ok(VerifiedRequest {
        kid,
        claims,
        request_sha256,
    })
}

fn cose_alg(level: MlDsaLevel) -> RegisteredLabelWithPrivate<iana::Algorithm> {
    RegisteredLabelWithPrivate::Assigned(match level {
        MlDsaLevel::L44 => iana::Algorithm::ML_DSA_44,
        MlDsaLevel::L65 => iana::Algorithm::ML_DSA_65,
        MlDsaLevel::L87 => iana::Algorithm::ML_DSA_87,
    })
}

/// Re-encodes a COSE_Sign1 for tests that tamper with structures.
#[doc(hidden)]
pub fn reencode_untagged(bytes: &[u8]) -> Option<Vec<u8>> {
    CoseSign1::from_tagged_slice(bytes).ok()?.to_vec().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::StatusRequest;

    const AUD: &str = "oid/1.3.6.1.4.1.32473.1001";

    fn setup() -> Result<(MlDsaKey, VerifierPolicy, ReplayGuard), KeyError> {
        Ok((
            MlDsaKey::generate(MlDsaLevel::L87)?,
            VerifierPolicy::new(AUD),
            ReplayGuard::default(),
        ))
    }

    #[test]
    fn round_trip_and_replay() -> Result<(), EnvelopeError> {
        let (key, policy, guard) = setup()?;
        let pk = key.public_key().clone();
        let kid = pk.key_id();
        let body = StatusRequest {
            issuance_id: "x".into(),
        };
        let req = sign_request(&key, "ra-1", AUD, Operation::IssueStatus, &body, 1000)?;
        let lookup = |k: &str| (k == kid).then(|| pk.clone());
        let v = verify_request(&req, lookup, &policy, &guard, Operation::IssueStatus, 1010)?;
        assert_eq!(v.body::<StatusRequest>()?, body);
        assert!(matches!(
            verify_request(&req, lookup, &policy, &guard, Operation::IssueStatus, 1011),
            Err(EnvelopeError::Replay)
        ));
        Ok(())
    }

    #[test]
    fn rejects_wrong_op_audience_time_key() -> Result<(), EnvelopeError> {
        let (key, policy, guard) = setup()?;
        let pk = key.public_key().clone();
        let kid = pk.key_id();
        let lookup = |k: &str| (k == kid).then(|| pk.clone());
        let body = StatusRequest {
            issuance_id: "x".into(),
        };
        let req = sign_request(&key, "ra-1", AUD, Operation::IssueStatus, &body, 1000)?;
        assert!(verify_request(&req, lookup, &policy, &guard, Operation::Issue, 1000).is_err());
        assert!(
            verify_request(&req, lookup, &policy, &guard, Operation::IssueStatus, 2000).is_err()
        );
        let other = sign_request(
            &key,
            "ra-1",
            "oid/other",
            Operation::IssueStatus,
            &body,
            1000,
        )?;
        assert!(
            verify_request(
                &other,
                lookup,
                &policy,
                &guard,
                Operation::IssueStatus,
                1000
            )
            .is_err()
        );
        let stranger = MlDsaKey::generate(MlDsaLevel::L87)?;
        let forged = sign_request(&stranger, "ra-1", AUD, Operation::IssueStatus, &body, 1000)?;
        assert!(matches!(
            verify_request(
                &forged,
                lookup,
                &policy,
                &guard,
                Operation::IssueStatus,
                1000
            ),
            Err(EnvelopeError::UnknownKey)
        ));
        // Untagged encodings are refused.
        let untagged = reencode_untagged(&req).ok_or(EnvelopeError::Malformed("test"))?;
        assert!(
            verify_request(
                &untagged,
                lookup,
                &policy,
                &guard,
                Operation::IssueStatus,
                1000
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_tampered_payload() -> Result<(), EnvelopeError> {
        let (key, policy, guard) = setup()?;
        let pk = key.public_key().clone();
        let kid = pk.key_id();
        let lookup = |k: &str| (k == kid).then(|| pk.clone());
        let req = sign_request(
            &key,
            "ra-1",
            AUD,
            Operation::IssueStatus,
            &StatusRequest {
                issuance_id: "aaaa".into(),
            },
            1000,
        )?;
        let mut tampered = req.clone();
        if let Some(pos) = tampered.windows(4).position(|w| w == b"aaaa") {
            tampered[pos] = b'b';
        }
        assert!(matches!(
            verify_request(
                &tampered,
                lookup,
                &policy,
                &guard,
                Operation::IssueStatus,
                1000
            ),
            Err(EnvelopeError::BadSignature)
        ));
        Ok(())
    }

    #[test]
    fn rejects_unprotected_headers_and_boundary_replay() -> Result<(), EnvelopeError> {
        let (key, policy, guard) = setup()?;
        let pk = key.public_key().clone();
        let kid = pk.key_id();
        let lookup = |k: &str| (k == kid).then(|| pk.clone());
        let body = StatusRequest {
            issuance_id: "x".into(),
        };
        let req = sign_request(&key, "ra-1", AUD, Operation::IssueStatus, &body, 1000)?;

        // Any unprotected header parameter must be rejected.
        let mut parsed = CoseSign1::from_tagged_slice(&req)
            .map_err(|_| EnvelopeError::Malformed("test parse"))?;
        parsed.unprotected.iv = vec![1, 2, 3, 4];
        let modified = parsed
            .to_tagged_vec()
            .map_err(|_| EnvelopeError::Malformed("test encode"))?;
        assert!(matches!(
            verify_request(
                &modified,
                lookup,
                &policy,
                &guard,
                Operation::IssueStatus,
                1000
            ),
            Err(EnvelopeError::Malformed(_))
        ));

        // 1-second exp boundary race: even after another request arrives at exp + 1 (1061),
        // an in-flight replay verified with now == exp (1060) is still caught by ReplayGuard.
        verify_request(&req, lookup, &policy, &guard, Operation::IssueStatus, 1000)?;
        let other = sign_request(&key, "ra-1", AUD, Operation::IssueStatus, &body, 1061)?;
        verify_request(
            &other,
            lookup,
            &policy,
            &guard,
            Operation::IssueStatus,
            1061,
        )?;
        assert!(matches!(
            verify_request(&req, lookup, &policy, &guard, Operation::IssueStatus, 1060),
            Err(EnvelopeError::Replay)
        ));
        Ok(())
    }

    #[test]
    fn replay_guard_enforces_capacity_limit() {
        let guard = ReplayGuard::with_limits(2, 60);
        assert!(guard.check_and_insert("k", "jti-1", 1060, 1000));
        assert!(guard.check_and_insert("k", "jti-2", 1060, 1000));
        assert!(!guard.check_and_insert("k", "jti-3", 1060, 1000));
        // After grace window expires (1060 + 60 = 1120), entries evict at 1121.
        assert!(guard.check_and_insert("k", "jti-3", 1181, 1121));
    }

    #[test]
    fn full_replay_guard_is_not_reported_as_a_replay() -> Result<(), EnvelopeError> {
        let (key, policy, _) = setup()?;
        let pk = key.public_key().clone();
        let kid = pk.key_id();
        let lookup = |k: &str| (k == kid).then(|| pk.clone());
        let body = StatusRequest {
            issuance_id: "x".into(),
        };
        let op = Operation::IssueStatus;
        let first = sign_request(&key, "ra-1", AUD, op, &body, 1000)?;
        let second = sign_request(&key, "ra-1", AUD, op, &body, 1000)?;
        let guard = ReplayGuard::with_limits(1, 60);
        verify_request(&first, lookup, &policy, &guard, op, 1000)?;
        assert!(matches!(
            verify_request(&second, lookup, &policy, &guard, op, 1000),
            Err(EnvelopeError::ReplayCapacity)
        ));
        assert!(matches!(
            verify_request(&first, lookup, &policy, &guard, op, 1000),
            Err(EnvelopeError::Replay)
        ));
        // The refused request was not recorded, so it works once there is room.
        let roomy = ReplayGuard::with_limits(2, 60);
        verify_request(&second, lookup, &policy, &roomy, op, 1000)?;
        Ok(())
    }

    #[test]
    fn replay_guard_isolates_per_kid_quotas() {
        // Global capacity 10, per-kid capacity 2: a noisy kid-a cannot starve kid-b.
        let guard = ReplayGuard::with_per_kid_limit(10, 2, 60);
        assert!(guard.check_and_insert("kid-a", "a-1", 1060, 1000));
        assert!(guard.check_and_insert("kid-a", "a-2", 1060, 1000));
        // kid-a hits its per-kid quota.
        assert!(!guard.check_and_insert("kid-a", "a-3", 1060, 1000));
        // kid-b is unaffected and can still insert up to its own quota.
        assert!(guard.check_and_insert("kid-b", "b-1", 1060, 1000));
        assert!(guard.check_and_insert("kid-b", "b-2", 1060, 1000));
        assert!(!guard.check_and_insert("kid-b", "b-3", 1060, 1000));
        // After expiry, kid-a's per-kid count drops back to 0 and accepts fresh jtis.
        assert!(guard.check_and_insert("kid-a", "a-3", 1181, 1121));
    }

    #[test]
    fn rejects_unexpected_protected_header_and_unknown_claim_fields() -> Result<(), EnvelopeError> {
        let (key, policy, guard) = setup()?;
        let pk = key.public_key().clone();
        let kid = pk.key_id();
        let lookup = |k: &str| (k == kid).then(|| pk.clone());
        let claims = Claims {
            iss: "ra-1".into(),
            aud: AUD.into(),
            iat: 1000,
            exp: 1060,
            jti: URL_SAFE_NO_PAD.encode([7u8; 16]),
            op: Operation::IssueStatus,
            body: serde_json::json!({ "issuance_id": "x" }),
        };
        let payload = serde_json::to_vec(&claims).map_err(|_| EnvelopeError::Malformed("test"))?;
        let protected = HeaderBuilder::new()
            .algorithm_label(cose_alg(key.level()))
            .key_id(kid.as_bytes().to_vec())
            .content_type(PAYLOAD_CONTENT_TYPE.to_string())
            .iv(vec![1, 2, 3, 4])
            .build();
        let with_iv = CoseSign1Builder::new()
            .protected(protected)
            .payload(payload)
            .try_create_signature(b"", |tbs| key.sign(tbs))?
            .build()
            .to_tagged_vec()
            .map_err(|_| EnvelopeError::Malformed("test"))?;
        assert!(matches!(
            verify_request(
                &with_iv,
                lookup,
                &policy,
                &guard,
                Operation::IssueStatus,
                1000
            ),
            Err(EnvelopeError::Malformed("unexpected protected header"))
        ));

        // Unknown JSON claim field must be rejected.
        let bad_payload = serde_json::to_vec(&serde_json::json!({
            "iss": "ra-1",
            "aud": AUD,
            "iat": 1000,
            "exp": 1060,
            "jti": URL_SAFE_NO_PAD.encode([8u8; 16]),
            "op": "issue-status",
            "body": { "issuance_id": "x" },
            "extra": "unexpected"
        }))
        .map_err(|_| EnvelopeError::Malformed("test"))?;
        let protected_ok = HeaderBuilder::new()
            .algorithm_label(cose_alg(key.level()))
            .key_id(kid.as_bytes().to_vec())
            .content_type(PAYLOAD_CONTENT_TYPE.to_string())
            .build();
        let bad_claims = CoseSign1Builder::new()
            .protected(protected_ok)
            .payload(bad_payload)
            .try_create_signature(b"", |tbs| key.sign(tbs))?
            .build()
            .to_tagged_vec()
            .map_err(|_| EnvelopeError::Malformed("test"))?;
        assert!(matches!(
            verify_request(
                &bad_claims,
                lookup,
                &policy,
                &guard,
                Operation::IssueStatus,
                1000
            ),
            Err(EnvelopeError::Malformed("claims"))
        ));
        Ok(())
    }
}
