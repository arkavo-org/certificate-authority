//! Issuance policy applied after the COSE envelope verifies and before any append.
//!
//! A refusal is synchronous: the log size does not change and no `issuances` row is written.
//! The same `request_id` can be tried again with a different body. Once a row exists, a
//! different body is a conflict and is not appended.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use arkavo_ca_api::{
    Identifier, IssuanceState, IssueRequest, MlDsaPublicKey, Profile, ValidityHint, format_serial,
};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use const_oid::AssociatedOid;
use const_oid::db::rfc5280::{
    ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES,
    ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME, ID_KP_SERVER_AUTH,
};
use der::asn1::OctetString;
use der::flagset::FlagSet;
use der::{Decode, Encode, Reader};
use x509_cert::certificate::Version;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies, ExtendedKeyUsage, KeyUsage,
    KeyUsages, SubjectAltName,
};
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq};
use x509_cert::time::{Time, Validity};

use crate::log::{Checkpoint, IssuanceLog, LogError};
use crate::signer::Signer;
use crate::store::{NewIssuance, Store};
use mtc::{
    ID_CABF_DV, MAX_ENTRY_LEN, MtcLogEntry, MtcLogEntryBody, TbsCertificateLogEntry, TrustAnchorId,
    require_ml_dsa, spki_sha256,
};

/// Policy refusal (`urn:arkavo:ca:error:policy`).
pub const PROBLEM_POLICY: &str = "urn:arkavo:ca:error:policy";
/// Same client and `request_id`, different body, after a row exists.
pub const PROBLEM_CONFLICT: &str = "urn:arkavo:ca:error:conflict";
/// No `issuances` row for this id.
pub const PROBLEM_NOT_FOUND: &str = "urn:arkavo:ca:error:not-found";

/// Identifier is not a lower-case LDH name under `.test`.
pub const CAA_UNSUPPORTED: &str = "caa-unsupported";
/// CSR is not a verifiable ML-DSA PKCS#10 request.
pub const POP_FAILED: &str = "pop-failed";
/// CSR `dNSName` set is not the identifier set.
pub const NAME_SET: &str = "name-set";
/// Requested lifetime is outside the seven-day window.
pub const VALIDITY: &str = "validity";
/// Constructed log entry is outside the subscriber profile.
pub const LINT: &str = "lint";
/// Name is outside the client suffix, or the request has more than 100 names.
pub const NAMESPACE: &str = "namespace";
/// `validated_at` is outside the acceptance window, or the method is not `http-01`.
pub const VALIDATION_STALE: &str = "validation-stale";
/// COSE `kid` is not this client.
pub const WRONG_CLIENT: &str = "wrong-client";
/// CSR public key matches a CA/mirror/infrastructure key.
pub const FORBIDDEN_KEY: &str = "forbidden-key";
/// `request_id` is empty or exceeds the length bound.
pub const REQUEST_ID: &str = "request-id";

const HOUR: u64 = 3600;
/// Maximum `notAfter - notBefore` for a 7-day inclusive validity period
/// (`[notBefore, notAfter]` spans `604_800` seconds per RFC 5280 §4.1.2.5).
const SEVEN_DAYS_INCLUSIVE: u64 = 604_799;
const MAX_FUTURE_SECS: u64 = 60;
const MAX_NAMES: usize = 100;
const MAX_REQUEST_ID_LEN: usize = 128;
const MAX_CSR_DER_LEN: usize = 32 * 1024;
const MAX_CSR_B64_LEN: usize = 44 * 1024;
const CA_ANCHOR: &str = "32473.1001";

/// Configured RA. v0 is [`Client::v0`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    /// COSE `kid`.
    pub kid: String,
    /// Profiles this client may request.
    pub profiles: Vec<Profile>,
    /// DNS suffix, including the leading dot, such as `.test`.
    pub namespace_suffix: String,
}

impl Client {
    /// The v0 registration authority.
    #[must_use]
    pub fn v0() -> Self {
        Self {
            kid: "ra-1".to_owned(),
            profiles: vec![Profile::MtcTlsServer],
            namespace_suffix: ".test".to_owned(),
        }
    }
}

/// Accepted issuance. `state` is [`IssuanceState::Logged`] until a later checkpoint path runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggedIssuance {
    /// Row id.
    pub issuance_id: String,
    /// `logged` for a row this module inserts.
    pub state: IssuanceState,
    /// `format_serial` of `(1 << 48) | index`.
    pub serial: String,
    /// Always [`crate::LOG_NUMBER`].
    pub log_number: u16,
    /// Log index assigned by [`IssuanceLog::append`].
    pub index: u64,
    /// `notBefore`, Unix seconds. This is `now` at acceptance.
    pub not_before: u64,
    /// `notAfter`, Unix seconds.
    pub not_after: u64,
}

/// One `issuances` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuanceRecord {
    /// Primary key.
    pub issuance_id: String,
    /// Client `kid` that owns the idempotency key.
    pub client_kid: String,
    /// Client request id.
    pub request_id: String,
    /// SHA-256 of `serde_json::to_vec(&IssueRequest)`.
    pub body_sha256: [u8; 32],
    /// SHA-256 of the exact canonical `MtcLogEntry` bytes appended to the log
    /// (absent only for rows migrated from pre-`entry_sha256` databases).
    pub entry_sha256: Option<[u8; 32]>,
    /// Requested profile.
    pub profile: Profile,
    /// `logged`, or `issued` if a later step updated the row.
    pub state: IssuanceState,
    /// `0x` serial text.
    pub serial: String,
    /// Issuance log number.
    pub log_number: u16,
    /// Log index.
    pub index: u64,
    /// PKCS#10 DER.
    pub csr_der: Vec<u8>,
    /// Identifiers as submitted.
    pub identifiers: Vec<Identifier>,
    /// `notBefore`, Unix seconds.
    pub not_before: u64,
    /// `notAfter`, Unix seconds.
    pub not_after: u64,
    /// Absent until a certificate is assembled.
    pub certificate_pem: Option<String>,
    /// Acceptance time, Unix seconds.
    pub created_at: u64,
}

/// Why `issue` or `status` failed.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// Synchronous policy refusal. Nothing was logged.
    #[error("policy refused the request: {detail}")]
    Policy {
        /// Reason code.
        detail: &'static str,
    },
    /// Idempotency key already stored a different body.
    #[error("issuance conflict")]
    Conflict,
    /// `status` was asked for an id that has no row.
    #[error("issuance not found")]
    NotFound,
    /// A stored value could not be mapped back to the API types.
    #[error("issuance record could not be encoded")]
    Encoding,
    /// The issuance log refused or failed.
    #[error("issuance log: {0}")]
    Log(#[from] LogError),
    /// SQLite failed.
    #[error("issuance store: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The database file could not be created or locked down.
    #[error("issuance store: {0}")]
    Io(#[from] std::io::Error),
}

impl IssueError {
    /// HTTP status for this failure.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Policy { .. } => 403,
            Self::Conflict => 409,
            Self::NotFound => 404,
            Self::Encoding | Self::Log(_) | Self::Sqlite(_) | Self::Io(_) => 500,
        }
    }

    /// RFC 9457 `type`.
    #[must_use]
    pub fn problem_type(&self) -> &'static str {
        match self {
            Self::Policy { .. } => PROBLEM_POLICY,
            Self::Conflict => PROBLEM_CONFLICT,
            Self::NotFound => PROBLEM_NOT_FOUND,
            Self::Encoding | Self::Log(_) | Self::Sqlite(_) | Self::Io(_) => {
                "urn:arkavo:ca:error:internal"
            }
        }
    }

    /// Stable reason code. Absent for conflict and not-found.
    #[must_use]
    pub fn detail(&self) -> Option<&'static str> {
        match self {
            Self::Policy { detail } => Some(detail),
            _ => None,
        }
    }
}

fn policy(detail: &'static str) -> IssueError {
    IssueError::Policy { detail }
}

/// Log plus the `issuances` index. `open` takes the CA cosigner; `issue` does not sign.
pub struct Issuer {
    log: IssuanceLog,
    store: Store,
    blocked_spkis: Vec<Vec<u8>>,
}

struct Decision {
    csr_der: Vec<u8>,
    entry: MtcLogEntry,
    not_before: u64,
    not_after: u64,
}

impl Issuer {
    /// Opens log number 1 and the SQLite index (WAL, mode `0600`).
    ///
    /// # Errors
    ///
    /// Fails when the log or the database cannot be opened.
    pub fn open(log_dir: &Path, signer: &dyn Signer, db_path: &Path) -> Result<Self, IssueError> {
        let log = IssuanceLog::open(log_dir, signer)?;
        let store = Store::open(db_path)?;
        let mut issuer = Self {
            log,
            store,
            blocked_spkis: vec![signer.public_key().spki_der()],
        };
        let pending = issuer.store.pending_append()?;
        let mut count = 0;
        issuer.store.check_rows(|row| {
            let serial =
                mtc::pack_serial(crate::LOG_NUMBER, count).map_err(|_| LogError::Diverged)?;
            if row.index != count
                || row.log_number != crate::LOG_NUMBER
                || row.serial != format_serial(serial)
            {
                return Err(LogError::Diverged.into());
            }
            let stored = match &pending {
                Some((index, bytes)) if *index == count => bytes.clone(),
                _ => issuer.log.entry(count)?,
            };
            verify_stored_row(&row, &stored)?;
            count += 1;
            Ok(())
        })?;
        if let Some((index, _)) = pending {
            if index.checked_add(1) != Some(count) {
                return Err(LogError::Diverged.into());
            }
            issuer.recover_append()?;
        }
        if count != issuer.log.size() {
            return Err(LogError::Diverged.into());
        }
        Ok(issuer)
    }

    fn recover_append(&mut self) -> Result<(), IssueError> {
        let Some((index, bytes)) = self.store.pending_append()? else {
            return Ok(());
        };
        if self.log.size() == index {
            let entry = MtcLogEntry::decode(&bytes).map_err(|_| LogError::Diverged)?;
            self.log.append(&entry)?;
        }
        if index.checked_add(1) != Some(self.log.size()) || self.log.entry(index)? != bytes {
            return Err(LogError::Diverged.into());
        }
        self.store.finish_append()
    }

    /// Registers infrastructure SPKIs (mirror, RA client, TLS leaves/roots,
    /// bundle signer) that must never be issued as subscriber certificates.
    pub fn block_spkis(&mut self, spkis: impl IntoIterator<Item = Vec<u8>>) {
        for spki in spkis {
            if !spki.is_empty() && !self.blocked_spkis.iter().any(|existing| existing == &spki) {
                self.blocked_spkis.push(spki);
            }
        }
    }

    /// Borrow the issuance log. [`IssuanceLog::size`] is unchanged by a refusal.
    #[must_use]
    pub fn log(&self) -> &IssuanceLog {
        &self.log
    }

    /// Enforces policy and, only when it passes, appends one entry and inserts one row.
    ///
    /// A stored body is returned without appending. Policy runs only when no row exists,
    /// so a refusal does not consume the idempotency key.
    ///
    /// # Errors
    ///
    /// Returns a policy, profile, or conflict error without appending. Database and log
    /// failures are internal errors.
    pub fn issue(
        &mut self,
        client: &Client,
        kid: &str,
        request: &IssueRequest,
        now: u64,
    ) -> Result<LoggedIssuance, IssueError> {
        if kid != client.kid {
            return Err(policy(WRONG_CLIENT));
        }
        if request.request_id.is_empty()
            || request.request_id.len() > MAX_REQUEST_ID_LEN
            || !request
                .request_id
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err(policy(REQUEST_ID));
        }
        self.recover_append()?;
        let hash = body_sha256(request)?;
        if let Some(existing) = self.store.by_request(kid, &request.request_id)? {
            if existing.body_sha256 == hash {
                return Ok(logged_from(&existing));
            }
            return Err(IssueError::Conflict);
        }
        let decision = evaluate(client, request, now, &self.blocked_spkis)?;
        let not_before = i64::try_from(decision.not_before).map_err(|_| IssueError::Encoding)?;
        let not_after = i64::try_from(decision.not_after).map_err(|_| IssueError::Encoding)?;
        let created_at = i64::try_from(now).map_err(|_| IssueError::Encoding)?;
        let identifiers_json =
            serde_json::to_string(&request.identifiers).map_err(|_| IssueError::Encoding)?;
        let index = self.log.size();
        let log_index = i64::try_from(index).map_err(|_| IssueError::Encoding)?;
        let serial = format_serial(
            mtc::pack_serial(crate::LOG_NUMBER, index).map_err(|_| LogError::Serial)?,
        );
        let bytes = decision.entry.encode().map_err(|_| policy(LINT))?;
        let entry_digest = digest(&SHA256, &bytes);
        let issuance_id = new_uuid_v4()?;
        self.store.reserve(
            &NewIssuance {
                issuance_id: &issuance_id,
                client_kid: kid,
                request_id: &request.request_id,
                body_sha256: &hash,
                profile: request.profile.as_str(),
                serial: &serial,
                log_number: i64::from(crate::LOG_NUMBER),
                log_index,
                csr_der: &decision.csr_der,
                identifiers_json: &identifiers_json,
                not_before,
                not_after,
                created_at,
                entry_sha256: entry_digest.as_ref(),
            },
            &bytes,
        )?;
        self.recover_append()?;
        Ok(LoggedIssuance {
            issuance_id,
            state: IssuanceState::Logged,
            serial,
            log_number: crate::LOG_NUMBER,
            index,
            not_before: decision.not_before,
            not_after: decision.not_after,
        })
    }

    /// Returns the row for `issuance_id` if it belongs to `kid`.
    ///
    /// # Errors
    ///
    /// Unknown ids or rows owned by another client are [`IssueError::NotFound`].
    pub fn status_for_client(
        &self,
        kid: &str,
        issuance_id: &str,
    ) -> Result<IssuanceRecord, IssueError> {
        let record = self.status(issuance_id)?;
        if record.client_kid != kid {
            return Err(IssueError::NotFound);
        }
        Ok(record)
    }

    /// Returns the row for `issuance_id`.
    ///
    /// # Errors
    ///
    /// Unknown ids are [`IssueError::NotFound`]. There is no row, and no response, for a refusal.
    pub fn status(&self, issuance_id: &str) -> Result<IssuanceRecord, IssueError> {
        self.store.by_id(issuance_id)?.ok_or(IssueError::NotFound)
    }

    /// Issuances still `logged`, in log-index order.
    ///
    /// # Errors
    ///
    /// Fails when the database cannot be read.
    pub fn list_logged(&self) -> Result<Vec<IssuanceRecord>, IssueError> {
        self.store.list_logged()
    }

    /// Stores the standalone certificate and sets `state` to `issued`.
    ///
    /// The row must still be `logged`. Nothing is inserted when it is missing.
    ///
    /// # Errors
    ///
    /// Fails when `certificate_pem` is empty, the row is not `logged`, or the
    /// database cannot be updated.
    pub fn mark_issued(&self, issuance_id: &str, certificate_pem: &str) -> Result<(), IssueError> {
        self.store.mark_issued(issuance_id, certificate_pem)
    }

    /// One checkpoint over entries appended since the previous checkpoint.
    ///
    /// # Errors
    ///
    /// Fails when the log refuses to sign. See [`IssuanceLog::checkpoint`].
    pub fn checkpoint(&mut self, signer: &dyn Signer) -> Result<Checkpoint, IssueError> {
        self.recover_append()?;
        Ok(self.log.checkpoint(signer)?)
    }
}

fn verify_stored_row(row: &IssuanceRecord, stored: &[u8]) -> Result<(), IssueError> {
    if let Some(expected_digest) = row.entry_sha256 {
        let actual = digest(&SHA256, stored);
        if actual.as_ref() != expected_digest.as_slice() {
            return Err(LogError::Diverged.into());
        }
    }
    let decoded = MtcLogEntry::decode(stored).map_err(|_| LogError::Diverged)?;
    let MtcLogEntryBody::Tbs(tbs) = decoded.body else {
        return Err(LogError::Diverged.into());
    };
    let csr = CertReq::from_der(&row.csr_der).map_err(|_| LogError::Diverged)?;
    let spki = &csr.info.public_key;
    let spki_hash = spki_sha256(spki).map_err(|_| LogError::Diverged)?;
    let issuer_dn = TrustAnchorId::from_dotted(CA_ANCHOR)
        .and_then(|id| id.distinguished_name())
        .map_err(|_| LogError::Diverged)?;
    let not_before = x509_time(row.not_before).map_err(|_| LogError::Diverged)?;
    let not_after = x509_time(row.not_after).map_err(|_| LogError::Diverged)?;
    if tbs.issuer != issuer_dn
        || tbs.subject_public_key_algorithm != spki.algorithm
        || tbs.subject_public_key_info_hash.as_bytes() != spki_hash
        || tbs.validity.not_before != not_before
        || tbs.validity.not_after != not_after
    {
        return Err(LogError::Diverged.into());
    }
    let san_ext = tbs
        .extensions
        .as_deref()
        .and_then(|exts| {
            exts.iter()
                .find(|ext| ext.extn_id == ID_CE_SUBJECT_ALT_NAME)
        })
        .ok_or(LogError::Diverged)?;
    let san =
        SubjectAltName::from_der(san_ext.extn_value.as_bytes()).map_err(|_| LogError::Diverged)?;
    let mut got = Vec::with_capacity(san.0.len());
    for name in &san.0 {
        let GeneralName::DnsName(dns) = name else {
            return Err(LogError::Diverged.into());
        };
        got.push(dns.as_str().to_owned());
    }
    if got != unique_names(&row.identifiers) {
        return Err(LogError::Diverged.into());
    }
    Ok(())
}

fn logged_from(record: &IssuanceRecord) -> LoggedIssuance {
    LoggedIssuance {
        issuance_id: record.issuance_id.clone(),
        state: record.state,
        serial: record.serial.clone(),
        log_number: record.log_number,
        index: record.index,
        not_before: record.not_before,
        not_after: record.not_after,
    }
}

fn new_uuid_v4() -> Result<String, IssueError> {
    use std::fmt::Write as _;

    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| IssueError::Encoding)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut out = String::with_capacity(36);
    for (idx, byte) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

fn body_sha256(request: &IssueRequest) -> Result<[u8; 32], IssueError> {
    let bytes = serde_json::to_vec(request).map_err(|_| IssueError::Encoding)?;
    let hash_bytes = digest(&SHA256, &bytes);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(hash_bytes.as_ref());
    Ok(hash)
}

fn evaluate(
    client: &Client,
    request: &IssueRequest,
    now: u64,
    blocked_spkis: &[Vec<u8>],
) -> Result<Decision, IssueError> {
    allow_profile(client, request.profile)?;
    let (csr_der, csr) = proof_of_possession(&request.csr)?;
    let csr_spki_der = csr.info.public_key.to_der().map_err(|_| policy(LINT))?;
    if blocked_spkis.iter().any(|blocked| blocked == &csr_spki_der) {
        return Err(policy(FORBIDDEN_KEY));
    }
    if request.identifiers.is_empty() {
        return Err(policy(NAME_SET));
    }
    let san = san_names(&csr)?;
    let requested = request
        .identifiers
        .iter()
        .map(|id| id.value.clone())
        .collect::<BTreeSet<_>>();
    if san != requested {
        return Err(policy(NAME_SET));
    }
    for id in &request.identifiers {
        if !caa_supported(&id.kind, &id.value) {
            return Err(policy(CAA_UNSUPPORTED));
        }
    }
    if request.identifiers.len() > MAX_NAMES {
        return Err(policy(NAMESPACE));
    }
    for id in &request.identifiers {
        if !in_namespace(&id.value, &client.namespace_suffix) {
            return Err(policy(NAMESPACE));
        }
    }
    for id in &request.identifiers {
        if !validation_fresh(&id.validation, now) {
            return Err(policy(VALIDATION_STALE));
        }
    }
    let (not_before, not_after) = window(&request.validity_hint, now)?;
    let names = unique_names(&request.identifiers);
    let entry = build_entry(&csr.info.public_key, &names, not_before, not_after)?;
    Ok(Decision {
        csr_der,
        entry,
        not_before,
        not_after,
    })
}

fn allow_profile(client: &Client, profile: Profile) -> Result<(), IssueError> {
    if !client.profiles.contains(&profile) {
        return Err(policy("profile"));
    }
    Ok(())
}

fn proof_of_possession(csr_b64: &str) -> Result<(Vec<u8>, CertReq), IssueError> {
    if csr_b64.is_empty() || csr_b64.len() > MAX_CSR_B64_LEN || !csr_b64.bytes().all(is_base64url) {
        return Err(policy(POP_FAILED));
    }
    let der = URL_SAFE_NO_PAD
        .decode(csr_b64)
        .map_err(|_| policy(POP_FAILED))?;
    if der.len() > MAX_CSR_DER_LEN {
        return Err(policy(POP_FAILED));
    }
    let csr = CertReq::from_der(&der).map_err(|_| policy(POP_FAILED))?;
    if csr.signature.has_unused_bits() {
        return Err(policy(POP_FAILED));
    }
    let Some(signature) = csr.signature.as_bytes() else {
        return Err(policy(POP_FAILED));
    };
    let level = require_ml_dsa(&csr.algorithm).map_err(|_| policy(POP_FAILED))?;
    let spki_level =
        require_ml_dsa(&csr.info.public_key.algorithm).map_err(|_| policy(POP_FAILED))?;
    if spki_level != level {
        return Err(policy(POP_FAILED));
    }
    let Some(raw) = csr.info.public_key.subject_public_key.as_bytes() else {
        return Err(policy(POP_FAILED));
    };
    if raw.len() != level.public_key_len() {
        return Err(policy(POP_FAILED));
    }
    let Some(info) = certification_request_info(&der) else {
        return Err(policy(POP_FAILED));
    };
    let key = MlDsaPublicKey::from_raw(api_level(level), raw).map_err(|_| policy(POP_FAILED))?;
    key.verify(info, signature)
        .map_err(|_| policy(POP_FAILED))?;
    Ok((der, csr))
}

fn is_base64url(byte: u8) -> bool {
    matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_')
}

fn api_level(level: mtc::MlDsaLevel) -> arkavo_ca_api::MlDsaLevel {
    match level {
        mtc::MlDsaLevel::L44 => arkavo_ca_api::MlDsaLevel::L44,
        mtc::MlDsaLevel::L65 => arkavo_ca_api::MlDsaLevel::L65,
        mtc::MlDsaLevel::L87 => arkavo_ca_api::MlDsaLevel::L87,
    }
}

fn certification_request_info(csr_der: &[u8]) -> Option<&[u8]> {
    let mut reader = der::SliceReader::new(csr_der).ok()?;
    let header = der::Header::decode(&mut reader).ok()?;
    header.tag().assert_eq(der::Tag::Sequence).ok()?;
    let start = usize::try_from(u32::from(reader.position())).ok()?;
    CertReqInfo::decode(&mut reader).ok()?;
    let end = usize::try_from(u32::from(reader.position())).ok()?;
    csr_der.get(start..end)
}

fn san_names(csr: &CertReq) -> Result<BTreeSet<String>, IssueError> {
    let mut names = BTreeSet::new();
    let mut seen_san = false;
    for attr in csr.info.attributes.iter() {
        if attr.oid != ExtensionReq::OID {
            continue;
        }
        for value in attr.values.iter() {
            let extensions = value
                .decode_as::<ExtensionReq>()
                .map_err(|_| policy(NAME_SET))?;
            for ext in extensions.0 {
                if ext.extn_id == ID_CE_BASIC_CONSTRAINTS {
                    let bc = BasicConstraints::from_der(ext.extn_value.as_bytes())
                        .map_err(|_| policy(LINT))?;
                    if bc.ca {
                        return Err(policy(LINT));
                    }
                    continue;
                }
                if ext.extn_id == ID_CE_KEY_USAGE {
                    let ku =
                        KeyUsage::from_der(ext.extn_value.as_bytes()).map_err(|_| policy(LINT))?;
                    if ku.0.contains(KeyUsages::KeyCertSign) || ku.0.contains(KeyUsages::CRLSign) {
                        return Err(policy(LINT));
                    }
                    continue;
                }
                if ext.extn_id != ID_CE_SUBJECT_ALT_NAME {
                    continue;
                }
                if seen_san {
                    return Err(policy(NAME_SET));
                }
                seen_san = true;
                let san = SubjectAltName::from_der(ext.extn_value.as_bytes())
                    .map_err(|_| policy(NAME_SET))?;
                for general in san.0 {
                    let GeneralName::DnsName(dns) = general else {
                        return Err(policy(NAME_SET));
                    };
                    names.insert(dns.as_str().to_owned());
                }
            }
        }
    }
    Ok(names)
}

fn caa_supported(kind: &str, value: &str) -> bool {
    kind == "dns" && is_ldh(value) && value.ends_with(".test")
}

fn is_ldh(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    if !value
        .bytes()
        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
    {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
    })
}

fn in_namespace(name: &str, suffix: &str) -> bool {
    let apex = suffix.strip_prefix('.').unwrap_or(suffix);
    if apex.is_empty() {
        return false;
    }
    let Some(at) = name.len().checked_sub(apex.len()) else {
        return false;
    };
    if at == 0 {
        return false;
    }
    name.as_bytes().get(at - 1) == Some(&b'.') && name.get(at..) == Some(apex)
}

fn validation_fresh(validation: &arkavo_ca_api::Validation, now: u64) -> bool {
    if validation.method != "http-01" {
        return false;
    }
    if validation.validated_at > now.saturating_add(MAX_FUTURE_SECS) {
        return false;
    }
    validation.validated_at >= now.saturating_sub(HOUR)
}

fn window(hint: &ValidityHint, now: u64) -> Result<(u64, u64), IssueError> {
    let not_after = match hint.not_after {
        Some(hinted) => {
            if hinted <= now {
                return Err(policy(VALIDITY));
            }
            let life = hinted - now;
            if !(HOUR..=SEVEN_DAYS_INCLUSIVE).contains(&life) {
                return Err(policy(VALIDITY));
            }
            hinted
        }
        None => now
            .checked_add(SEVEN_DAYS_INCLUSIVE)
            .ok_or_else(|| policy(VALIDITY))?,
    };
    Ok((now, not_after))
}

fn unique_names(ids: &[Identifier]) -> Vec<String> {
    let mut names = Vec::new();
    for id in ids {
        if !names.iter().any(|name| name == &id.value) {
            names.push(id.value.clone());
        }
    }
    names
}

fn build_entry(
    spki: &x509_cert::SubjectPublicKeyInfo,
    names: &[String],
    not_before: u64,
    not_after: u64,
) -> Result<MtcLogEntry, IssueError> {
    let hash = spki_sha256(spki).map_err(|_| policy(LINT))?;
    let ca_id = TrustAnchorId::from_dotted(CA_ANCHOR).map_err(|_| policy(LINT))?;
    let entry = MtcLogEntry {
        extensions: Vec::new(),
        body: MtcLogEntryBody::Tbs(Box::new(TbsCertificateLogEntry {
            version: Version::V3,
            issuer: ca_id.distinguished_name().map_err(|_| policy(LINT))?,
            validity: Validity::new(x509_time(not_before)?, x509_time(not_after)?),
            subject: Name::default(),
            subject_public_key_algorithm: spki.algorithm.clone(),
            subject_public_key_info_hash: OctetString::new(hash.as_slice())
                .map_err(|_| policy(LINT))?,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(
                mtc::subscriber_extensions_with_aki(names, &ca_id).map_err(|_| policy(LINT))?,
            ),
        })),
    };
    lint(&entry, spki, names, not_before, not_after)?;
    Ok(entry)
}

fn x509_time(unix: u64) -> Result<Time, IssueError> {
    let date =
        der::DateTime::from_unix_duration(Duration::from_secs(unix)).map_err(|_| policy(LINT))?;
    Ok(Time::from(date))
}

fn lint(
    entry: &MtcLogEntry,
    spki: &x509_cert::SubjectPublicKeyInfo,
    names: &[String],
    not_before: u64,
    not_after: u64,
) -> Result<(), IssueError> {
    if !entry.extensions.is_empty() {
        return Err(policy(LINT));
    }
    let MtcLogEntryBody::Tbs(tbs) = &entry.body else {
        return Err(policy(LINT));
    };
    if tbs.version != Version::V3 || !tbs.subject.is_empty() {
        return Err(policy(LINT));
    }
    if tbs.issuer_unique_id.is_some() || tbs.subject_unique_id.is_some() {
        return Err(policy(LINT));
    }
    let issuer = TrustAnchorId::from_dotted(CA_ANCHOR)
        .and_then(|id| id.distinguished_name())
        .map_err(|_| policy(LINT))?;
    if tbs.issuer != issuer {
        return Err(policy(LINT));
    }
    let hash = spki_sha256(spki).map_err(|_| policy(LINT))?;
    if tbs.subject_public_key_algorithm != spki.algorithm
        || tbs.subject_public_key_info_hash.as_bytes() != hash
    {
        return Err(policy(LINT));
    }
    let expect_before = x509_time(not_before)?;
    let expect_after = x509_time(not_after)?;
    if tbs.validity.not_before != expect_before || tbs.validity.not_after != expect_after {
        return Err(policy(LINT));
    }
    let Some(exts) = tbs.extensions.as_deref() else {
        return Err(policy(LINT));
    };
    if exts.len() != 5 {
        return Err(policy(LINT));
    }
    require_ext(&exts[0], ID_CE_SUBJECT_ALT_NAME, true)?;
    require_ext(&exts[1], ID_CE_KEY_USAGE, true)?;
    require_ext(&exts[2], ID_CE_EXT_KEY_USAGE, false)?;
    require_ext(&exts[3], ID_CE_CERTIFICATE_POLICIES, false)?;
    require_ext(&exts[4], ID_CE_AUTHORITY_KEY_IDENTIFIER, false)?;
    let san = SubjectAltName::from_der(exts[0].extn_value.as_bytes()).map_err(|_| policy(LINT))?;
    let mut got = Vec::with_capacity(san.0.len());
    for name in &san.0 {
        let GeneralName::DnsName(dns) = name else {
            return Err(policy(LINT));
        };
        got.push(dns.as_str().to_owned());
    }
    if got != names {
        return Err(policy(LINT));
    }
    let usage = KeyUsage::from_der(exts[1].extn_value.as_bytes()).map_err(|_| policy(LINT))?;
    if usage.0 != FlagSet::from(KeyUsages::DigitalSignature) {
        return Err(policy(LINT));
    }
    let eku =
        ExtendedKeyUsage::from_der(exts[2].extn_value.as_bytes()).map_err(|_| policy(LINT))?;
    if eku.0.as_slice() != [ID_KP_SERVER_AUTH] {
        return Err(policy(LINT));
    }
    let policies =
        CertificatePolicies::from_der(exts[3].extn_value.as_bytes()).map_err(|_| policy(LINT))?;
    let Some(info) = policies.0.first() else {
        return Err(policy(LINT));
    };
    if policies.0.len() != 1
        || info.policy_identifier != ID_CABF_DV
        || info.policy_qualifiers.is_some()
    {
        return Err(policy(LINT));
    }
    let ca_id = TrustAnchorId::from_dotted(CA_ANCHOR).map_err(|_| policy(LINT))?;
    let aki = AuthorityKeyIdentifier::from_der(exts[4].extn_value.as_bytes())
        .map_err(|_| policy(LINT))?;
    if aki.key_identifier.as_ref().map(OctetString::as_bytes) != Some(ca_id.contents())
        || aki.authority_cert_issuer.is_some()
        || aki.authority_cert_serial_number.is_some()
    {
        return Err(policy(LINT));
    }
    tbs.contents().map_err(|_| policy(LINT))?;
    let encoded = entry.encode().map_err(|_| policy(LINT))?;
    if encoded.len() > MAX_ENTRY_LEN {
        return Err(policy(LINT));
    }
    Ok(())
}

fn require_ext(
    ext: &Extension,
    oid: der::asn1::ObjectIdentifier,
    critical: bool,
) -> Result<(), IssueError> {
    if ext.extn_id != oid || ext.critical != critical {
        return Err(policy(LINT));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use arkavo_ca_api::{
        Identifier, IssuanceState, IssueRequest, MlDsaKey, MlDsaLevel, Profile, Validation,
        ValidityHint, format_serial,
    };
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_65};

    use super::*;
    use crate::{SignerRole, SoftwareSigner};

    const NOW: u64 = 1_767_225_600;

    fn open_issuer(dir: &Path) -> Issuer {
        let pem = dir.join("cosigner.pem");
        let key = MlDsaKey::generate(MlDsaLevel::L44).expect("generate");
        key.write_pem_file(&pem).expect("write pem");
        let signer = SoftwareSigner::open(SignerRole::CaCosigner, &pem).expect("signer");
        Issuer::open(&dir.join("log"), &signer, &dir.join("ca.db")).expect("issuer")
    }

    fn csr_b64(names: &[&str]) -> String {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("ml-dsa-65");
        let owned: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let params = CertificateParams::new(owned).expect("params");
        let csr = params.serialize_request(&key).expect("csr");
        URL_SAFE_NO_PAD.encode(csr.der())
    }

    fn request_for(
        id: &str,
        profile: Profile,
        csr_names: &[&str],
        names: &[&str],
        not_after: Option<u64>,
    ) -> IssueRequest {
        IssueRequest {
            request_id: id.to_owned(),
            profile,
            csr: csr_b64(csr_names),
            identifiers: names
                .iter()
                .map(|value| Identifier {
                    kind: "dns".to_owned(),
                    value: (*value).to_owned(),
                    validation: Validation {
                        method: "http-01".to_owned(),
                        validated_at: NOW,
                    },
                })
                .collect(),
            validity_hint: ValidityHint { not_after },
        }
    }

    fn assert_policy(err: &IssueError, detail: &str) {
        assert_eq!(err.http_status(), 403);
        assert_eq!(err.problem_type(), PROBLEM_POLICY);
        assert_eq!(err.detail(), Some(detail));
    }

    fn assert_private(path: &Path) {
        let mode = std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{}", path.display());
    }

    #[test]
    fn public_name_is_caa_unsupported_and_writes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let request = request_for(
            "req-com",
            Profile::MtcTlsServer,
            &["example.com"],
            &["example.com"],
            None,
        );
        let err = issuer
            .issue(&Client::v0(), "ra-1", &request, NOW)
            .expect_err("public name");
        assert_policy(&err, CAA_UNSUPPORTED);
        assert_eq!(issuer.log().size(), 0);
        let missing = issuer.status("no-such-issuance").expect_err("missing");
        assert_eq!(missing.http_status(), 404);
        assert_eq!(missing.problem_type(), PROBLEM_NOT_FOUND);
        let again = issuer
            .issue(&Client::v0(), "ra-1", &request, NOW)
            .expect_err("repeat");
        assert_policy(&again, CAA_UNSUPPORTED);
        assert_eq!(issuer.log().size(), 0);
        assert_private(&dir.path().join("ca.db"));
    }

    #[test]
    fn san_mismatch_is_name_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let request = request_for(
            "req-names",
            Profile::MtcTlsServer,
            &["a.test"],
            &["b.test"],
            None,
        );
        let err = issuer
            .issue(&Client::v0(), "ra-1", &request, NOW)
            .expect_err("name set");
        assert_policy(&err, NAME_SET);
        assert_eq!(issuer.log().size(), 0);
    }

    #[test]
    fn validity_over_seven_days_is_rejected_and_seven_days_is_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let csr = csr_b64(&["week.test"]);
        let too_long = IssueRequest {
            request_id: "req-8d".to_owned(),
            profile: Profile::MtcTlsServer,
            csr: csr.clone(),
            identifiers: vec![Identifier {
                kind: "dns".to_owned(),
                value: "week.test".to_owned(),
                validation: Validation {
                    method: "http-01".to_owned(),
                    validated_at: NOW,
                },
            }],
            validity_hint: ValidityHint {
                not_after: Some(NOW + 8 * 86_400),
            },
        };
        let err = issuer
            .issue(&Client::v0(), "ra-1", &too_long, NOW)
            .expect_err("eight days");
        assert_policy(&err, VALIDITY);
        assert_eq!(issuer.log().size(), 0);

        let too_long_by_one = IssueRequest {
            request_id: "req-7d-plus-1s".to_owned(),
            validity_hint: ValidityHint {
                not_after: Some(NOW + 7 * 86_400),
            },
            ..too_long.clone()
        };
        let err = issuer
            .issue(&Client::v0(), "ra-1", &too_long_by_one, NOW)
            .expect_err("7d + 1s inclusive");
        assert_policy(&err, VALIDITY);
        assert_eq!(issuer.log().size(), 0);

        let exact = IssueRequest {
            request_id: "req-7d".to_owned(),
            validity_hint: ValidityHint {
                not_after: Some(NOW + SEVEN_DAYS_INCLUSIVE),
            },
            ..too_long
        };
        let issued = issuer
            .issue(&Client::v0(), "ra-1", &exact, NOW)
            .expect("seven days inclusive");
        assert_eq!(issued.state, IssuanceState::Logged);
        assert_eq!(issued.not_before, NOW);
        assert_eq!(issued.not_after, NOW + SEVEN_DAYS_INCLUSIVE);
        assert_eq!(issuer.log().size(), 1);
    }

    #[test]
    fn rejects_invalid_ldh_labels_and_bare_tld() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let long_label = format!("{}.test", "a".repeat(64));
        for bad in ["-bad.test", "bad-.test", "test", long_label.as_str()] {
            let request = request_for(
                &format!("req-{bad}"),
                Profile::MtcTlsServer,
                &[bad],
                &[bad],
                None,
            );
            let err = issuer
                .issue(&Client::v0(), "ra-1", &request, NOW)
                .expect_err(bad);
            assert_policy(&err, CAA_UNSUPPORTED);
        }
        assert_eq!(issuer.log().size(), 0);
    }

    #[test]
    fn good_request_is_logged_once_and_conflicts_on_a_different_body() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let request = request_for(
            "req-ok",
            Profile::MtcTlsServer,
            &["mtc.example.test"],
            &["mtc.example.test"],
            None,
        );
        let issued = issuer
            .issue(&Client::v0(), "ra-1", &request, NOW)
            .expect("issue");
        assert_eq!(issued.index, 0);
        assert_eq!(issued.serial, format_serial(1u64 << 48));
        assert_eq!(issued.state, IssuanceState::Logged);
        assert_eq!(issued.log_number, 1);
        assert_eq!(issued.not_before, NOW);
        assert_eq!(issued.not_after, NOW + SEVEN_DAYS_INCLUSIVE);
        assert_eq!(issuer.log().size(), 1);

        let encoded = issuer.log().entry(0).expect("entry");
        let decoded = mtc::MtcLogEntry::decode(&encoded).expect("decode");
        assert!(decoded.extensions.is_empty());
        assert!(matches!(decoded.body, mtc::MtcLogEntryBody::Tbs(_)));

        let row = issuer
            .status_for_client("ra-1", &issued.issuance_id)
            .expect("status");
        assert_eq!(row.state, IssuanceState::Logged);
        assert_eq!(row.serial, issued.serial);
        assert_eq!(row.certificate_pem, None);
        assert!(matches!(
            issuer.status_for_client("other-ra", &issued.issuance_id),
            Err(IssueError::NotFound)
        ));

        let again = issuer
            .issue(&Client::v0(), "ra-1", &request, NOW)
            .expect("replay");
        assert_eq!(again.issuance_id, issued.issuance_id);
        assert_eq!(again.serial, issued.serial);
        assert_eq!(issuer.log().size(), 1);

        let mut other = request.clone();
        other.identifiers[0].value = "other.example.test".to_owned();
        let conflict = issuer
            .issue(&Client::v0(), "ra-1", &other, NOW)
            .expect_err("conflict");
        assert_eq!(conflict.http_status(), 409);
        assert_eq!(conflict.problem_type(), PROBLEM_CONFLICT);
        assert_eq!(issuer.log().size(), 1);
        assert_private(&dir.path().join("ca.db"));
    }

    #[test]
    fn restart_completes_the_same_intent_on_either_side_of_append() {
        for appended in [false, true] {
            let storage = tempfile::tempdir().expect("temp");
            let dir = storage.path();
            let mut issuer = open_issuer(dir);
            let db = dir.join("ca.db");
            let log = dir.join("log");
            let conn = rusqlite::Connection::open(&db).expect("db");
            // Inject an I/O failure before the size commit, or a DB failure just after it.
            if appended {
                conn.execute_batch("CREATE TRIGGER interrupt BEFORE DELETE ON append_intent BEGIN SELECT RAISE(ABORT, 'interrupted'); END;").expect("trigger");
            } else {
                std::fs::create_dir(log.join("size")).expect("block size commit");
            }
            let request = request_for(
                "retry",
                Profile::MtcTlsServer,
                &["a.test"],
                &["a.test"],
                None,
            );
            assert!(issuer.issue(&Client::v0(), "ra-1", &request, NOW).is_err());
            let id: String = conn
                .query_row("SELECT issuance_id FROM append_intent", [], |r| r.get(0))
                .expect("durable intent");
            assert!(matches!(issuer.status(&id), Err(IssueError::NotFound)));
            assert_eq!(issuer.log.size(), u64::from(appended));
            drop(issuer);
            if appended {
                conn.execute_batch("DROP TRIGGER interrupt")
                    .expect("remove trigger");
            } else {
                std::fs::remove_dir(log.join("size")).expect("unblock size commit");
            }
            let signer = SoftwareSigner::open(SignerRole::CaCosigner, &dir.join("cosigner.pem"))
                .expect("signer");
            let mut recovered = Issuer::open(&log, &signer, &db).expect("reconcile");
            let replay = recovered
                .issue(&Client::v0(), "ra-1", &request, NOW + 1)
                .expect("same request");
            assert_eq!(replay.issuance_id, id);
            assert_eq!(replay.serial, format_serial(1 << 48));
            assert_eq!(recovered.log.size(), 1);
            assert!(recovered.store.pending_append().expect("intent").is_none());
            drop(recovered);
            conn.execute("DELETE FROM issuances", [])
                .expect("simulate legacy orphan");
            assert!(matches!(
                Issuer::open(&log, &signer, &db),
                Err(IssueError::Log(LogError::Diverged))
            ));
        }
    }

    #[test]
    fn outside_namespace_is_not_appended() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let client = Client {
            kid: "ra-1".to_owned(),
            profiles: vec![Profile::MtcTlsServer],
            namespace_suffix: ".lab.test".to_owned(),
        };
        let request = request_for(
            "req-ns",
            Profile::MtcTlsServer,
            &["other.test"],
            &["other.test"],
            None,
        );
        let err = issuer
            .issue(&client, "ra-1", &request, NOW)
            .expect_err("namespace");
        assert_policy(&err, NAMESPACE);
        assert_eq!(issuer.log().size(), 0);
    }

    #[test]
    fn wrong_client_does_not_append() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let request = IssueRequest {
            request_id: "req-kid".to_owned(),
            profile: Profile::MtcTlsServer,
            csr: "aa".to_owned(),
            identifiers: Vec::new(),
            validity_hint: ValidityHint::default(),
        };
        let err = issuer
            .issue(&Client::v0(), "other", &request, NOW)
            .expect_err("kid");
        assert_policy(&err, WRONG_CLIENT);
        assert_eq!(issuer.log().size(), 0);
    }

    #[test]
    fn reopens_historical_four_extension_entry_without_aki() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pem = dir.path().join("cosigner.pem");
        let key = MlDsaKey::generate(MlDsaLevel::L44).expect("generate");
        key.write_pem_file(&pem).expect("write pem");
        let signer = SoftwareSigner::open(SignerRole::CaCosigner, &pem).expect("signer");
        let log_dir = dir.path().join("log");
        let db_path = dir.path().join("ca.db");
        let request = request_for(
            "req-legacy",
            Profile::MtcTlsServer,
            &["legacy.example.test"],
            &["legacy.example.test"],
            None,
        );
        let (csr_der, csr) = proof_of_possession(&request.csr).expect("pop");
        let ca_id = TrustAnchorId::from_dotted(CA_ANCHOR).expect("ca id");
        let spki = &csr.info.public_key;
        let hash = spki_sha256(spki).expect("spki hash");
        let legacy_entry = MtcLogEntry {
            extensions: Vec::new(),
            body: MtcLogEntryBody::Tbs(Box::new(TbsCertificateLogEntry {
                version: Version::V3,
                issuer: ca_id.distinguished_name().expect("dn"),
                validity: Validity::new(
                    x509_time(NOW).expect("nb"),
                    x509_time(NOW + SEVEN_DAYS_INCLUSIVE).expect("na"),
                ),
                subject: Name::default(),
                subject_public_key_algorithm: spki.algorithm.clone(),
                subject_public_key_info_hash: OctetString::new(hash.as_slice()).expect("os"),
                issuer_unique_id: None,
                subject_unique_id: None,
                // Pre-AKI 4-extension layout.
                extensions: Some(
                    mtc::subscriber_extensions(&["legacy.example.test".to_owned()]).expect("exts"),
                ),
            })),
        };
        let legacy_bytes = legacy_entry.encode().expect("encode");
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("open log");
        let appended = log.append(&legacy_entry).expect("append");
        drop(log);
        let mut store = Store::open(&db_path).expect("open store");
        let entry_digest = digest(&SHA256, &legacy_bytes);
        let body_hash = body_sha256(&request).expect("body hash");
        let identifiers_json = serde_json::to_string(&request.identifiers).expect("json");
        let serial = format_serial(appended.serial);
        store
            .reserve(
                &NewIssuance {
                    issuance_id: "legacy-id",
                    client_kid: "ra-1",
                    request_id: &request.request_id,
                    body_sha256: &body_hash,
                    profile: request.profile.as_str(),
                    serial: &serial,
                    log_number: i64::from(crate::LOG_NUMBER),
                    log_index: 0,
                    csr_der: &csr_der,
                    identifiers_json: &identifiers_json,
                    not_before: i64::try_from(NOW).expect("i64"),
                    not_after: i64::try_from(NOW + SEVEN_DAYS_INCLUSIVE).expect("i64"),
                    created_at: i64::try_from(NOW).expect("i64"),
                    entry_sha256: entry_digest.as_ref(),
                },
                &legacy_bytes,
            )
            .expect("reserve");
        store.finish_append().expect("finish");
        drop(store);

        // Issuer::open must succeed on the historical 4-extension entry instead of
        // regenerating from the current 5-extension AKI template.
        let reopened = Issuer::open(&log_dir, &signer, &db_path).expect("reopen");
        assert_eq!(reopened.log().size(), 1);
        assert_eq!(reopened.status("legacy-id").expect("row").serial, serial);
    }

    #[test]
    fn rejects_blocked_infrastructure_spki_and_bad_field_lengths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let infra_key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("infra key");
        let infra_params =
            CertificateParams::new(vec!["mtc.example.test".to_owned()]).expect("params");
        let infra_csr = infra_params.serialize_request(&infra_key).expect("csr");
        let parsed = CertReq::from_der(infra_csr.der()).expect("parse csr");
        let infra_spki = parsed.info.public_key.to_der().expect("spki der");
        issuer.block_spkis([infra_spki]);

        let blocked_req = IssueRequest {
            request_id: "req-infra".to_owned(),
            profile: Profile::MtcTlsServer,
            csr: URL_SAFE_NO_PAD.encode(infra_csr.der()),
            identifiers: vec![Identifier {
                kind: "dns".to_owned(),
                value: "mtc.example.test".to_owned(),
                validation: Validation {
                    method: "http-01".to_owned(),
                    validated_at: NOW,
                },
            }],
            validity_hint: ValidityHint::default(),
        };
        let err = issuer
            .issue(&Client::v0(), "ra-1", &blocked_req, NOW)
            .expect_err("blocked spki");
        assert_eq!(err.detail(), Some(FORBIDDEN_KEY));
        assert_eq!(issuer.log().size(), 0);

        // Empty and oversized request_id are rejected before SQLite lookup.
        let mut empty_id = blocked_req.clone();
        empty_id.request_id.clear();
        assert_eq!(
            issuer
                .issue(&Client::v0(), "ra-1", &empty_id, NOW)
                .expect_err("empty request_id")
                .detail(),
            Some(REQUEST_ID)
        );
        let mut huge_id = blocked_req.clone();
        huge_id.request_id = "a".repeat(MAX_REQUEST_ID_LEN + 1);
        assert_eq!(
            issuer
                .issue(&Client::v0(), "ra-1", &huge_id, NOW)
                .expect_err("huge request_id")
                .detail(),
            Some(REQUEST_ID)
        );

        // Oversized CSR rejected before base64 decoding.
        let mut huge_csr = blocked_req;
        huge_csr.request_id = "req-huge-csr".to_owned();
        huge_csr.csr = "A".repeat(MAX_CSR_B64_LEN + 1);
        assert_eq!(
            issuer
                .issue(&Client::v0(), "ra-1", &huge_csr, NOW)
                .expect_err("huge csr")
                .detail(),
            Some(POP_FAILED)
        );
        assert_eq!(issuer.log().size(), 0);
    }

    #[test]
    fn new_uuid_v4_is_valid_rfc9562_v4_and_unique() {
        let first = new_uuid_v4().expect("uuid 1");
        let second = new_uuid_v4().expect("uuid 2");
        assert_ne!(first, second);
        for id in [&first, &second] {
            let parts: Vec<&str> = id.split('-').collect();
            assert_eq!(parts.len(), 5, "{id}");
            assert_eq!(
                parts.iter().map(|part| part.len()).collect::<Vec<_>>(),
                vec![8, 4, 4, 4, 12],
                "{id}"
            );
            assert!(
                parts
                    .iter()
                    .all(|part| part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
                "{id}"
            );
            assert!(parts[2].starts_with('4'), "version nibble: {id}");
            assert!(
                matches!(parts[3].as_bytes().first(), Some(b'8' | b'9' | b'a' | b'b')),
                "variant nibble: {id}"
            );
        }
    }
}
