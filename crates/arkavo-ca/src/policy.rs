//! Issuance policy applied after the COSE envelope verifies and before any append.
//!
//! A refusal is synchronous: the log size does not change and no `issuances` row is written.
//! The same `request_id` can be tried again with a different body. Once a row exists, a
//! different body is a conflict and is not appended.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arkavo_ca_api::keys::pem_encode;
use arkavo_ca_api::{
    Identifier, IssuanceState, IssueRequest, MlDsaPublicKey, Profile, Validation, ValidityHint,
    format_serial,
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

use crate::caa::{CaaVerdict, CaaVerdicts};
use crate::hwm::HighWaterMarkStore;
use crate::identity::CaIdentity;
use crate::log::{AllocatedLandmark, Checkpoint, IssuanceLog, LandmarkInclusion, LogError};
use crate::mirror::{MirrorCheckpoint, MirrorStartupCheck};
use crate::signer::Signer;
use crate::store::{NewIssuance, Store};
use mtc::{
    CQRP_MAX_ACTIVE_LANDMARKS, ID_CABF_DV, LandmarkDocument, MAX_ENTRY_LEN, MtcLogEntry,
    MtcLogEntryBody, MtcProof, SubscriberCertificate, TbsCertificateLogEntry, TrustAnchorId,
    evaluate_inclusion, require_ml_dsa, spki_sha256,
};

/// Policy refusal (`urn:arkavo:ca:error:policy`).
pub const PROBLEM_POLICY: &str = "urn:arkavo:ca:error:policy";
/// Same client and `request_id`, different body, after a row exists.
pub const PROBLEM_CONFLICT: &str = "urn:arkavo:ca:error:conflict";
/// No `issuances` row for this id.
pub const PROBLEM_NOT_FOUND: &str = "urn:arkavo:ca:error:not-found";

/// Identifier is not a lower-case LDH `dns` name, or is outside `.test` while no CAA
/// issuer domain is configured.
pub const CAA_UNSUPPORTED: &str = "caa-unsupported";
/// CAA (RFC 8659) for a name outside `.test` does not authorize this CA's issuer domain,
/// or carries an unknown critical property.
pub const CAA_FORBIDDEN: &str = "caa-forbidden";
/// CAA for a name outside `.test` could not be determined (timeout, `SERVFAIL`, malformed
/// or truncated reply). Fail closed.
pub const CAA_LOOKUP_FAILED: &str = "caa-lookup-failed";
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
/// `validated_at` is outside the acceptance window, or the validation method is not allowed.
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

/// Reserved synthetic `client_kid` marking historical SQLite rows reconstructed
/// from verified mirror entry tiles during DR tail recovery. Never valid as an
/// external RA client `kid`.
pub const RECOVERED_CLIENT_KID: &str = "__mirror_recovered__";

/// Supported ACME domain-control validation methods accepted by CA policy
/// (RFC 8555 §§8.3–8.4, RFC 8737).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValidationMethod {
    /// RFC 8555 §8.3 HTTP-01 validation.
    Http01,
    /// RFC 8555 §8.4 DNS-01 validation.
    Dns01,
    /// RFC 8737 TLS-ALPN-01 validation.
    TlsAlpn01,
}

impl ValidationMethod {
    /// All supported DCV methods enabled by default.
    pub const ALL: [Self; 3] = [Self::Http01, Self::Dns01, Self::TlsAlpn01];

    /// Strict wire name (`http-01`, `dns-01`, `tls-alpn-01`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::Dns01 => "dns-01",
            Self::TlsAlpn01 => "tls-alpn-01",
        }
    }

    /// Parses a strict lowercase DCV method token; rejects empty, uppercase,
    /// padded, or unrecognized strings.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "http-01" => Some(Self::Http01),
            "dns-01" => Some(Self::Dns01),
            "tls-alpn-01" => Some(Self::TlsAlpn01),
            _ => None,
        }
    }
}

impl std::fmt::Display for ValidationMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of an issuance's optional landmark-relative MTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandmarkState {
    /// Unexpired issuance awaiting a covering cosigned landmark.
    Pending,
    /// Landmark-relative MTC has been assembled and persisted.
    Issued,
    /// Issuance expired before a covering landmark was allocated.
    Expired,
}

/// Configured RA client policy. Default policy is [`Client::v0`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    /// COSE `kid`.
    pub kid: String,
    /// Profiles this client may request.
    pub profiles: Vec<Profile>,
    /// Allowed DNS suffixes, each including a leading dot, such as `[".test"]` or
    /// `[".corp.internal", ".arkavo.net"]`. Names must be strictly below at least one
    /// suffix. Public suffixes outside `.test` require CAA (see
    /// [`validate_namespace_suffix_with_private`]).
    pub namespace_suffixes: Vec<String>,
    /// Explicit opt-in allowing private enterprise suffixes (such as `.internal`,
    /// `.corp.internal`) without public RFC 8659 CAA lookups. Public suffixes on the
    /// same client still enforce fail-closed RFC 8659 CAA.
    pub private_namespace: bool,
    /// DCV methods permitted for this client (strict allowlist).
    pub allowed_validation_methods: Vec<ValidationMethod>,
}

impl Client {
    /// The default registration authority policy (`.test`, `http-01`, `dns-01`, `tls-alpn-01`).
    #[must_use]
    pub fn v0() -> Self {
        Self {
            kid: "ra-1".to_owned(),
            profiles: vec![Profile::MtcTlsServer],
            namespace_suffixes: vec![".test".to_owned()],
            private_namespace: false,
            allowed_validation_methods: ValidationMethod::ALL.to_vec(),
        }
    }

    /// Returns `true` if any configured namespace suffix is outside `.test`.
    #[must_use]
    pub fn issues_outside_test(&self) -> bool {
        self.namespace_suffixes
            .iter()
            .any(|suffix| !namespace_is_test(suffix))
    }

    /// Returns `true` if any configured namespace suffix requires RFC 8659 CAA.
    #[must_use]
    pub fn requires_caa(&self) -> bool {
        self.namespace_suffixes
            .iter()
            .any(|suffix| !namespace_bypasses_caa(suffix, self.private_namespace))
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
    /// Absent until a standalone certificate is assembled.
    pub certificate_pem: Option<String>,
    /// Absent until a covering cosigned landmark exists and a landmark-relative
    /// certificate is assembled.
    pub landmark_certificate_pem: Option<String>,
    /// Lifecycle state of landmark-relative certificate assembly.
    pub landmark_state: LandmarkState,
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
    /// The configured CA anchor is outside its validity period, or has less
    /// than the one-hour minimum certificate lifetime left.
    #[error("CA anchor is not valid for new issuance")]
    InactiveAnchor,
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
            Self::InactiveAnchor => 503,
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
            Self::InactiveAnchor => "urn:arkavo:ca:error:inactive-anchor",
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
    ca_validity: std::ops::RangeInclusive<u64>,
    blocked_spkis: Vec<Vec<u8>>,
    max_active_landmarks: usize,
}

struct Decision {
    csr_der: Vec<u8>,
    entry: MtcLogEntry,
    not_before: u64,
    not_after: u64,
}

struct PreparedRecoveredRow {
    issuance_id: String,
    request_id: String,
    digest_bytes: [u8; 32],
    serial: String,
    log_number: i64,
    log_index: i64,
    identifiers_json: String,
    not_before: i64,
    not_after: i64,
}

fn prepare_recovered_row(
    log_number: u16,
    index: u64,
    raw: &[u8],
    decoded: &MtcLogEntry,
    issuer_dn: &Name,
) -> Result<PreparedRecoveredRow, IssueError> {
    let MtcLogEntryBody::Tbs(tbs) = &decoded.body else {
        return Err(LogError::Diverged.into());
    };
    if tbs.issuer != *issuer_dn {
        return Err(LogError::Diverged.into());
    }
    let not_before = tbs.validity.not_before.to_unix_duration().as_secs();
    let not_after = tbs.validity.not_after.to_unix_duration().as_secs();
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
    let mut identifiers = Vec::with_capacity(san.0.len());
    for name in &san.0 {
        let GeneralName::DnsName(dns) = name else {
            return Err(LogError::Diverged.into());
        };
        identifiers.push(Identifier {
            kind: "dns".to_owned(),
            value: dns.as_str().to_owned(),
            validation: Validation {
                method: "recovered".to_owned(),
                validated_at: not_before,
            },
        });
    }
    let identifiers_json = serde_json::to_string(&identifiers).map_err(|_| IssueError::Encoding)?;
    let entry_digest = digest(&SHA256, raw);
    let mut digest_bytes = [0u8; 32];
    digest_bytes.copy_from_slice(entry_digest.as_ref());
    let serial = format_serial(mtc::pack_serial(log_number, index).map_err(|_| LogError::Serial)?);
    let issuance_id = format!("recovered-{log_number}-{index}");
    let request_id = format!("recovered-{log_number}-{index}");
    let log_index_i64 = i64::try_from(index).map_err(|_| IssueError::Encoding)?;
    let not_before_i64 = i64::try_from(not_before).map_err(|_| IssueError::Encoding)?;
    let not_after_i64 = i64::try_from(not_after).map_err(|_| IssueError::Encoding)?;
    Ok(PreparedRecoveredRow {
        issuance_id,
        request_id,
        digest_bytes,
        serial,
        log_number: i64::from(log_number),
        log_index: log_index_i64,
        identifiers_json,
        not_before: not_before_i64,
        not_after: not_after_i64,
    })
}

impl Issuer {
    /// Opens the log (with default documentation-PEN test identity) and SQLite index
    /// (WAL, mode `0600`).
    ///
    /// # Errors
    ///
    /// Fails when the log or the database cannot be opened.
    pub fn open(log_dir: &Path, signer: &dyn Signer, db_path: &Path) -> Result<Self, IssueError> {
        Self::open_with_identity(
            log_dir,
            signer,
            db_path,
            CaIdentity::documentation_default(),
        )
    }

    /// Opens the log with an explicit validated [`CaIdentity`] and the SQLite index
    /// (WAL, mode `0600`).
    ///
    /// # Errors
    ///
    /// Fails when the log or the database cannot be opened, or existing rows do
    /// not match `identity`.
    pub fn open_with_identity(
        log_dir: &Path,
        signer: &dyn Signer,
        db_path: &Path,
        identity: CaIdentity,
    ) -> Result<Self, IssueError> {
        Self::open_with_identity_and_hwm(log_dir, signer, db_path, identity, None)
    }

    /// Opens the log with an explicit validated [`CaIdentity`], an optional
    /// external fenced [`HighWaterMarkStore`], and the SQLite index (`0600`).
    ///
    /// # Errors
    ///
    /// Fails closed if the log, database, external HWM fencing, or rollback
    /// verification fails.
    pub fn open_with_identity_and_hwm(
        log_dir: &Path,
        signer: &dyn Signer,
        db_path: &Path,
        identity: CaIdentity,
        hwm_store: Option<Arc<dyn HighWaterMarkStore>>,
    ) -> Result<Self, IssueError> {
        Self::open_with_identity_and_startup(
            log_dir, signer, db_path, identity, hwm_store, false, None,
        )
    }

    /// Two-phase startup open: opens and verifies local log + SQLite, runs
    /// read-only HWM preflight and startup mirror reconciliation BEFORE
    /// acquiring the external HWM fence, and only then claims the fencing
    /// lease. A stale standby or misconfigured startup therefore never fences
    /// out a healthy active primary.
    ///
    /// # Errors
    ///
    /// Fails closed if local state, HWM preflight, mirror reconciliation, or
    /// fencing acquisition fails.
    pub fn open_with_identity_and_startup(
        log_dir: &Path,
        signer: &dyn Signer,
        db_path: &Path,
        identity: CaIdentity,
        hwm_store: Option<Arc<dyn HighWaterMarkStore>>,
        allow_hwm_bootstrap: bool,
        mirror_check: Option<&MirrorStartupCheck>,
    ) -> Result<Self, IssueError> {
        let log = IssuanceLog::open_local_unattached(log_dir, signer, identity)?;
        let mut issuer = Self::finish_open(log, signer, db_path)?;

        // Phase 1: read-only HWM preflight and mirror reconciliation (no fence claimed).
        let preflight_hwm = if let Some(store) = hwm_store.as_deref() {
            issuer.log.preflight_hwm_read(store, allow_hwm_bootstrap)?
        } else {
            None
        };
        match mirror_check {
            Some(MirrorStartupCheck::Verified(mirror_cp)) => {
                issuer.verify_against_mirror_checkpoint(mirror_cp)?;
                if let Some(hwm) = preflight_hwm.as_ref()
                    && hwm.size == mirror_cp.size
                    && hwm.root != mirror_cp.hash.0
                {
                    return Err(LogError::RollbackDetected(
                        "external high-water mark diverges from mirror checkpoint",
                    )
                    .into());
                }
            }
            Some(MirrorStartupCheck::NoCheckpointPublished) => {
                issuer.verify_mirror_monitor_empty()?;
                if preflight_hwm.as_ref().is_some_and(|hwm| hwm.size > 0) {
                    return Err(LogError::RollbackDetected(
                        "mirror monitor returned 404 Not Found but external high-water mark is non-zero",
                    )
                    .into());
                }
            }
            None => {}
        }

        // Phase 2: acquire the fencing token and re-verify against the leased HWM.
        if let Some(store) = hwm_store {
            issuer.log.attach_fenced_hwm(store, allow_hwm_bootstrap)?;
            match mirror_check {
                Some(MirrorStartupCheck::Verified(mirror_cp)) => {
                    issuer.verify_against_mirror_checkpoint(mirror_cp)?;
                }
                Some(MirrorStartupCheck::NoCheckpointPublished) => {
                    issuer.verify_mirror_monitor_empty()?;
                }
                None => {}
            }
        } else {
            issuer.log.discard_uncommitted_landmark_intent();
        }
        Ok(issuer)
    }

    fn finish_open(
        log: IssuanceLog,
        signer: &dyn Signer,
        db_path: &Path,
    ) -> Result<Self, IssueError> {
        let (issuer, _) = Self::finish_open_with_mode(log, signer, db_path, false)?;
        Ok(issuer)
    }

    fn finish_open_with_mode(
        log: IssuanceLog,
        signer: &dyn Signer,
        db_path: &Path,
        allow_missing_sqlite_tail: bool,
    ) -> Result<(Self, u64), IssueError> {
        let store = Store::open(db_path)?;
        let mut issuer = Self {
            log,
            store,
            ca_validity: 0..=u64::MAX,
            blocked_spkis: vec![signer.public_key().spki_der()],
            max_active_landmarks: CQRP_MAX_ACTIVE_LANDMARKS,
        };
        let log_number = issuer.log.identity().log_number();
        let ca_id = issuer.log.identity().ca_trust_anchor_id().clone();
        let pending = issuer.store.pending_append()?;
        let mut count = 0;
        issuer.store.check_rows(|row| {
            let serial = mtc::pack_serial(log_number, count).map_err(|_| LogError::Diverged)?;
            if row.index != count
                || row.log_number != log_number
                || row.serial != format_serial(serial)
            {
                return Err(LogError::Diverged.into());
            }
            let stored = match &pending {
                Some((index, bytes)) if *index == count => bytes.clone(),
                _ => issuer.log.entry(count)?,
            };
            verify_stored_row(&row, &stored, &ca_id)?;
            count += 1;
            Ok(())
        })?;
        if let Some((index, _)) = pending {
            if index.checked_add(1) != Some(count) {
                return Err(LogError::Diverged.into());
            }
            issuer.recover_append()?;
        }
        if allow_missing_sqlite_tail {
            if count > issuer.log.size() {
                return Err(LogError::Diverged.into());
            }
        } else if count != issuer.log.size() {
            return Err(LogError::Diverged.into());
        }
        if issuer.store.mirror_cosigned_size()? > issuer.log.checkpoint_size() {
            return Err(LogError::Diverged.into());
        }
        Ok((issuer, count))
    }

    /// Verifies on startup that the local log has not rolled back behind a
    /// verified mirror checkpoint (`local_size >= mirror_size` and matching root).
    ///
    /// # Errors
    ///
    /// Fails closed with [`LogError::RollbackDetected`] on rollback or divergence.
    pub fn verify_against_mirror_checkpoint(
        &self,
        mirror_checkpoint: &MirrorCheckpoint,
    ) -> Result<(), IssueError> {
        self.log
            .verify_against_mirror_checkpoint(mirror_checkpoint.size, mirror_checkpoint.hash)?;
        Ok(())
    }

    /// Verifies that a `404 Not Found` response from a configured mirror
    /// monitor is only accepted for a brand-new log with no CA-signed
    /// checkpoint, no non-zero external HWM, and no recorded mirror-cosigned size.
    ///
    /// # Errors
    ///
    /// Fails closed with [`LogError::RollbackDetected`] if any checkpoint has
    /// already been signed or cosigned.
    pub fn verify_mirror_monitor_empty(&self) -> Result<(), IssueError> {
        self.log.verify_mirror_monitor_empty()?;
        if self.store.mirror_cosigned_size()? > 0 {
            return Err(LogError::RollbackDetected(
                "mirror monitor returned 404 Not Found but SQLite records a prior mirror checkpoint",
            )
            .into());
        }
        Ok(())
    }

    /// Explicitly recovers a stale local log and SQLite index up to a verified
    /// `mirror_checkpoint` using verified entry bytes fetched from mirror tiles.
    ///
    /// Also repairs any SQLite index gap (`sql_count < target_size`, including a
    /// crash between committing the log tail and inserting recovered rows, or an
    /// empty/stale SQLite DB paired with a verified log) using synthetic
    /// [`RECOVERED_CLIENT_KID`] rows.
    ///
    /// Requires a pre-existing non-zero external [`HighWaterMarkStore`] record
    /// proving no CA checkpoint exists beyond `mirror_checkpoint.size`. Every
    /// missing entry, SQLite row field, and the rebuilt Merkle root (at both
    /// `mirror_checkpoint.size` and `hwm.size`) are fully validated in memory
    /// BEFORE claiming the fencing lease or mutating any disk/SQLite state.
    ///
    /// # Errors
    ///
    /// Returns [`IssueError`] on rollback proof failure, divergence, or I/O error.
    pub fn recover_tail_from_mirror_entries(
        log_dir: &Path,
        signer: &dyn Signer,
        db_path: &Path,
        identity: CaIdentity,
        hwm_store: Arc<dyn HighWaterMarkStore>,
        mirror_checkpoint: &MirrorCheckpoint,
        missing_entries: &[Vec<u8>],
    ) -> Result<Self, IssueError> {
        // Phase 1: open local state (allowing an unindexed log tail left by a
        // crash between committing the log tail and inserting the SQLite batch)
        // and validate HWM + entries strictly in memory without acquiring the
        // fencing lease or writing any bytes to disk.
        let log = IssuanceLog::open_local_unattached(log_dir, signer, identity)?;
        let (mut issuer, sql_count) = Self::finish_open_with_mode(log, signer, db_path, true)?;
        let preflight_hwm = issuer.log.preflight_tail_recovery(
            hwm_store.as_ref(),
            mirror_checkpoint.size,
            mirror_checkpoint.hash,
        )?;
        let start_size = issuer.log.size();
        let decoded_tail = if start_size < mirror_checkpoint.size {
            issuer.log.verify_recovered_tail_in_memory(
                signer,
                missing_entries,
                mirror_checkpoint.size,
                mirror_checkpoint.hash,
                &mirror_checkpoint.ca_note,
                &preflight_hwm,
            )?
        } else {
            issuer.verify_against_mirror_checkpoint(mirror_checkpoint)?;
            Vec::new()
        };

        let log_number = issuer.log.identity().log_number();
        let ca_id = issuer.log.identity().ca_trust_anchor_id().clone();
        let issuer_dn = ca_id.distinguished_name().map_err(|_| LogError::Diverged)?;
        let target_size = start_size.max(mirror_checkpoint.size);
        let missing_sql_count = usize::try_from(target_size.saturating_sub(sql_count))
            .map_err(|_| IssueError::Encoding)?;
        let mut prepared = Vec::with_capacity(missing_sql_count);

        // First reconstruct any rows already committed to the log but missing
        // from SQLite (e.g. crash between `adopt_recovered_mirror_tail` and
        // `insert_recovered_batch`).
        for index in sql_count..start_size {
            let raw = issuer.log.entry(index)?;
            let decoded = MtcLogEntry::decode(&raw).map_err(|_| LogError::Diverged)?;
            prepared.push(prepare_recovered_row(
                log_number, index, &raw, &decoded, &issuer_dn,
            )?);
        }
        // Then prepare rows for the newly fetched mirror tail entries.
        for (offset, (raw, decoded)) in missing_entries.iter().zip(&decoded_tail).enumerate() {
            let index = start_size
                .checked_add(offset as u64)
                .ok_or(IssueError::Encoding)?;
            prepared.push(prepare_recovered_row(
                log_number, index, raw, decoded, &issuer_dn,
            )?);
        }

        // Phase 2: claim the fencing lease, commit the verified log tail (if
        // needed), and strictly insert all missing recovered SQLite rows
        // (`sql_count..target_size`) + `mirror_state` in ONE transaction.
        issuer.log.attach_fenced_hwm_for_tail_recovery(
            hwm_store,
            &preflight_hwm,
            mirror_checkpoint.size,
            mirror_checkpoint.hash,
        )?;
        if start_size < mirror_checkpoint.size {
            issuer.log.adopt_recovered_mirror_tail(
                signer,
                missing_entries,
                mirror_checkpoint.size,
                mirror_checkpoint.hash,
                &mirror_checkpoint.ca_note,
            )?;
        }
        if !prepared.is_empty() || issuer.store.mirror_cosigned_size()? < mirror_checkpoint.size {
            let rows: Vec<NewIssuance<'_>> = prepared
                .iter()
                .map(|row| NewIssuance {
                    issuance_id: &row.issuance_id,
                    client_kid: RECOVERED_CLIENT_KID,
                    request_id: &row.request_id,
                    body_sha256: &row.digest_bytes,
                    profile: Profile::MtcTlsServer.as_str(),
                    serial: &row.serial,
                    log_number: row.log_number,
                    log_index: row.log_index,
                    csr_der: &[],
                    identifiers_json: &row.identifiers_json,
                    not_before: row.not_before,
                    not_after: row.not_after,
                    created_at: row.not_before,
                    entry_sha256: &row.digest_bytes,
                })
                .collect();
            issuer
                .store
                .insert_recovered_batch(&rows, mirror_checkpoint.size)?;
        }
        Ok(issuer)
    }

    /// Loads active `(kid, jti, retain_until)` replay-guard entries from SQLite
    /// and prunes expired rows.
    ///
    /// # Errors
    ///
    /// Fails if SQLite cannot be read or updated.
    pub fn load_active_replays(&self, now: u64) -> Result<Vec<(String, String, u64)>, IssueError> {
        self.store.load_active_replays(now)
    }

    /// Persists an active `(kid, jti, retain_until)` replay-guard entry in SQLite.
    /// Returns `Ok(false)` if `(kid, jti)` was already recorded.
    ///
    /// # Errors
    ///
    /// Fails if SQLite cannot be updated.
    pub fn record_replay(
        &self,
        kid: &str,
        jti: &str,
        retain_until: u64,
        now: u64,
    ) -> Result<bool, IssueError> {
        self.store.record_replay(kid, jti, retain_until, now)
    }

    /// Validated CA/mirror identity and log number bound to this issuer.
    #[must_use]
    pub fn identity(&self) -> &CaIdentity {
        self.log.identity()
    }

    /// Verifies SQLite connectivity and that the issuance log handle is healthy.
    ///
    /// # Errors
    ///
    /// Fails if the log handle is poisoned or SQLite cannot answer a health query.
    pub fn health_check(&self) -> Result<(), IssueError> {
        if self.log.is_poisoned() {
            return Err(LogError::Diverged.into());
        }
        self.store.health_check()
    }

    /// Oldest `created_at` (Unix seconds) among rows currently in `state = 'logged'`.
    ///
    /// # Errors
    ///
    /// Fails if SQLite cannot be read.
    pub fn oldest_logged_created_at(&self) -> Result<Option<u64>, IssueError> {
        self.store.oldest_logged_created_at()
    }

    /// Flushes and truncates the SQLite WAL cleanly during graceful shutdown.
    ///
    /// # Errors
    ///
    /// Fails if the WAL checkpoint cannot complete cleanly.
    pub fn checkpoint_wal(&self) -> Result<(), IssueError> {
        self.store.checkpoint_wal()
    }

    /// Sets the active/7-day landmark cap (`1..=CQRP_MAX_ACTIVE_LANDMARKS`).
    ///
    /// # Errors
    ///
    /// Fails if `max` is zero or exceeds [`CQRP_MAX_ACTIVE_LANDMARKS`].
    pub fn set_max_active_landmarks(&mut self, max: usize) -> Result<(), IssueError> {
        if max == 0 || max > CQRP_MAX_ACTIVE_LANDMARKS {
            return Err(LogError::Refused.into());
        }
        self.max_active_landmarks = max;
        Ok(())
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

    pub(crate) fn set_ca_validity(&mut self, validity: std::ops::RangeInclusive<u64>) {
        self.ca_validity = validity;
    }

    /// True while the CA anchor is valid at `now` and still has at least the
    /// minimum certificate lifetime (one hour) left, so a request can be issued.
    pub(crate) fn anchor_can_issue(&self, now: u64) -> bool {
        self.ca_validity.contains(&now)
            && now
                .checked_add(HOUR)
                .is_some_and(|end| self.ca_validity.contains(&end))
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
        self.issue_with_caa(client, kid, request, now, &CaaVerdicts::disabled())
    }

    /// [`Issuer::issue`] with CAA verdicts resolved by the caller before taking the issuer
    /// lock (see [`caa_lookup_names`]).
    ///
    /// With [`CaaVerdicts::disabled`] this is exactly [`Issuer::issue`]: names outside
    /// `.test` are `caa-unsupported`. When enabled, such a name must also be under the
    /// client suffix and have a [`CaaVerdict::Permitted`] verdict; otherwise the refusal is
    /// `caa-forbidden` or `caa-lookup-failed` (a missing verdict counts as a failed lookup).
    ///
    /// # Errors
    ///
    /// As [`Issuer::issue`].
    pub fn issue_with_caa(
        &mut self,
        client: &Client,
        kid: &str,
        request: &IssueRequest,
        now: u64,
        caa: &CaaVerdicts,
    ) -> Result<LoggedIssuance, IssueError> {
        if kid != client.kid {
            return Err(policy(WRONG_CLIENT));
        }
        if !valid_request_id(&request.request_id) {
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
        // Preserve idempotent retrieval even after the anchor expires.
        if !self.anchor_can_issue(now) {
            return Err(IssueError::InactiveAnchor);
        }
        let ca_id = self.log.identity().ca_trust_anchor_id().clone();
        let log_number = self.log.identity().log_number();
        let decision = evaluate(
            client,
            request,
            now,
            *self.ca_validity.end(),
            &self.blocked_spkis,
            caa,
            &ca_id,
        )?;
        let not_before = i64::try_from(decision.not_before).map_err(|_| IssueError::Encoding)?;
        let not_after = i64::try_from(decision.not_after).map_err(|_| IssueError::Encoding)?;
        let created_at = i64::try_from(now).map_err(|_| IssueError::Encoding)?;
        let identifiers_json =
            serde_json::to_string(&request.identifiers).map_err(|_| IssueError::Encoding)?;
        let index = self.log.size();
        let log_index = i64::try_from(index).map_err(|_| IssueError::Encoding)?;
        let serial =
            format_serial(mtc::pack_serial(log_number, index).map_err(|_| LogError::Serial)?);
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
                log_number: i64::from(log_number),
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
            log_number,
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

    /// Tree size most recently confirmed cosigned by the mirror.
    ///
    /// # Errors
    ///
    /// Fails if the database cannot be read.
    pub fn mirror_cosigned_size(&self) -> Result<u64, IssueError> {
        self.store.mirror_cosigned_size()
    }

    /// Persists a monotonically advancing mirror-cosigned checkpoint size.
    ///
    /// # Errors
    ///
    /// Fails if `size` exceeds the CA's own committed checkpoint size or SQLite fails.
    pub fn record_mirror_cosigned_size(&self, size: u64) -> Result<(), IssueError> {
        if size > self.log.checkpoint_size() {
            return Err(LogError::Diverged.into());
        }
        self.store.record_mirror_cosigned_size(size)
    }

    /// Builds the strict `mtc-tlog@v0.2.0` `/landmarks` document at `now`.
    ///
    /// # Errors
    ///
    /// Fails if `now == 0` or the persisted landmark history is inconsistent.
    pub fn landmarks_document(&self, now: u64) -> Result<LandmarkDocument, IssueError> {
        Ok(self.log.landmarks_document(now)?)
    }

    /// Transitions expired issuances (`not_after < now`) that never received a
    /// landmark certificate from `pending` to `expired` so they do not stay
    /// indefinitely pending.
    ///
    /// # Errors
    ///
    /// Fails if the database cannot be updated.
    pub fn expire_unlandmarked(&self, now: u64) -> Result<usize, IssueError> {
        self.store.expire_unlandmarked(now)
    }

    /// Issuances currently in `landmark_state = 'pending'`, in log-index order.
    ///
    /// # Errors
    ///
    /// Fails if the database cannot be read.
    pub fn list_pending_landmarks(&self) -> Result<Vec<IssuanceRecord>, IssueError> {
        self.store.list_pending_landmarks()
    }

    /// Allocates the next landmark covering the latest mirror-cosigned tree
    /// size (skipping cleanly when idle) and assembles landmark-relative MTCs
    /// for all newly covered unexpired issuances (`PLANTS-09` §§6.4.1–6.4.4).
    ///
    /// Also transitions any expired issuances that never received a landmark to
    /// [`LandmarkState::Expired`].
    ///
    /// # Errors
    ///
    /// Fails on clock errors, active/7-day cap exhaustion, log divergence, or I/O failure.
    pub fn allocate_landmark(&mut self, now: u64) -> Result<Option<AllocatedLandmark>, IssueError> {
        self.recover_append()?;
        let _ = self.store.expire_unlandmarked(now)?;
        let target_size = self.store.mirror_cosigned_size()?;
        let extra_max_not_after = self.store.max_not_after_before(target_size)?;
        let allocated = self.log.allocate_landmark_at(
            target_size,
            now,
            SEVEN_DAYS_INCLUSIVE,
            self.max_active_landmarks,
            extra_max_not_after,
        );
        // Assembly of rows already covered by an earlier landmark must not wait on a new
        // allocation succeeding (for example under `LandmarkCapReached`).
        let assembled = self.assemble_pending_landmarks(now);
        let allocated = allocated?;
        let _ = assembled?;
        Ok(allocated)
    }

    /// Assembles and persists landmark-relative MTCs for any `issued` unexpired
    /// rows already covered by an allocated landmark, and marks expired rows
    /// that missed a landmark as [`LandmarkState::Expired`].
    ///
    /// # Errors
    ///
    /// Fails if a covered entry cannot be assembled or persisted.
    pub fn assemble_pending_landmarks(&self, now: u64) -> Result<usize, IssueError> {
        let _ = self.store.expire_unlandmarked(now)?;
        let Some(latest) = self.log.latest_landmark() else {
            return Ok(0);
        };
        let pending = self
            .store
            .list_pending_landmarks_before(latest.tree_size, now)?;
        let mut assembled = 0usize;
        for row in pending {
            let Some(inclusion) = self.log.landmark_inclusion(row.index)? else {
                continue;
            };
            if inclusion.landmark.expiry < now || inclusion.landmark.expiry < row.not_after {
                return Err(LogError::Diverged.into());
            }
            let entry_bytes = self.log.entry(row.index)?;
            let pem =
                assemble_landmark_certificate(&entry_bytes, &row, &inclusion, self.log.identity())?;
            self.store.mark_landmark_issued(&row.issuance_id, &pem)?;
            assembled += 1;
        }
        Ok(assembled)
    }
}

fn assemble_landmark_certificate(
    entry_bytes: &[u8],
    row: &IssuanceRecord,
    inclusion: &LandmarkInclusion,
    identity: &CaIdentity,
) -> Result<String, IssueError> {
    if row.log_number != identity.log_number() {
        return Err(IssueError::Encoding);
    }
    let csr = CertReq::from_der(&row.csr_der).map_err(|_| IssueError::Encoding)?;
    let ca_id = identity.ca_trust_anchor_id().clone();
    let logged_entry = MtcLogEntry::decode(entry_bytes).map_err(|_| LogError::Diverged)?;
    let MtcLogEntryBody::Tbs(tbs) = logged_entry.body else {
        return Err(LogError::Diverged.into());
    };
    let certificate = SubscriberCertificate {
        log_number: row.log_number,
        index: row.index,
        issuer: ca_id,
        not_before: x509_time(row.not_before)?,
        not_after: x509_time(row.not_after)?,
        subject: tbs.subject,
        extensions: tbs.extensions.ok_or(IssueError::Encoding)?,
        spki: csr.info.public_key.clone(),
        proof: MtcProof {
            extensions: logged_entry.extensions,
            start: inclusion.start,
            end: inclusion.end,
            inclusion_proof: inclusion.proof.clone(),
            signatures: Vec::new(),
        },
    };
    let reencoded = certificate
        .log_entry()
        .and_then(|entry| entry.encode())
        .map_err(|_| IssueError::Encoding)?;
    if reencoded.as_slice() != entry_bytes {
        return Err(LogError::Diverged.into());
    }
    let leaf = tlog_core::record_hash(entry_bytes);
    let derived =
        evaluate_inclusion(&certificate.proof, row.index, leaf).map_err(|_| LogError::Diverged)?;
    if derived != inclusion.hash {
        return Err(LogError::Diverged.into());
    }
    let der = certificate.to_der().map_err(|_| IssueError::Encoding)?;
    Ok(pem_encode("CERTIFICATE", &der))
}

fn verify_stored_row(
    row: &IssuanceRecord,
    stored: &[u8],
    ca_id: &TrustAnchorId,
) -> Result<(), IssueError> {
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
    let issuer_dn = ca_id.distinguished_name().map_err(|_| LogError::Diverged)?;
    let not_before = x509_time(row.not_before).map_err(|_| LogError::Diverged)?;
    let not_after = x509_time(row.not_after).map_err(|_| LogError::Diverged)?;
    if row.client_kid == RECOVERED_CLIENT_KID
        && row.state == IssuanceState::Issued
        && row.csr_der.is_empty()
        && row.entry_sha256.is_some()
    {
        if tbs.issuer != issuer_dn
            || tbs.validity.not_before != not_before
            || tbs.validity.not_after != not_after
        {
            return Err(LogError::Diverged.into());
        }
    } else {
        let csr = CertReq::from_der(&row.csr_der).map_err(|_| LogError::Diverged)?;
        let spki = &csr.info.public_key;
        let spki_hash = spki_sha256(spki).map_err(|_| LogError::Diverged)?;
        if tbs.issuer != issuer_dn
            || tbs.subject_public_key_algorithm != spki.algorithm
            || tbs.subject_public_key_info_hash.as_bytes() != spki_hash
            || tbs.validity.not_before != not_before
            || tbs.validity.not_after != not_after
        {
            return Err(LogError::Diverged.into());
        }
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
    anchor_not_after: u64,
    blocked_spkis: &[Vec<u8>],
    caa: &CaaVerdicts,
    ca_id: &TrustAnchorId,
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
        if !caa_supported(
            &id.kind,
            &id.value,
            client.private_namespace,
            caa.is_enabled(),
        ) {
            return Err(policy(CAA_UNSUPPORTED));
        }
    }
    if request.identifiers.len() > MAX_NAMES {
        return Err(policy(NAMESPACE));
    }
    for id in &request.identifiers {
        if !in_any_namespace(&id.value, &client.namespace_suffixes) {
            return Err(policy(NAMESPACE));
        }
    }
    for id in &request.identifiers {
        if name_bypasses_caa(&id.value, client.private_namespace) {
            continue;
        }
        match caa.verdict(&id.value) {
            Some(CaaVerdict::Permitted) => {}
            Some(CaaVerdict::Forbidden) => return Err(policy(CAA_FORBIDDEN)),
            Some(CaaVerdict::LookupFailed) | None => return Err(policy(CAA_LOOKUP_FAILED)),
        }
    }
    for id in &request.identifiers {
        if !validation_fresh(&id.validation, &client.allowed_validation_methods, now) {
            return Err(policy(VALIDATION_STALE));
        }
    }
    let (not_before, not_after) = window(&request.validity_hint, now, anchor_not_after)?;
    let names = unique_names(&request.identifiers);
    let entry = build_entry(&csr.info.public_key, &names, not_before, not_after, ca_id)?;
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

/// `.test` (RFC 6761) and explicitly opted-in private enterprise names need no CAA lookup.
/// Public names outside `.test` need CAA to be configured.
fn caa_supported(kind: &str, value: &str, private_namespace: bool, caa_enabled: bool) -> bool {
    kind == "dns" && is_ldh(value) && (name_bypasses_caa(value, private_namespace) || caa_enabled)
}

fn name_bypasses_caa(name: &str, private_namespace: bool) -> bool {
    name.ends_with(".test")
        || (private_namespace
            && (name.ends_with(".internal")
                || name.ends_with(".alt")
                || name.ends_with(".local")
                || name.ends_with(".home.arpa")))
}

fn valid_request_id(request_id: &str) -> bool {
    !request_id.is_empty()
        && request_id.len() <= MAX_REQUEST_ID_LEN
        && request_id
            .bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ')
}

/// Names in `request` that need a CAA lookup before policy runs: lower-case LDH `dns`
/// identifiers outside `.test` (and outside opted-in private enterprise namespaces)
/// and under at least one configured client suffix, deduplicated. Empty when the
/// request would be refused before CAA anyway (invalid `request_id`, disallowed profile,
/// empty or oversized name list, or any identifier invalid or outside the client suffixes),
/// so the CA cannot be used to query arbitrary names.
#[must_use]
pub fn caa_lookup_names(client: &Client, request: &IssueRequest) -> Vec<String> {
    if !valid_request_id(&request.request_id)
        || !client.profiles.contains(&request.profile)
        || request.identifiers.is_empty()
        || request.identifiers.len() > MAX_NAMES
    {
        return Vec::new();
    }
    if !request.identifiers.iter().all(|id| {
        id.kind == "dns"
            && is_ldh(&id.value)
            && in_any_namespace(&id.value, &client.namespace_suffixes)
    }) {
        return Vec::new();
    }
    request
        .identifiers
        .iter()
        .filter(|id| !name_bypasses_caa(&id.value, client.private_namespace))
        .map(|id| id.value.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Labels that are never acceptable as a non-`.test` public client suffix: RFC 6761 / RFC 9476
/// special-use names, where public CAA is meaningless.
const SPECIAL_USE_TLDS: [&str; 8] = [
    "alt",
    "arpa",
    "example",
    "internal",
    "invalid",
    "local",
    "localhost",
    "onion",
];

/// Private-use TLDs allowed ONLY when `private_namespace` mode is explicitly opted in.
const PRIVATE_ENTERPRISE_TLDS: [&str; 3] = ["internal", "alt", "local"];

/// A few common two-label public suffixes refused as a client suffix. This is not the
/// Public Suffix List; the two-label minimum is the general guard.
const TWO_LABEL_PUBLIC_SUFFIXES: [&str; 16] = [
    "ac.uk",
    "co.jp",
    "co.nz",
    "co.uk",
    "co.za",
    "com.au",
    "com.br",
    "com.cn",
    "com.mx",
    "gov.uk",
    "github.io",
    "net.au",
    "org.au",
    "org.uk",
    "pages.dev",
    "vercel.app",
];

/// Validates a client namespace suffix in standard (public/test) mode and returns it
/// with exactly one leading dot.
///
/// Accepts `.test`, any LDH suffix under `.test`, or (CAA required) an LDH suffix of at
/// least two labels that is not under a special-use TLD and not a listed public suffix.
/// Rejects an empty suffix, wildcards, upper case, underscores, trailing dots, and other
/// non-LDH input.
///
/// # Errors
///
/// A static description of the problem.
pub fn validate_namespace_suffix(raw: &str) -> Result<String, &'static str> {
    validate_namespace_suffix_with_private(raw, false)
}

/// Validates a client namespace suffix, optionally allowing private enterprise suffixes
/// (such as `.internal`, `.corp.internal`, `.local`, `.alt`, `.home.arpa`) when
/// `allow_private` is explicitly `true`.
///
/// Public suffixes still require at least two labels, must not be listed public suffixes,
/// and still enforce fail-closed RFC 8659 CAA even when `allow_private` is `true`.
///
/// # Errors
///
/// A static description of the problem.
pub fn validate_namespace_suffix_with_private(
    raw: &str,
    allow_private: bool,
) -> Result<String, &'static str> {
    let apex = raw.strip_prefix('.').unwrap_or(raw);
    if apex.is_empty() {
        return Err("namespace suffix must not be empty");
    }
    if apex.contains('*') {
        return Err("namespace suffix must not contain a wildcard");
    }
    if !is_ldh(apex) {
        return Err("namespace suffix must be lower-case LDH without a trailing dot");
    }
    if namespace_is_test(apex) {
        return Ok(format!(".{apex}"));
    }
    if allow_private && namespace_is_private(apex) {
        return Ok(format!(".{apex}"));
    }
    let labels = apex.split('.').count();
    if labels < 2 {
        return Err("namespace suffix outside .test must have at least two labels");
    }
    if apex
        .rsplit('.')
        .next()
        .is_some_and(|tld| SPECIAL_USE_TLDS.contains(&tld))
    {
        return Err("namespace suffix must not be under a special-use TLD");
    }
    if TWO_LABEL_PUBLIC_SUFFIXES.contains(&apex) {
        return Err("namespace suffix must not be a public suffix");
    }
    Ok(format!(".{apex}"))
}

/// Whether a validated suffix or DNS name is `.test` or under it (no CAA needed).
#[must_use]
pub fn namespace_is_test(suffix: &str) -> bool {
    let apex = suffix.strip_prefix('.').unwrap_or(suffix);
    apex == "test" || apex.ends_with(".test")
}

/// Requires an external high-water mark for a CA that issues outside `.test`.
///
/// Without one, a log directory restored from an older copy is accepted at
/// startup, and the CA can then sign a second, conflicting view of the log.
///
/// # Errors
/// Returns the startup error text when the mark is missing without the opt-in.
pub fn require_production_hwm(
    issues_outside_test: bool,
    has_hwm: bool,
    allow_missing: bool,
) -> Result<(), &'static str> {
    if issues_outside_test && !has_hwm && !allow_missing {
        return Err(
            "an external high-water mark (hwm_file, [hwm_command] or [hwm_dynamodb]) is required outside .test; --allow-missing-hwm-in-production overrides this and is unsafe",
        );
    }
    Ok(())
}

/// Whether a suffix or DNS name is under an ICANN/IETF private-enterprise namespace
/// (`.internal`, `.alt`, `.local`, or `.home.arpa`).
#[must_use]
pub fn namespace_is_private(suffix: &str) -> bool {
    let apex = suffix.strip_prefix('.').unwrap_or(suffix);
    if !is_ldh(apex) {
        return false;
    }
    if apex == "home.arpa" || apex.ends_with(".home.arpa") {
        return true;
    }
    apex.rsplit('.')
        .next()
        .is_some_and(|tld| PRIVATE_ENTERPRISE_TLDS.contains(&tld))
}

/// Whether a validated name or suffix bypasses RFC 8659 public CAA lookups under
/// the client's `private_namespace` policy.
#[must_use]
pub fn namespace_bypasses_caa(name_or_suffix: &str, private_namespace: bool) -> bool {
    namespace_is_test(name_or_suffix) || (private_namespace && namespace_is_private(name_or_suffix))
}

/// Validates the issuer domain this CA looks for in CAA `issue` properties (RFC 8659
/// §4.2 issuer-domain-name): lower-case LDH, at least two labels, no wildcard.
///
/// # Errors
///
/// A static description of the problem.
pub fn validate_issuer_domain(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.contains('*') || !is_ldh(raw) || raw.split('.').count() < 2 {
        return Err("CAA issuer domain must be a lower-case LDH name with at least two labels");
    }
    Ok(raw.to_owned())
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

fn in_any_namespace(name: &str, suffixes: &[String]) -> bool {
    suffixes.iter().any(|suffix| in_namespace(name, suffix))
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

fn validation_fresh(
    validation: &arkavo_ca_api::Validation,
    allowed: &[ValidationMethod],
    now: u64,
) -> bool {
    let Some(method) = ValidationMethod::parse(&validation.method) else {
        return false;
    };
    if !allowed.contains(&method) {
        return false;
    }
    if validation.validated_at > now.saturating_add(MAX_FUTURE_SECS) {
        return false;
    }
    validation.validated_at >= now.saturating_sub(HOUR)
}

/// A hint is used as given or refused, including one that outlives the CA
/// anchor. Without a hint the default seven days ends no later than the anchor.
fn window(hint: &ValidityHint, now: u64, anchor_not_after: u64) -> Result<(u64, u64), IssueError> {
    let not_after = match hint.not_after {
        Some(hinted) => {
            if hinted <= now || hinted > anchor_not_after {
                return Err(policy(VALIDITY));
            }
            hinted
        }
        None => now
            .checked_add(SEVEN_DAYS_INCLUSIVE)
            .ok_or_else(|| policy(VALIDITY))?
            .min(anchor_not_after),
    };
    if !(HOUR..=SEVEN_DAYS_INCLUSIVE).contains(&not_after.saturating_sub(now)) {
        return Err(policy(VALIDITY));
    }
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
    ca_id: &TrustAnchorId,
) -> Result<MtcLogEntry, IssueError> {
    let hash = spki_sha256(spki).map_err(|_| policy(LINT))?;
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
                mtc::subscriber_extensions_with_aki(names, ca_id).map_err(|_| policy(LINT))?,
            ),
        })),
    };
    lint(&entry, spki, names, not_before, not_after, ca_id)?;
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
    ca_id: &TrustAnchorId,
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
    let issuer = ca_id.distinguished_name().map_err(|_| policy(LINT))?;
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
    fn issuance_must_fit_anchor_but_replays_can_outlive_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let client = Client::v0();
        let names = ["mtc.example.test"];
        let anchor_end = NOW + 2 * HOUR;
        issuer.set_ca_validity(NOW..=anchor_end);
        let mut hinted = request_for("req-hinted", Profile::MtcTlsServer, &names, &names, None);
        hinted.validity_hint.not_after = Some(anchor_end + 1);
        assert!(matches!(
            issuer.issue(&client, "ra-1", &hinted, NOW - 1),
            Err(IssueError::InactiveAnchor)
        ));
        assert_policy(
            &issuer
                .issue(&client, "ra-1", &hinted, NOW)
                .expect_err("explicit hint outlives anchor"),
            VALIDITY,
        );
        let default = request_for("req-default", Profile::MtcTlsServer, &names, &names, None);
        assert!(matches!(
            issuer.issue(&client, "ra-1", &default, anchor_end - HOUR + 1),
            Err(IssueError::InactiveAnchor)
        ));
        assert_eq!(issuer.log().size(), 0);

        // The default seven days is capped at the anchor, in the row and the log entry.
        let capped = issuer
            .issue(&client, "ra-1", &default, NOW)
            .expect("default window is capped");
        assert_eq!(capped.not_after, anchor_end);
        let row = issuer.status(&capped.issuance_id).expect("row");
        assert_eq!(row.not_after, anchor_end);
        let entry =
            MtcLogEntry::decode(&issuer.log().entry(capped.index).expect("entry")).expect("decode");
        let logged_not_after = match entry.body {
            MtcLogEntryBody::Tbs(tbs) => Some(tbs.validity.not_after.to_unix_duration().as_secs()),
            _ => None,
        };
        assert_eq!(logged_not_after, Some(anchor_end));

        hinted.validity_hint.not_after = Some(anchor_end);
        let issued = issuer
            .issue(&client, "ra-1", &hinted, NOW)
            .expect("inclusive bounds");
        let retry = issuer
            .issue(&client, "ra-1", &hinted, anchor_end + 1)
            .expect("retry");
        assert_eq!(issued.issuance_id, retry.issuance_id);
        assert_eq!(issuer.log().size(), 2);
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
            namespace_suffixes: vec![".lab.test".to_owned()],
            private_namespace: false,
            allowed_validation_methods: ValidationMethod::ALL.to_vec(),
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
        let ca_id =
            TrustAnchorId::from_dotted(crate::identity::DEFAULT_CA_TRUST_ANCHOR_ID).expect("ca id");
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

    #[test]
    fn dcv_methods_allowlist_and_freshness() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let client = Client::v0();

        // All three RFC 8555 / RFC 8737 methods succeed when fresh (exact boundaries included).
        for (i, method) in ["http-01", "dns-01", "tls-alpn-01"].into_iter().enumerate() {
            for (j, validated_at) in [NOW, NOW - HOUR, NOW + MAX_FUTURE_SECS]
                .into_iter()
                .enumerate()
            {
                let mut req = request_for(
                    &format!("req-{method}-{i}-{j}"),
                    Profile::MtcTlsServer,
                    &["dcv.example.test"],
                    &["dcv.example.test"],
                    None,
                );
                req.identifiers[0].validation = Validation {
                    method: method.to_owned(),
                    validated_at,
                };
                let logged = issuer.issue(&client, "ra-1", &req, NOW).expect(method);
                assert_eq!(logged.state, IssuanceState::Logged);
            }
        }
        let logged_before = issuer.log().size();
        assert_eq!(logged_before, 9);

        // Stale (> 1h old) and future-dated (> 60s ahead) fail closed for all three methods.
        for method in ["http-01", "dns-01", "tls-alpn-01"] {
            for (label, validated_at) in [
                ("stale", NOW - HOUR - 1),
                ("future", NOW + MAX_FUTURE_SECS + 1),
            ] {
                let mut req = request_for(
                    &format!("req-{method}-{label}"),
                    Profile::MtcTlsServer,
                    &["dcv.example.test"],
                    &["dcv.example.test"],
                    None,
                );
                req.identifiers[0].validation = Validation {
                    method: method.to_owned(),
                    validated_at,
                };
                let err = issuer
                    .issue(&client, "ra-1", &req, NOW)
                    .expect_err("stale or future");
                assert_policy(&err, VALIDATION_STALE);
            }
        }

        // Empty, uppercase, padded, and unknown method strings fail closed.
        for bad in [
            "",
            "HTTP-01",
            "DNS-01",
            "TLS-ALPN-01",
            " http-01",
            "http-01 ",
            "email-01",
            "tls-sni-01",
        ] {
            let mut req = request_for(
                &format!("req-bad-{bad}"),
                Profile::MtcTlsServer,
                &["dcv.example.test"],
                &["dcv.example.test"],
                None,
            );
            req.identifiers[0].validation = Validation {
                method: bad.to_owned(),
                validated_at: NOW,
            };
            let err = issuer
                .issue(&client, "ra-1", &req, NOW)
                .expect_err("bad method");
            assert_policy(&err, VALIDATION_STALE);
        }
        assert_eq!(issuer.log().size(), logged_before);

        // Operator-restricted client allowlist enforces configured subset.
        let dns_only = Client {
            allowed_validation_methods: vec![ValidationMethod::Dns01],
            ..Client::v0()
        };
        let mut req_http = request_for(
            "req-restricted-http",
            Profile::MtcTlsServer,
            &["dcv.example.test"],
            &["dcv.example.test"],
            None,
        );
        req_http.identifiers[0].validation.method = "http-01".to_owned();
        assert_policy(
            &issuer
                .issue(&dns_only, "ra-1", &req_http, NOW)
                .expect_err("http-01 disallowed"),
            VALIDATION_STALE,
        );
        let mut req_dns = request_for(
            "req-restricted-dns",
            Profile::MtcTlsServer,
            &["dcv.example.test"],
            &["dcv.example.test"],
            None,
        );
        req_dns.identifiers[0].validation.method = "dns-01".to_owned();
        assert!(issuer.issue(&dns_only, "ra-1", &req_dns, NOW).is_ok());
    }

    #[test]
    fn landmark_allocation_skips_idle_enforces_expiry_cap_and_expires_missed_issuances() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pem = dir.path().join("cosigner.pem");
        let key = MlDsaKey::generate(MlDsaLevel::L44).expect("generate");
        key.write_pem_file(&pem).expect("write pem");
        let signer = SoftwareSigner::open(SignerRole::CaCosigner, &pem).expect("signer");
        let log_dir = dir.path().join("log");
        let db_path = dir.path().join("ca.db");
        let mut issuer = Issuer::open(&log_dir, &signer, &db_path).expect("issuer");

        // Before any cosigned entry: landmark allocation skips and /landmarks is `0\n0 0\n`.
        assert_eq!(issuer.allocate_landmark(NOW).expect("idle"), None);
        assert_eq!(
            issuer
                .landmarks_document(NOW)
                .expect("doc")
                .encode(NOW)
                .expect("encode"),
            "0\n0 0\n"
        );

        // Issue entry 0 (short 1-hour lifetime) and entry 1 (full 7-day lifetime).
        let req0 = request_for(
            "req-lm-0",
            Profile::MtcTlsServer,
            &["short.example.test"],
            &["short.example.test"],
            Some(NOW + HOUR),
        );
        let req1 = request_for(
            "req-lm-1",
            Profile::MtcTlsServer,
            &["full.example.test"],
            &["full.example.test"],
            None,
        );
        let issued0 = issuer
            .issue(&Client::v0(), "ra-1", &req0, NOW)
            .expect("issue 0");
        let issued1 = issuer
            .issue(&Client::v0(), "ra-1", &req1, NOW)
            .expect("issue 1");

        // Checkpoint + standalone mark_issued WITHOUT mirror cosigning yet: landmark still skips.
        let cp = issuer.log.checkpoint_at(&signer, NOW).expect("cp");
        assert_eq!(cp.size, 2);
        issuer
            .mark_issued(
                &issued0.issuance_id,
                "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
            )
            .expect("mark 0");
        issuer
            .mark_issued(
                &issued1.issuance_id,
                "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
            )
            .expect("mark 1");
        assert_eq!(
            issuer.allocate_landmark(NOW + 10).expect("no mirror yet"),
            None
        );

        // Record mirror cosigned size = 2. Now simulate entry 0 expiring BEFORE landmark 1 allocates!
        issuer
            .record_mirror_cosigned_size(2)
            .expect("record cosigned");
        let alloc_time = NOW + HOUR + 60;
        let lm1 = issuer
            .allocate_landmark(alloc_time)
            .expect("allocate lm1")
            .expect("lm1 created");
        assert_eq!(lm1.number, 1);
        assert_eq!(lm1.tree_size, 2);
        assert!(lm1.expiry >= alloc_time + SEVEN_DAYS_INCLUSIVE);
        assert!(lm1.expiry >= issued1.not_after);

        // Entry 0 expired before landmark allocation: marked Expired, never pending, PEM stays None.
        let row0 = issuer.status(&issued0.issuance_id).expect("row0");
        assert_eq!(row0.landmark_state, LandmarkState::Expired);
        assert!(row0.landmark_certificate_pem.is_none());

        // Entry 1 was unexpired: landmark-relative MTC assembled with 0 cosignatures.
        let row1 = issuer.status(&issued1.issuance_id).expect("row1");
        assert_eq!(row1.landmark_state, LandmarkState::Issued);
        let pem1 = row1.landmark_certificate_pem.as_deref().expect("pem1");
        let der1 = arkavo_ca_api::keys::pem_decode(pem1, "CERTIFICATE").expect("der1");
        let cert1 = SubscriberCertificate::from_der(&der1).expect("cert1");
        assert_eq!(cert1.index, 1);
        assert!(cert1.proof.signatures.is_empty());
        assert_eq!((cert1.proof.start, cert1.proof.end), (1, 2));
        assert!(issuer.list_pending_landmarks().expect("pending").is_empty());

        // Idle call at same tree_size skips allocation (no duplicate tree size).
        assert_eq!(
            issuer.allocate_landmark(alloc_time + 10).expect("idle"),
            None
        );

        // Persists across restart.
        drop(issuer);
        let mut reopened = Issuer::open(&log_dir, &signer, &db_path).expect("reopen");
        assert_eq!(reopened.mirror_cosigned_size().expect("mirror size"), 2);
        assert_eq!(reopened.log().latest_landmark(), Some(lm1));
        assert_eq!(
            reopened
                .status(&issued1.issuance_id)
                .expect("row1")
                .landmark_certificate_pem
                .as_deref(),
            Some(pem1)
        );

        // Enforce active / 7-day landmark cap (CQRP §2.6.2).
        reopened.set_max_active_landmarks(2).expect("cap=2");
        let mut req2 = request_for(
            "req-lm-2",
            Profile::MtcTlsServer,
            &["third.example.test"],
            &["third.example.test"],
            None,
        );
        req2.identifiers[0].validation.validated_at = alloc_time + 20;
        reopened
            .issue(&Client::v0(), "ra-1", &req2, alloc_time + 20)
            .expect("issue 2");
        let cp2 = reopened
            .log
            .checkpoint_at(&signer, alloc_time + 25)
            .expect("cp2");
        reopened
            .record_mirror_cosigned_size(cp2.size)
            .expect("cosign 3");
        let lm2 = reopened
            .allocate_landmark(alloc_time + 30)
            .expect("lm2")
            .expect("lm2 allocated");
        assert_eq!(lm2.number, 2);
        assert!(lm2.tree_size > lm1.tree_size);
        assert!(lm2.expiry >= lm1.expiry);

        let mut req3 = request_for(
            "req-lm-3",
            Profile::MtcTlsServer,
            &["fourth.example.test"],
            &["fourth.example.test"],
            None,
        );
        req3.identifiers[0].validation.validated_at = alloc_time + 40;
        reopened
            .issue(&Client::v0(), "ra-1", &req3, alloc_time + 40)
            .expect("issue 3");
        let cp3 = reopened
            .log
            .checkpoint_at(&signer, alloc_time + 45)
            .expect("cp3");
        reopened
            .record_mirror_cosigned_size(cp3.size)
            .expect("cosign 4");
        assert!(matches!(
            reopened.allocate_landmark(alloc_time + 50),
            Err(IssueError::Log(LogError::LandmarkCapReached))
        ));
    }

    #[test]
    fn landmark_cap_error_still_assembles_already_covered_rows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pem = dir.path().join("cosigner.pem");
        let key = MlDsaKey::generate(MlDsaLevel::L44).expect("generate");
        key.write_pem_file(&pem).expect("write pem");
        let signer = SoftwareSigner::open(SignerRole::CaCosigner, &pem).expect("signer");
        let mut issuer = Issuer::open(&dir.path().join("log"), &signer, &dir.path().join("ca.db"))
            .expect("issuer");
        issuer.set_max_active_landmarks(1).expect("cap=1");

        // Entry 0 is covered by landmark 1 but is not yet `issued` when it allocates,
        // so the allocation pass leaves it pending.
        let req0 = request_for(
            "req-cap-0",
            Profile::MtcTlsServer,
            &["covered.example.test"],
            &["covered.example.test"],
            None,
        );
        let issued0 = issuer
            .issue(&Client::v0(), "ra-1", &req0, NOW)
            .expect("issue 0");
        let cp = issuer.log.checkpoint_at(&signer, NOW).expect("cp");
        issuer
            .record_mirror_cosigned_size(cp.size)
            .expect("cosigned");
        let lm1 = issuer
            .allocate_landmark(NOW + 10)
            .expect("lm1")
            .expect("lm1 allocated");
        assert_eq!(lm1.tree_size, 1);
        let row0 = issuer.status(&issued0.issuance_id).expect("row0");
        assert_eq!(row0.landmark_state, LandmarkState::Pending);

        // Entry 0 becomes standalone-issued; a new cosigned entry makes the next
        // allocation non-idle, and the cap of one active landmark refuses it.
        issuer
            .mark_issued(
                &issued0.issuance_id,
                "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
            )
            .expect("mark 0");
        let mut req1 = request_for(
            "req-cap-1",
            Profile::MtcTlsServer,
            &["next.example.test"],
            &["next.example.test"],
            None,
        );
        req1.identifiers[0].validation.validated_at = NOW + 20;
        issuer
            .issue(&Client::v0(), "ra-1", &req1, NOW + 20)
            .expect("issue 1");
        let cp1 = issuer.log.checkpoint_at(&signer, NOW + 25).expect("cp1");
        issuer
            .record_mirror_cosigned_size(cp1.size)
            .expect("cosigned 1");
        assert!(matches!(
            issuer.allocate_landmark(NOW + 30),
            Err(IssueError::Log(LogError::LandmarkCapReached))
        ));

        // The cap error must not strand entry 0: it was already covered by landmark 1.
        let row0 = issuer.status(&issued0.issuance_id).expect("row0");
        assert_eq!(row0.landmark_state, LandmarkState::Issued);
        assert!(row0.landmark_certificate_pem.is_some());
    }

    fn arkavo_client() -> Client {
        Client {
            namespace_suffixes: vec![".arkavo.net".to_owned()],
            ..Client::v0()
        }
    }

    #[test]
    fn real_domain_needs_a_permitting_caa_verdict() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let client = arkavo_client();
        let name = "svc.arkavo.net";
        let request = request_for("req-caa", Profile::MtcTlsServer, &[name], &[name], None);
        assert_eq!(caa_lookup_names(&client, &request), vec![name.to_owned()]);

        // CAA not configured: unchanged `caa-unsupported`.
        let err = issuer
            .issue(&client, "ra-1", &request, NOW)
            .expect_err("disabled");
        assert_policy(&err, CAA_UNSUPPORTED);
        // Enabled but no verdict (lookup did not finish): fail closed.
        let err = issuer
            .issue_with_caa(&client, "ra-1", &request, NOW, &CaaVerdicts::enabled([]))
            .expect_err("missing verdict");
        assert_policy(&err, CAA_LOOKUP_FAILED);
        for (verdict, detail) in [
            (CaaVerdict::Forbidden, CAA_FORBIDDEN),
            (CaaVerdict::LookupFailed, CAA_LOOKUP_FAILED),
        ] {
            let verdicts = CaaVerdicts::enabled([(name.to_owned(), verdict)]);
            let err = issuer
                .issue_with_caa(&client, "ra-1", &request, NOW, &verdicts)
                .expect_err("refused");
            assert_policy(&err, detail);
        }
        // A verdict for another name does not count.
        let other = CaaVerdicts::enabled([("x.arkavo.net".to_owned(), CaaVerdict::Permitted)]);
        let err = issuer
            .issue_with_caa(&client, "ra-1", &request, NOW, &other)
            .expect_err("other name");
        assert_policy(&err, CAA_LOOKUP_FAILED);
        assert_eq!(issuer.log().size(), 0);

        let permitted = CaaVerdicts::enabled([(name.to_owned(), CaaVerdict::Permitted)]);
        let logged = issuer
            .issue_with_caa(&client, "ra-1", &request, NOW, &permitted)
            .expect("permitted");
        assert_eq!(logged.index, 0);
        assert_eq!(issuer.log().size(), 1);
    }

    #[test]
    fn every_real_name_in_a_request_needs_its_own_verdict() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let client = arkavo_client();
        let names = ["a.arkavo.net", "b.arkavo.net"];
        let request = request_for("req-two", Profile::MtcTlsServer, &names, &names, None);
        let one = CaaVerdicts::enabled([("a.arkavo.net".to_owned(), CaaVerdict::Permitted)]);
        let err = issuer
            .issue_with_caa(&client, "ra-1", &request, NOW, &one)
            .expect_err("b missing");
        assert_policy(&err, CAA_LOOKUP_FAILED);
        let both = CaaVerdicts::enabled(names.map(|name| (name.to_owned(), CaaVerdict::Permitted)));
        issuer
            .issue_with_caa(&client, "ra-1", &request, NOW, &both)
            .expect("both permitted");
    }

    #[test]
    fn real_domain_outside_suffix_is_namespace_and_not_looked_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let client = arkavo_client();
        for name in [
            "example.com",
            "arkavo.net",
            "evilarkavo.net",
            "mtc.example.test",
        ] {
            let request = request_for("req-out", Profile::MtcTlsServer, &[name], &[name], None);
            assert!(caa_lookup_names(&client, &request).is_empty(), "{name}");
            // Even a permitting verdict cannot widen the namespace.
            let verdicts = CaaVerdicts::enabled([(name.to_owned(), CaaVerdict::Permitted)]);
            let err = issuer
                .issue_with_caa(&client, "ra-1", &request, NOW, &verdicts)
                .expect_err("namespace");
            assert_policy(&err, NAMESPACE);
        }
        // Non-LDH input is still `caa-unsupported` with CAA enabled.
        let request = request_for(
            "req-upper",
            Profile::MtcTlsServer,
            &["Svc.arkavo.net"],
            &["Svc.arkavo.net"],
            None,
        );
        assert!(caa_lookup_names(&client, &request).is_empty());
        let err = issuer
            .issue_with_caa(&client, "ra-1", &request, NOW, &CaaVerdicts::enabled([]))
            .expect_err("upper");
        assert_policy(&err, CAA_UNSUPPORTED);
        // Mixed in-namespace + out-of-namespace, disallowed profile, and invalid request_id
        // all skip CAA lookups because earlier policy checks refuse the request.
        let mixed = request_for(
            "req-mixed",
            Profile::MtcTlsServer,
            &["ok.arkavo.net", "example.com"],
            &["ok.arkavo.net", "example.com"],
            None,
        );
        assert!(caa_lookup_names(&client, &mixed).is_empty());
        let no_profile_client = Client {
            profiles: Vec::new(),
            ..client.clone()
        };
        let wrong_profile = request_for(
            "req-prof",
            Profile::MtcTlsServer,
            &["ok.arkavo.net"],
            &["ok.arkavo.net"],
            None,
        );
        assert!(caa_lookup_names(&no_profile_client, &wrong_profile).is_empty());
        let bad_req_id = request_for(
            "bad\nid",
            Profile::MtcTlsServer,
            &["ok.arkavo.net"],
            &["ok.arkavo.net"],
            None,
        );
        assert!(caa_lookup_names(&client, &bad_req_id).is_empty());
        assert_eq!(issuer.log().size(), 0);
    }

    #[test]
    fn default_client_ignores_caa_verdicts_for_test_names() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut issuer = open_issuer(dir.path());
        let name = "mtc.example.test";
        let request = request_for("req-test", Profile::MtcTlsServer, &[name], &[name], None);
        assert!(caa_lookup_names(&Client::v0(), &request).is_empty());
        // `.test` names never consult CAA, even with an explicit forbidding verdict.
        let verdicts = CaaVerdicts::enabled([(name.to_owned(), CaaVerdict::Forbidden)]);
        issuer
            .issue_with_caa(&Client::v0(), "ra-1", &request, NOW, &verdicts)
            .expect("test name");
        // Default client with CAA enabled: a public name is outside `.test`.
        let request = request_for(
            "req-pub",
            Profile::MtcTlsServer,
            &["example.com"],
            &["example.com"],
            None,
        );
        let err = issuer
            .issue_with_caa(
                &Client::v0(),
                "ra-1",
                &request,
                NOW,
                &CaaVerdicts::enabled([("example.com".to_owned(), CaaVerdict::Permitted)]),
            )
            .expect_err("namespace");
        assert_policy(&err, NAMESPACE);
    }

    #[test]
    fn namespace_suffix_and_issuer_domain_validation() {
        for (raw, want) in [
            (".test", ".test"),
            ("test", ".test"),
            (".lab.test", ".lab.test"),
            (".arkavo.net", ".arkavo.net"),
            ("arkavo.net", ".arkavo.net"),
            (".svc.arkavo.net", ".svc.arkavo.net"),
        ] {
            assert_eq!(validate_namespace_suffix(raw).as_deref(), Ok(want), "{raw}");
        }
        for raw in [
            "",
            ".",
            "..",
            ".net",
            "com",
            ".*.arkavo.net",
            "*.arkavo.net",
            ".Arkavo.net",
            ".arkavo.net.",
            ".ark_avo.net",
            ".-arkavo.net",
            ".arkavo-.net",
            ".co.uk",
            ".github.io",
            ".corp.local",
            ".x.localhost",
            ".home.arpa",
            ".ark avo.net",
        ] {
            assert!(validate_namespace_suffix(raw).is_err(), "{raw:?}");
        }
        assert!(namespace_is_test(".test"));
        assert!(namespace_is_test(".lab.test"));
        assert!(!namespace_is_test(".arkavo.net"));
        assert!(!namespace_is_test(".contest"));
        assert_eq!(
            validate_issuer_domain("ca.arkavo.net").as_deref(),
            Ok("ca.arkavo.net")
        );
        for raw in [
            "",
            "net",
            "*.arkavo.net",
            "CA.arkavo.net",
            "ca.arkavo.net.",
            "ca..net",
        ] {
            assert!(validate_issuer_domain(raw).is_err(), "{raw:?}");
        }
    }
}
