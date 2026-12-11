//! One mirror handshake. Rows stay `logged` until a subtree signature verifies.
//!
//! This is not a second sequencer. [`IssuanceLog::checkpoint`](crate::IssuanceLog::checkpoint)
//! signs new entries once; a later call with nothing new returns the stored note.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkavo_ca_api::keys::pem_encode;
use arkavo_ca_api::{COSE_SIGN1_MEDIA_TYPE, MlDsaLevel, MlDsaPublicKey, sign_landmarks_with};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use der::Decode;
use http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use mtc::{Cosignature, MtcProof, SubscriberCertificate, TrustAnchorId};
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use signed_note::{
    KeyName, Note, NoteSignature, NoteVerifier, SignatureType, VerifierList, compute_key_id,
};
use tlog_checkpoint::CheckpointText;
use tlog_core::{Hash, Subtree, consistency_proof, subtree_consistency_proof};
use tlog_cosignature::subtree_v1::SubtreeV1NoteVerifier;
use tlog_mirror::{
    AddEntriesRequestHeader, EntryPackage, MIRROR_INFO_CONTENT_TYPE, MirrorInfo, PACKAGE_ALIGNMENT,
    package_ranges,
};
use tlog_tiles::TlogTile;
use tlog_witness::{
    parse_sign_subtree_response, serialize_add_checkpoint_request, serialize_sign_subtree_request,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_cert::request::CertReq;
use x509_cert::time::Time;

use crate::identity::CaIdentity;
use crate::log::{Inclusion, IssuanceLog, LogError};
use crate::policy::{IssuanceRecord, IssueError, Issuer};
use crate::signer::{Signer, SignerRole};

/// Default signed-note name of the mirror cosigner for development/test documentation PEN (`32473.1002`).
pub const MIRROR_COSIGNER_NAME: &str = "oid/1.3.6.1.4.1.32473.1002";

const MAX_FUTURE_SECS: u64 = 60;
const MAX_ADD_ENTRY_ATTEMPTS: u32 = 8;
const MAX_TOTAL_ADD_ENTRY_REQUESTS: u32 = 256;
const MAX_MIRROR_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_MIRROR_TILE_BYTES: usize = 8 * 1024 * 1024;
const MIRROR_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MIRROR_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const HTTP1_CLIENT_MAX_BUF_SIZE: usize = 64 * 1024;

/// The mirror handshake or publication of a pending issuance failed.
#[derive(Debug, thiserror::Error)]
pub enum MirrorError {
    /// The mirror rejected the body, or a signature did not verify.
    #[error("{0}")]
    Protocol(String),
    /// The issuance index could not be read or updated.
    #[error(transparent)]
    Issue(#[from] IssueError),
    /// The issuance log could not be read.
    #[error(transparent)]
    Log(#[from] LogError),
    /// A signed note could not be encoded.
    #[error(transparent)]
    Note(#[from] signed_note::NoteError),
    /// A witness body could not be encoded or parsed.
    #[error(transparent)]
    Witness(#[from] tlog_witness::TlogWitnessError),
    /// A Merkle proof could not be built.
    #[error(transparent)]
    Tree(#[from] tlog_core::TlogError),
    /// A mirror-info body could not be parsed.
    #[error(transparent)]
    Mirror(#[from] tlog_mirror::ParseError),
    /// The subscriber certificate could not be encoded.
    #[error(transparent)]
    Certificate(#[from] mtc::Error),
    /// The checkpoint text was not a checkpoint.
    #[error(transparent)]
    Checkpoint(#[from] tlog_checkpoint::MalformedCheckpointTextError),
    /// The HTTP call failed.
    #[error("http: {0}")]
    Http(String),
    /// The mirror TLS client could not be built.
    #[error(transparent)]
    Tls(#[from] arkavo_ca_api::pqtls::TlsError),
    /// An entry package could not be framed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl MirrorError {
    /// Coarse status label for Prometheus `mirror_rejected_total{status}` metrics.
    #[must_use]
    pub fn status_label(&self) -> String {
        match self {
            Self::Protocol(msg) => {
                if msg.contains("forbidden") {
                    return "403".to_owned();
                }
                if msg.contains("sign-subtree proof") {
                    return "422".to_owned();
                }
                for token in msg.split_whitespace() {
                    if token.len() == 3 && token.bytes().all(|b| b.is_ascii_digit()) {
                        return token.to_owned();
                    }
                }
                "protocol".to_owned()
            }
            Self::Http(_) => "transport".to_owned(),
            Self::Tls(_) => "tls".to_owned(),
            _ => "internal".to_owned(),
        }
    }
}

fn protocol(message: impl Into<String>) -> MirrorError {
    MirrorError::Protocol(message.into())
}

struct CosignedHalf {
    start: u64,
    end: u64,
    signature: Vec<u8>,
}

enum IssuerAccess<'a> {
    Direct(&'a mut Issuer),
    Locked(&'a Arc<tokio::sync::Mutex<Issuer>>),
}

enum CosignerAccess<'a> {
    Borrowed(&'a dyn Signer),
    Shared(Arc<dyn Signer>),
}

impl IssuerAccess<'_> {
    async fn with<T>(&mut self, f: impl FnOnce(&mut Issuer) -> T) -> T {
        match self {
            Self::Direct(issuer) => f(issuer),
            Self::Locked(mutex) => {
                let mut guard = mutex.lock().await;
                f(&mut guard)
            }
        }
    }

    async fn with_blocking<T: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut Issuer) -> T + Send + 'static,
    ) -> Result<T, MirrorError> {
        match self {
            Self::Direct(issuer) => Ok(f(issuer)),
            Self::Locked(mutex) => {
                let mut guard = Arc::clone(mutex).lock_owned().await;
                tokio::task::spawn_blocking(move || f(&mut guard))
                    .await
                    .map_err(|_| protocol("blocking issuer task failed"))
            }
        }
    }
}

/// Validated HTTP/1.1 base URL without credentials, query string, or fragment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedUrl {
    is_https: bool,
    connect_host: String,
    port: u16,
    host_header: String,
    base_path: String,
    normalized: String,
}

impl ValidatedUrl {
    /// Normalized URL string without a trailing slash.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.normalized
    }
}

/// Validates a strict `https://` base URL (no whitespace, credentials, query, or fragment).
pub(crate) fn parse_https_base_url(raw: &str) -> Result<ValidatedUrl, &'static str> {
    parse_base_url(raw, false)
}

fn parse_base_url(raw: &str, allow_loopback_http: bool) -> Result<ValidatedUrl, &'static str> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        || raw.contains('#')
        || raw.contains('?')
    {
        return Err("mirror url");
    }
    let uri: Uri = raw.parse().map_err(|_| "mirror url")?;
    if uri.query().is_some() {
        return Err("mirror url");
    }
    let scheme = uri.scheme_str().ok_or("mirror url scheme")?;
    let is_https = match scheme {
        "https" => true,
        "http" if allow_loopback_http => false,
        _ => return Err("mirror url scheme"),
    };
    let authority = uri.authority().ok_or("mirror url")?;
    if authority.as_str().contains('@') {
        return Err("mirror url");
    }
    let raw_host = authority.host();
    if raw_host.is_empty() {
        return Err("mirror url");
    }
    let connect_host = if let Some(inner) = raw_host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("mirror url");
        }
        inner.to_owned()
    } else {
        if raw_host.contains('[') || raw_host.contains(']') || raw_host.contains(':') {
            return Err("mirror url");
        }
        raw_host.to_owned()
    };
    ServerName::try_from(connect_host.as_str()).map_err(|_| "mirror url")?;
    if !is_https && !matches!(connect_host.as_str(), "127.0.0.1" | "::1" | "localhost") {
        return Err("http mirror requires loopback in tests");
    }
    let port_suffix = authority
        .as_str()
        .strip_prefix(raw_host)
        .ok_or("mirror url")?;
    let port = if port_suffix.is_empty() {
        if is_https { 443 } else { 80 }
    } else if let Some(raw_port) = port_suffix.strip_prefix(':') {
        if raw_port.is_empty()
            || raw_port.starts_with('0')
            || !raw_port.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err("mirror url");
        }
        raw_port.parse::<u16>().map_err(|_| "mirror url")?
    } else {
        return Err("mirror url");
    };
    let host_header = authority.as_str().to_owned();
    let base_path = normalize_base_path(uri.path())?;
    let normalized = format!("{scheme}://{host_header}{base_path}");
    Ok(ValidatedUrl {
        is_https,
        connect_host,
        port,
        host_header,
        base_path,
        normalized,
    })
}

fn normalize_base_path(path: &str) -> Result<String, &'static str> {
    if path.contains('\\') {
        return Err("mirror url");
    }
    if path.is_empty() || path == "/" {
        return Ok(String::new());
    }
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let mut segments: Vec<&str> = Vec::new();
    for segment in trimmed.split('/') {
        if segment.eq_ignore_ascii_case("%2e")
            || segment.eq_ignore_ascii_case("%2e%2e")
            || segment.eq_ignore_ascii_case(".%2e")
            || segment.eq_ignore_ascii_case("%2e.")
        {
            return Err("mirror url");
        }
        match segment {
            "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    while segments.last() == Some(&"") {
        segments.pop();
    }
    if segments.is_empty() {
        return Ok(String::new());
    }
    let mut out = String::with_capacity(path.len());
    for segment in segments {
        out.push('/');
        out.push_str(segment);
    }
    Ok(out)
}

static NEXT_POOLED_CONN_ID: AtomicU64 = AtomicU64::new(1);

struct PooledConnection {
    id: u64,
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    conn_task: tokio::task::JoinHandle<()>,
    reaper: Option<tokio::task::JoinHandle<()>>,
    idle_since: tokio::time::Instant,
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        if let Some(reaper) = self.reaper.take() {
            reaper.abort();
        }
        self.conn_task.abort();
    }
}

/// Startup mirror reconciliation outcome from a configured monitoring prefix.
#[derive(Clone, Debug, PartialEq)]
pub enum MirrorStartupCheck {
    /// Mirror monitoring endpoint returned `404 Not Found` (no checkpoint yet).
    /// Accepted ONLY when the local log has `checkpoint_size == 0`, no prior
    /// mirror-cosigned size, and no non-zero external high-water mark.
    NoCheckpointPublished,
    /// Mirror monitoring endpoint returned a dual-verified (CA + mirror) checkpoint.
    Verified(MirrorCheckpoint),
}

/// Verified cosigned checkpoint fetched from a mirror monitoring prefix.
#[derive(Clone, Debug, PartialEq)]
pub struct MirrorCheckpoint {
    /// Committed tree size cosigned by both CA and mirror.
    pub size: u64,
    /// SHA-256 Merkle tree root hash at `size`.
    pub hash: Hash,
    /// CA cosigner timestamp (POSIX seconds, non-zero).
    pub ca_timestamp: u64,
    /// Valid signed note carrying the checkpoint text and ONLY the verified CA signature.
    pub ca_note: Vec<u8>,
}

/// Reusable PQ-TLS HTTP/1.1 client targeting a validated mirror base URL.
#[derive(Clone)]
pub struct MirrorClient {
    url: ValidatedUrl,
    tls: Option<Arc<ClientConfig>>,
    has_client_auth: bool,
    pool: Arc<tokio::sync::Mutex<Option<PooledConnection>>>,
    idle_timeout: Duration,
}

impl MirrorClient {
    /// Validates `mirror_url` and builds a reusable PQ-TLS client.
    ///
    /// In non-test builds only `https://` with a `mirror_root` PEM is accepted.
    /// Rejects whitespace, credentials, query strings, and fragments.
    ///
    /// # Errors
    ///
    /// Fails if the URL, trust root PEM, or PQ-TLS client configuration is invalid.
    pub fn new(mirror_url: &str, mirror_root: Option<&str>) -> Result<Self, MirrorError> {
        Self::with_client_auth(mirror_url, mirror_root, None)
    }

    /// Validates `mirror_url` and builds a reusable PQ-TLS client, optionally
    /// presenting an ML-DSA client certificate chain and private key for mutual TLS.
    ///
    /// Fails closed if `client_auth` is supplied for a non-`https://` URL, or if
    /// the trust root, client certificate chain, or private key is invalid.
    ///
    /// # Errors
    ///
    /// Fails if the URL, trust root PEM, client identity, or PQ-TLS client configuration is invalid.
    pub fn with_client_auth(
        mirror_url: &str,
        mirror_root: Option<&str>,
        client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    ) -> Result<Self, MirrorError> {
        http_client(mirror_url, mirror_root, client_auth)
    }

    /// Normalized mirror base URL without a trailing slash.
    #[must_use]
    pub fn base_url(&self) -> &str {
        self.url.as_str()
    }

    /// Returns `true` when the target host is loopback (`localhost`, `127.0.0.0/8`, or `::1`).
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        self.url.connect_host == "localhost"
            || self
                .url
                .connect_host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    /// Returns `true` when mutual TLS client authentication is configured.
    #[must_use]
    pub fn has_client_auth(&self) -> bool {
        self.has_client_auth
    }

    /// Fetches `GET <base>/checkpoint` from the mirror monitoring prefix and
    /// verifies BOTH the CA cosigner and mirror cosigner ML-DSA-44 signatures.
    ///
    /// Returns `Ok(None)` if the mirror responds `404 Not Found` (brand-new log
    /// with no committed checkpoint yet). Fails closed on any transport error,
    /// unexpected status, origin mismatch, or invalid/missing signature.
    ///
    /// # Errors
    ///
    /// Returns [`MirrorError`] on HTTP, TLS, parsing, or signature failure.
    pub async fn fetch_checkpoint(
        &self,
        identity: &CaIdentity,
        ca_public: &MlDsaPublicKey,
        mirror_public: &MlDsaPublicKey,
    ) -> Result<Option<MirrorCheckpoint>, MirrorError> {
        let target = format!("{}/checkpoint", self.url.base_path);
        let (status, _, bytes) = send_http_request(
            self,
            Method::GET,
            &target,
            None,
            Vec::new(),
            MAX_MIRROR_RESPONSE_BYTES,
        )
        .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status != StatusCode::OK {
            return Err(protocol(format!("mirror checkpoint {status}")));
        }
        let parsed = parse_verified_mirror_checkpoint(&bytes, identity, ca_public, mirror_public)?;
        Ok(Some(parsed))
    }

    /// Fetches `tlog-tiles` entry bundles covering `[start..end)` from
    /// `GET <base>/tile/entries/...` for verified DR tail recovery.
    ///
    /// # Errors
    ///
    /// Fails closed if `start > end`, any bundle request returns non-200, or
    /// any entry bundle fails exact decoding.
    pub async fn fetch_entries(&self, start: u64, end: u64) -> Result<Vec<Vec<u8>>, MirrorError> {
        if start > end {
            return Err(protocol("mirror fetch_entries invalid range"));
        }
        if start == end {
            return Ok(Vec::new());
        }
        let full = u64::from(TlogTile::FULL_WIDTH);
        let first_tile = start / full;
        let last_tile = (end - 1) / full;
        let count = usize::try_from(end - start)
            .map_err(|_| protocol("mirror fetch_entries range too large"))?;
        let mut entries = Vec::with_capacity(count);
        for tile_index in first_tile..=last_tile {
            let tile_start = tile_index * full;
            let width = u32::try_from((end - tile_start).min(full))
                .map_err(|_| protocol("mirror tile width"))?;
            let path = crate::tiles::bundle_path(tile_index, width);
            let target = format!("{}/{path}", self.url.base_path);
            let (status, _, bytes) = send_http_request(
                self,
                Method::GET,
                &target,
                None,
                Vec::new(),
                MAX_MIRROR_TILE_BYTES,
            )
            .await?;
            if status != StatusCode::OK {
                return Err(protocol(format!("mirror entry tile {path} {status}")));
            }
            let decoded = crate::tiles::decode_bundle_exact(&bytes, width)
                .map_err(|_| protocol("malformed mirror entry bundle"))?;
            let skip = usize::try_from(start.saturating_sub(tile_start))
                .map_err(|_| protocol("mirror tile offset"))?;
            for entry in decoded.into_iter().skip(skip) {
                if entries.len() < count {
                    entries.push(entry);
                }
            }
        }
        if entries.len() != count {
            return Err(protocol("mirror entry tile count mismatch"));
        }
        Ok(entries)
    }

    /// Pushes one signed/public trust artifact to `POST <base>/<relative_path>`.
    ///
    /// Accepts `200 OK`, `201 Created`, or `204 No Content`.
    ///
    /// # Errors
    ///
    /// Fails closed on network/TLS error or non-2xx rejection.
    pub async fn post_trust_artifact(
        &self,
        relative_path: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<(), MirrorError> {
        let trimmed = relative_path.trim_start_matches('/');
        let target = format!("{}/{trimmed}", self.url.base_path);
        let (status, _, _) = send_http_request(
            self,
            Method::POST,
            &target,
            Some(content_type),
            body,
            MAX_MIRROR_RESPONSE_BYTES,
        )
        .await?;
        if !matches!(
            status,
            StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT
        ) {
            return Err(protocol(format!("trust artifact {trimmed} {status}")));
        }
        Ok(())
    }
}

/// Parses and verifies a mirror-served checkpoint note carrying valid ML-DSA-44
/// cosignatures from BOTH `ca_public` and `mirror_public`.
pub fn parse_verified_mirror_checkpoint(
    bytes: &[u8],
    identity: &CaIdentity,
    ca_public: &MlDsaPublicKey,
    mirror_public: &MlDsaPublicKey,
) -> Result<MirrorCheckpoint, MirrorError> {
    let ca_verifier = verifier_for(identity.ca_cosigner_name(), ca_public)?;
    let mirror_verifier = verifier_for(identity.mirror_cosigner_name(), mirror_public)?;
    let note = Note::from_bytes(bytes)?;
    let text = CheckpointText::from_bytes(note.text())?;
    if text.origin() != identity.log_origin() || !text.extension().is_empty() {
        return Err(protocol("mirror checkpoint origin mismatch"));
    }
    let list = VerifierList::new(vec![
        Box::new(ca_verifier.clone()),
        Box::new(mirror_verifier.clone()),
    ]);
    let (verified, _unverified) = note.verify(&list)?;

    let mut ca_sig: Option<(u64, NoteSignature)> = None;
    let mut mirror_ok = false;
    for sig in verified {
        if sig.name().as_str() == identity.ca_cosigner_name() && sig.id() == ca_verifier.key_id() {
            let ts = checkpoint_timestamp(sig.signature())
                .filter(|ts| *ts != 0)
                .ok_or_else(|| protocol("invalid CA checkpoint timestamp"))?;
            ca_sig = Some((ts, sig));
        } else if sig.name().as_str() == identity.mirror_cosigner_name()
            && sig.id() == mirror_verifier.key_id()
        {
            let _ts = checkpoint_timestamp(sig.signature())
                .filter(|ts| *ts != 0)
                .ok_or_else(|| protocol("invalid mirror checkpoint timestamp"))?;
            mirror_ok = true;
        }
    }
    let Some((ca_timestamp, ca_signature)) = ca_sig else {
        return Err(protocol("mirror checkpoint missing verified CA signature"));
    };
    if !mirror_ok {
        return Err(protocol(
            "mirror checkpoint missing verified mirror signature",
        ));
    }
    let ca_note = Note::new(note.text(), &[ca_signature])?.to_bytes();
    Ok(MirrorCheckpoint {
        size: text.size(),
        hash: *text.hash(),
        ca_timestamp,
        ca_note,
    })
}

/// Validates a mirror base URL and its trust-root pairing.
///
/// # Errors
///
/// Rejects empty/untrimmed strings, credentials (`user:pass@`), query strings,
/// fragments, missing hosts, `https://` without `mirror_root`, and non-`https`
/// schemes (except loopback `http://` in test builds).
pub fn validate_mirror_url(
    mirror_url: &str,
    mirror_root: Option<&str>,
) -> Result<ValidatedUrl, MirrorError> {
    let parsed = parse_base_url(mirror_url, cfg!(test)).map_err(protocol)?;
    if parsed.is_https {
        if mirror_root.is_none() {
            return Err(protocol("mirror root"));
        }
    } else if mirror_root.is_some() {
        return Err(protocol("mirror root requires https"));
    }
    Ok(parsed)
}

/// Recovers a stale local log and SQLite index up to the mirror's verified
/// cosigned checkpoint using `tlog-tiles` entry bundles fetched from `client`.
///
/// Fails closed if:
/// - `hwm_store` proves any CA-signed checkpoint exists beyond the mirror's
///   cosigned checkpoint (in which case tail completeness cannot be proven and
///   the operator must escalate to the next `--log-number` `1..=5`),
/// - the mirror checkpoint fails CA + mirror signature verification, or
/// - any fetched entry fails canonical validation or Merkle root verification.
///
/// # Errors
///
/// Returns [`MirrorError`] on transport, signature, rollback, or storage failure.
pub async fn recover_tail_from_mirror(
    log_dir: &std::path::Path,
    signer: &dyn Signer,
    db_path: &std::path::Path,
    identity: CaIdentity,
    hwm_store: Arc<dyn crate::hwm::HighWaterMarkStore>,
    client: &MirrorClient,
    mirror_public: &MlDsaPublicKey,
) -> Result<Issuer, MirrorError> {
    let Some(mirror_cp) = client
        .fetch_checkpoint(&identity, signer.public_key(), mirror_public)
        .await?
    else {
        return Ok(Issuer::open_with_identity_and_startup(
            log_dir,
            signer,
            db_path,
            identity,
            Some(hwm_store),
            false,
            Some(&MirrorStartupCheck::NoCheckpointPublished),
        )?);
    };
    // Read-only preflight before fetching tiles (never acquires the fence early).
    let local_size = {
        let log = IssuanceLog::open_local_unattached(log_dir, signer, identity.clone())?;
        let _ = log.preflight_tail_recovery(hwm_store.as_ref(), mirror_cp.size, mirror_cp.hash)?;
        log.size()
    };
    let missing_entries = if local_size < mirror_cp.size {
        client.fetch_entries(local_size, mirror_cp.size).await?
    } else {
        Vec::new()
    };
    Ok(Issuer::recover_tail_from_mirror_entries(
        log_dir,
        signer,
        db_path,
        identity,
        hwm_store,
        &mirror_cp,
        &missing_entries,
    )?)
}

/// Runs the mirror handshake once and issues certificates whose subtree signature verified.
///
/// `mirror_public` is the ML-DSA-44 SPKI the CA verifies with. It is not a [`Signer`].
/// An empty `add-checkpoint` 200 is not a mirror signature. Rows stay `logged`, with
/// `certificate_pem` empty, when the mirror refuses or a signature does not verify.
///
/// `mirror_root` is a PEM trust anchor required when `mirror_url` is `https`.
///
/// # Errors
///
/// Each row is published only after its own verified subtree signature. Fails if the mirror is unreachable,
/// rejects a body, or no subtree signature verifies. `403` and `422` are not retried.
pub async fn publish(
    issuer: &mut Issuer,
    cosigner: &dyn Signer,
    mirror_public: &MlDsaPublicKey,
    mirror_url: &str,
    mirror_root: Option<&str>,
) -> Result<(), MirrorError> {
    let client = MirrorClient::new(mirror_url, mirror_root)?;
    publish_inner(
        IssuerAccess::Direct(issuer),
        CosignerAccess::Borrowed(cosigner),
        mirror_public,
        &client,
    )
    .await
}

/// Runs one mirror handshake against a shared `Mutex<Issuer>`, releasing the
/// lock before every HTTP call and offloading blocking HWM/checkpoint I/O onto
/// Tokio's blocking thread pool so mirror or HWM latency never stalls CA handlers.
///
/// # Errors
///
/// See [`publish`].
pub(crate) async fn publish_locked(
    issuer: &Arc<tokio::sync::Mutex<Issuer>>,
    cosigner: Arc<dyn Signer>,
    mirror_public: &MlDsaPublicKey,
    mirror_url: &str,
    mirror_root: Option<&str>,
) -> Result<(), MirrorError> {
    let client = MirrorClient::new(mirror_url, mirror_root)?;
    publish_locked_with_client(issuer, cosigner, mirror_public, &client).await
}

/// Same as [`publish_locked`], reusing a pre-built [`MirrorClient`] across ticks.
pub(crate) async fn publish_locked_with_client(
    issuer: &Arc<tokio::sync::Mutex<Issuer>>,
    cosigner: Arc<dyn Signer>,
    mirror_public: &MlDsaPublicKey,
    client: &MirrorClient,
) -> Result<(), MirrorError> {
    publish_inner(
        IssuerAccess::Locked(issuer),
        CosignerAccess::Shared(cosigner),
        mirror_public,
        client,
    )
    .await
}

type PublishSnapshot = Option<(
    CaIdentity,
    crate::Checkpoint,
    Vec<(IssuanceRecord, Inclusion, Vec<u8>)>,
)>;

fn checkpoint_snapshot(
    issuer: &mut Issuer,
    cosigner: &dyn Signer,
) -> Result<PublishSnapshot, MirrorError> {
    let identity = issuer.identity().clone();
    let checkpoint = match issuer.checkpoint(cosigner) {
        Ok(checkpoint) => checkpoint,
        Err(IssueError::Log(LogError::Refused)) if issuer.log().size() == 0 => {
            return Ok(None);
        }
        Err(err) => return Err(MirrorError::from(err)),
    };
    let logged = issuer.list_logged()?;
    if checkpoint.inclusions.is_empty() && logged.is_empty() {
        return Ok(None);
    }
    let mut items = Vec::with_capacity(logged.len());
    for row in logged {
        let inclusion = issuer.log().inclusion(row.index)?;
        let entry_bytes = issuer.log().entry(row.index)?;
        items.push((row, inclusion, entry_bytes));
    }
    Ok(Some((identity, checkpoint, items)))
}

async fn publish_inner(
    mut issuer: IssuerAccess<'_>,
    cosigner: CosignerAccess<'_>,
    mirror_public: &MlDsaPublicKey,
    mirror_client: &MirrorClient,
) -> Result<(), MirrorError> {
    let snapshot = match cosigner {
        CosignerAccess::Borrowed(signer) => {
            issuer
                .with(|issuer| checkpoint_snapshot(issuer, signer))
                .await?
        }
        CosignerAccess::Shared(signer) => {
            issuer
                .with_blocking(move |issuer| checkpoint_snapshot(issuer, signer.as_ref()))
                .await??
        }
    };
    let Some((identity, checkpoint, items)) = snapshot else {
        return Ok(());
    };
    let verifier = verifier_for(identity.mirror_cosigner_name(), mirror_public)?;
    let note = Note::from_bytes(&checkpoint.note)?;
    let text = CheckpointText::from_bytes(note.text())?;
    if text.size() != checkpoint.size || text.origin() != identity.log_origin() {
        return Err(protocol("checkpoint"));
    }
    let acknowledged = post_checkpoint(
        mirror_client,
        &mut issuer,
        checkpoint.size,
        previous_size(&checkpoint),
        &note,
    )
    .await?;
    let (cosigned_size, cosigned_text, mirror_sig) = upload_entries(
        mirror_client,
        &mut issuer,
        acknowledged,
        checkpoint.size,
        &note,
        &verifier,
        &identity,
    )
    .await?;
    issuer
        .with(|issuer| issuer.record_mirror_cosigned_size(cosigned_size))
        .await?;
    // The reference note carries this one mirror signature. The CA line is not included.
    let reference = Note::new(&cosigned_text, std::slice::from_ref(&mirror_sig))?;
    // Rows are ordered by index. Reuse one signature for all rows covered by
    // the same historical subtree, including intervals from earlier runs.
    let mut previous: Option<CosignedHalf> = None;
    for (row, inclusion, entry_bytes) in items {
        let half = match previous.as_ref() {
            Some(half) if (half.start, half.end) == (inclusion.start, inclusion.end) => half,
            _ => previous.insert(
                sign_half(
                    mirror_client,
                    &mut issuer,
                    cosigned_size,
                    &inclusion,
                    &reference,
                    &verifier,
                    identity.log_origin(),
                )
                .await?,
            ),
        };
        let pem = assemble(&entry_bytes, &row, &inclusion, &half.signature, &identity)?;
        issuer
            .with(|issuer| issuer.mark_issued(&row.issuance_id, &pem))
            .await?;
        tracing::info!(
            issuance_id = %row.issuance_id,
            serial = %row.serial,
            log_index = row.index,
            "issuance.issued"
        );
    }
    let now = posix_now()?;
    let _ = issuer
        .with(|issuer| issuer.assemble_pending_landmarks(now))
        .await?;
    Ok(())
}

/// Signs the current `mtc-tlog@v0.2.0` `/landmarks` document at `now` with
/// `log_operator` (`SignerRole::LogOperator`, ML-DSA-87) and publishes it to
/// `{mirror_url}/mtc/mirror/landmarks` as a tagged `COSE_Sign1`.
///
/// # Errors
///
/// Fails closed if `log_operator` is not `SignerRole::LogOperator` (ML-DSA-87),
/// the document cannot be encoded or signed, or the serving host does not
/// return HTTP `200 OK` or `204 No Content`.
pub async fn publish_landmarks(
    issuer: &Issuer,
    log_operator: &dyn Signer,
    mirror_url: &str,
    mirror_root: Option<&str>,
    now: u64,
) -> Result<u64, MirrorError> {
    let client = MirrorClient::new(mirror_url, mirror_root)?;
    let (latest, cose) = build_signed_landmarks(issuer, log_operator, now)?;
    send_landmarks(&client, cose).await?;
    Ok(latest)
}

/// Signs and pushes `/landmarks` from a shared `Mutex<Issuer>`, releasing the
/// lock before signing and network I/O.
pub(crate) async fn publish_landmarks_locked_with_client(
    issuer: &tokio::sync::Mutex<Issuer>,
    log_operator: &dyn Signer,
    client: &MirrorClient,
    now: u64,
) -> Result<u64, MirrorError> {
    let (latest, encoded, log_origin) = {
        let guard = issuer.lock().await;
        let (latest, encoded) = encode_landmarks(&guard, now)?;
        (latest, encoded, guard.identity().log_origin().to_owned())
    };
    let cose = sign_landmarks_document(log_operator, &log_origin, &encoded)?;
    send_landmarks(client, cose).await?;
    Ok(latest)
}

pub(crate) fn build_signed_landmarks(
    issuer: &Issuer,
    log_operator: &dyn Signer,
    now: u64,
) -> Result<(u64, Vec<u8>), MirrorError> {
    let (latest, encoded) = encode_landmarks(issuer, now)?;
    let cose = sign_landmarks_document(log_operator, issuer.identity().log_origin(), &encoded)?;
    Ok((latest, cose))
}

/// Builds and encodes the `/landmarks` document. This is the only part that
/// needs the issuer; callers holding the issuer mutex should release it before
/// [`sign_landmarks_document`] so ML-DSA-87 signing does not block issuance.
pub(crate) fn encode_landmarks(issuer: &Issuer, now: u64) -> Result<(u64, String), MirrorError> {
    let doc = issuer.landmarks_document(now)?;
    let encoded = doc.encode(now)?;
    Ok((doc.latest_landmark, encoded))
}

/// Signs an encoded `/landmarks` document with the log operator key.
///
/// Fails closed if `log_operator` is not `SignerRole::LogOperator` (ML-DSA-87).
pub(crate) fn sign_landmarks_document(
    log_operator: &dyn Signer,
    log_origin: &str,
    encoded: &str,
) -> Result<Vec<u8>, MirrorError> {
    if log_operator.role() != SignerRole::LogOperator
        || log_operator.public_key().level() != MlDsaLevel::L87
    {
        return Err(protocol("log operator signer must be ML-DSA-87"));
    }
    sign_landmarks_with(
        log_origin,
        &log_operator.public_key().key_id(),
        encoded.as_bytes(),
        |tbs| log_operator.sign(tbs),
    )
    .map_err(|err| protocol(format!("landmarks sign: {err}")))
}

async fn send_landmarks(client: &MirrorClient, cose: Vec<u8>) -> Result<(), MirrorError> {
    let (status, _, _) = post_bytes(client, "landmarks", Some(COSE_SIGN1_MEDIA_TYPE), cose).await?;
    if !matches!(status, StatusCode::OK | StatusCode::NO_CONTENT) {
        return Err(protocol(format!("landmarks {status}")));
    }
    Ok(())
}

fn verifier_for(name: &str, public: &MlDsaPublicKey) -> Result<SubtreeV1NoteVerifier, MirrorError> {
    if public.level() != MlDsaLevel::L44 {
        return Err(protocol("mirror key"));
    }
    let name = KeyName::new(name.to_owned())?;
    let mut material = Vec::with_capacity(1 + public.raw().len());
    material.push(SignatureType::MlDsa44 as u8);
    material.extend_from_slice(public.raw());
    let id = compute_key_id(&name, &material[..1], &material[1..]);
    let encoded = format!("{name}+{id:08x}+{}", STANDARD.encode(&material));
    Ok(SubtreeV1NoteVerifier::new_from_encoded_key(&encoded)?)
}

fn http_client(
    mirror_url: &str,
    mirror_root: Option<&str>,
    client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<MirrorClient, MirrorError> {
    let url = validate_mirror_url(mirror_url, mirror_root)?;
    let has_client_auth = client_auth.is_some();
    let tls = if url.is_https {
        let pem = mirror_root.ok_or_else(|| protocol("mirror root"))?;
        let roots = arkavo_ca_api::pqtls::root_store(&arkavo_ca_api::pqtls::certs_from_pem(pem)?)?;
        let config = arkavo_ca_api::pqtls::client_config(roots, client_auth)?;
        Some(Arc::new(config))
    } else {
        if has_client_auth {
            return Err(protocol("mirror client auth requires https"));
        }
        None
    };
    Ok(MirrorClient {
        url,
        tls,
        has_client_auth,
        pool: Arc::new(tokio::sync::Mutex::new(None)),
        idle_timeout: MIRROR_IDLE_TIMEOUT,
    })
}

fn build_http_request(
    url: &ValidatedUrl,
    method: Method,
    target: &str,
    content_type: Option<&str>,
    body: Bytes,
) -> Result<Request<Full<Bytes>>, MirrorError> {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(target)
        .header(HOST, &url.host_header);
    if method != Method::GET || !body.is_empty() {
        builder = builder.header(CONTENT_LENGTH, body.len());
    }
    if let Some(content_type) = content_type {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    builder
        .body(Full::new(body))
        .map_err(|err| MirrorError::Http(err.to_string()))
}

fn response_requests_close(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("close"))
}

async fn connect_http1(
    url: &ValidatedUrl,
    tls: Option<&Arc<ClientConfig>>,
) -> Result<PooledConnection, MirrorError> {
    let tcp = TcpStream::connect((url.connect_host.as_str(), url.port))
        .await
        .map_err(|err| MirrorError::Http(err.to_string()))?;
    match tls {
        Some(tls) => {
            let server_name = ServerName::try_from(url.connect_host.clone())
                .map_err(|_| protocol("mirror server name"))?;
            let tls_stream = TlsConnector::from(Arc::clone(tls))
                .connect(server_name, tcp)
                .await
                .map_err(|err| MirrorError::Http(err.to_string()))?;
            handshake_http1(TokioIo::new(tls_stream)).await
        }
        None => handshake_http1(TokioIo::new(tcp)).await,
    }
}

async fn handshake_http1<IO>(io: IO) -> Result<PooledConnection, MirrorError>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(HTTP1_CLIENT_MAX_BUF_SIZE)
        .handshake(io)
        .await
        .map_err(|err| MirrorError::Http(err.to_string()))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(PooledConnection {
        id: NEXT_POOLED_CONN_ID.fetch_add(1, Ordering::Relaxed),
        sender,
        conn_task,
        reaper: None,
        idle_since: tokio::time::Instant::now(),
    })
}

async fn take_ready_connection(
    pool: &tokio::sync::Mutex<Option<PooledConnection>>,
    idle_timeout: Duration,
) -> Option<PooledConnection> {
    let mut conn = {
        let mut guard = pool.lock().await;
        guard.take()?
    };
    if let Some(reaper) = conn.reaper.take() {
        reaper.abort();
    }
    if conn.idle_since.elapsed() >= idle_timeout
        || conn.sender.is_closed()
        || conn.conn_task.is_finished()
    {
        return None;
    }
    conn.sender.ready().await.ok()?;
    Some(conn)
}

async fn post_bytes(
    client: &MirrorClient,
    endpoint_name: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> Result<(StatusCode, Option<String>, Vec<u8>), MirrorError> {
    let target = format!("{}/mtc/mirror/{endpoint_name}", client.url.base_path);
    send_http_request(
        client,
        Method::POST,
        &target,
        content_type,
        body,
        MAX_MIRROR_RESPONSE_BYTES,
    )
    .await
}

async fn send_http_request(
    client: &MirrorClient,
    method: Method,
    target: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
    max_response_bytes: usize,
) -> Result<(StatusCode, Option<String>, Vec<u8>), MirrorError> {
    let mut request =
        build_http_request(&client.url, method, target, content_type, Bytes::from(body))?;

    tokio::time::timeout(MIRROR_REQUEST_TIMEOUT, async {
        if let Some(mut pooled) = take_ready_connection(&client.pool, client.idle_timeout).await {
            match pooled.sender.try_send_request(request).await {
                Ok(response) => {
                    return finish_response(client, pooled, response, max_response_bytes).await;
                }
                Err(mut err) => {
                    drop(pooled);
                    if let Some(unsent) = err.take_message() {
                        request = unsent;
                    } else {
                        return Err(MirrorError::Http(err.into_error().to_string()));
                    }
                }
            }
        }
        let mut fresh = connect_http1(&client.url, client.tls.as_ref()).await?;
        fresh
            .sender
            .ready()
            .await
            .map_err(|err| MirrorError::Http(err.to_string()))?;
        let response = fresh
            .sender
            .send_request(request)
            .await
            .map_err(|err| MirrorError::Http(err.to_string()))?;
        finish_response(client, fresh, response, max_response_bytes).await
    })
    .await
    .map_err(|_| MirrorError::Http("mirror request timed out".to_owned()))?
}

async fn finish_response(
    client: &MirrorClient,
    mut conn: PooledConnection,
    response: http::Response<hyper::body::Incoming>,
    max_response_bytes: usize,
) -> Result<(StatusCode, Option<String>, Vec<u8>), MirrorError> {
    let status = response.status();
    let keep_alive = response.version() == http::Version::HTTP_11
        && !response_requests_close(response.headers());
    let mime = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .map(str::to_owned);
    if let Some(len) = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        && len > max_response_bytes as u64
    {
        return Err(protocol("mirror response too large"));
    }
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| MirrorError::Http(err.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if bytes.len().saturating_add(data.len()) > max_response_bytes {
                return Err(protocol("mirror response too large"));
            }
            bytes.extend_from_slice(&data);
        }
    }
    if keep_alive && !conn.sender.is_closed() && !conn.conn_task.is_finished() {
        conn.idle_since = tokio::time::Instant::now();
        let weak_pool = Arc::downgrade(&client.pool);
        let idle_timeout = client.idle_timeout;
        let id = conn.id;
        conn.reaper = Some(tokio::spawn(async move {
            tokio::time::sleep(idle_timeout).await;
            let Some(pool) = weak_pool.upgrade() else {
                return;
            };
            let mut guard = pool.lock().await;
            if guard.as_ref().is_some_and(|pooled| pooled.id == id)
                && let Some(mut expired) = guard.take()
            {
                expired.reaper = None;
                drop(expired);
            }
        }));
        let mut guard = client.pool.lock().await;
        *guard = Some(conn);
    }
    Ok((status, mime, bytes))
}

fn previous_size(checkpoint: &crate::Checkpoint) -> u64 {
    checkpoint
        .inclusions
        .first()
        .map_or(checkpoint.size, |inclusion| inclusion.index)
}

async fn post_checkpoint(
    client: &MirrorClient,
    issuer: &mut IssuerAccess<'_>,
    checkpoint_size: u64,
    initial_old_size: u64,
    note: &Note,
) -> Result<u64, MirrorError> {
    let mut old_size = initial_old_size;
    for attempt in 0..2 {
        let body = issuer
            .with(|issuer| {
                let proof = if old_size == 0 || old_size == checkpoint_size {
                    Vec::new()
                } else {
                    consistency_proof(checkpoint_size, old_size, issuer.log())?
                };
                Ok::<_, MirrorError>(serialize_add_checkpoint_request(old_size, &proof, note)?)
            })
            .await?;
        let (status, mime, bytes) = post_bytes(client, "add-checkpoint", None, body).await?;
        if status == StatusCode::OK {
            return Ok(old_size);
        }
        let is_tlog_size = mime
            .as_deref()
            .is_some_and(|value| value.eq_ignore_ascii_case(tlog_witness::CONTENT_TYPE_TLOG_SIZE));
        if attempt != 0 || status != StatusCode::CONFLICT || !is_tlog_size {
            return Err(protocol(format!("add-checkpoint {status}")));
        }
        let size = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.strip_suffix('\n'))
            .and_then(|digits| {
                digits
                    .parse::<u64>()
                    .ok()
                    .filter(|n| n.to_string() == digits)
            })
            .ok_or_else(|| protocol("mirror checkpoint size"))?;
        if size > checkpoint_size || size == old_size {
            return Err(protocol("inconsistent mirror checkpoint size"));
        }
        old_size = size;
    }
    Err(protocol("checkpoint negotiation"))
}

async fn upload_entries(
    client: &MirrorClient,
    issuer: &mut IssuerAccess<'_>,
    acknowledged: u64,
    initial_tree_size: u64,
    initial_note: &Note,
    verifier: &SubtreeV1NoteVerifier,
    identity: &CaIdentity,
) -> Result<(u64, Vec<u8>, NoteSignature), MirrorError> {
    let mut tree_size = initial_tree_size;
    let mut checkpoint_text = initial_note.text().to_vec();
    let mut active_note = Note::from_bytes(&initial_note.to_bytes())?;
    let mut start = acknowledged;
    let mut furthest = 0;
    let mut stalled = 0;
    let mut attempts = 0;
    let mut ticket = Vec::new();
    while stalled < MAX_ADD_ENTRY_ATTEMPTS && attempts < MAX_TOTAL_ADD_ENTRY_REQUESTS {
        attempts += 1;
        let body = issuer
            .with(|issuer| upload_body(issuer.log(), start, tree_size, &ticket))
            .await?;
        let (status, mime, bytes) = post_bytes(
            client,
            "add-entries",
            Some("application/octet-stream"),
            body,
        )
        .await?;
        if status == StatusCode::OK {
            let now = posix_now()?;
            let sig = select_mirror_signature(
                &bytes,
                &checkpoint_text,
                verifier,
                identity.mirror_cosigner_name(),
                now,
            )?;
            return Ok((tree_size, checkpoint_text, sig));
        }
        if matches!(status, StatusCode::ACCEPTED | StatusCode::CONFLICT)
            && is_mirror_info(mime.as_deref())
        {
            let info = MirrorInfo::parse(&bytes)?;
            if info.next_entry > info.tree_size {
                return Err(protocol("unexpected mirror upload range"));
            }
            if info.tree_size < tree_size {
                // Mirror's pending checkpoint is behind ours (e.g., mirror restarted);
                // re-submit our checkpoint from the mirror's advertised size.
                let _ = post_checkpoint(client, issuer, tree_size, info.tree_size, &active_note)
                    .await?;
                start = info.next_entry;
                ticket = Vec::new();
                stalled += 1;
                continue;
            }
            if info.tree_size > tree_size {
                // Mirror's pending checkpoint advanced (e.g., another checkpoint ran while
                // we released the issuer lock). Adopt our stored checkpoint if it matches.
                let expected_origin = identity.log_origin();
                let adopted = issuer
                    .with(|issuer| {
                        let Some(note_bytes) = issuer.log().checkpoint_note() else {
                            return Ok::<_, MirrorError>(None);
                        };
                        let latest_note = Note::from_bytes(note_bytes)?;
                        let parsed = CheckpointText::from_bytes(latest_note.text())?;
                        if parsed.origin() == expected_origin && parsed.size() == info.tree_size {
                            Ok(Some((latest_note.text().to_vec(), latest_note)))
                        } else {
                            Ok(None)
                        }
                    })
                    .await?;
                let Some((latest_text, latest_note)) = adopted else {
                    return Err(protocol("mirror pending checkpoint ahead"));
                };
                tree_size = info.tree_size;
                checkpoint_text = latest_text;
                active_note = latest_note;
                start = info.next_entry;
                furthest = start;
                stalled = 0;
                ticket = info.ticket;
                continue;
            }
            start = info.next_entry;
            if start > furthest {
                furthest = start;
                stalled = 0;
            } else {
                stalled += 1;
            }
            ticket = info.ticket;
            continue;
        }
        return Err(protocol(format!("add-entries {status}")));
    }
    Err(protocol("add-entries retries"))
}

fn is_mirror_info(mime: Option<&str>) -> bool {
    mime.is_some_and(|value| value.eq_ignore_ascii_case(MIRROR_INFO_CONTENT_TYPE))
}

fn upload_body(
    log: &IssuanceLog,
    start: u64,
    end: u64,
    ticket: &[u8],
) -> Result<Vec<u8>, MirrorError> {
    if start > end {
        return Err(protocol("upload range"));
    }
    let mut body = Vec::new();
    AddEntriesRequestHeader {
        log_origin: log.log_origin().to_owned(),
        upload_start: start,
        upload_end: end,
        ticket: ticket.to_vec(),
    }
    .write_to(&mut body)?;
    // One canonical package fits the mirror body limit even at maximum entry size.
    if let Some((range_start, range_end)) = package_ranges(start, end).next() {
        let aligned = range_start / PACKAGE_ALIGNMENT * PACKAGE_ALIGNMENT;
        let subtree = Subtree::new(aligned, range_end)?;
        let proof = subtree_consistency_proof(end, &subtree, log)?;
        let mut entries = Vec::new();
        for index in range_start..range_end {
            entries.push(log.entry(index)?);
        }
        EntryPackage { entries, proof }.write_to(&mut body)?;
    }
    Ok(body)
}

fn select_mirror_signature(
    body: &[u8],
    checkpoint_text: &[u8],
    verifier: &SubtreeV1NoteVerifier,
    mirror_cosigner_name: &str,
    now: u64,
) -> Result<NoteSignature, MirrorError> {
    let text = std::str::from_utf8(body).map_err(|_| protocol("signature lines"))?;
    if text.is_empty() || !text.ends_with('\n') || text.contains('\r') {
        return Err(protocol("malformed signature response"));
    }
    let mut best: Option<(u64, NoteSignature)> = None;
    for line in text.split_terminator('\n') {
        if !line.starts_with('\u{2014}') {
            return Err(protocol("malformed signature line"));
        }
        let signature =
            NoteSignature::from_bytes(line.as_bytes()).map_err(|_| protocol("signature line"))?;
        if signature.name().as_str() != mirror_cosigner_name || signature.id() != verifier.key_id()
        {
            continue;
        }
        let timestamp = checkpoint_timestamp(signature.signature())
            .filter(|ts| *ts != 0)
            .ok_or_else(|| protocol("invalid mirror checkpoint timestamp"))?;
        if !verifier.verify(checkpoint_text, signature.signature()) {
            return Err(protocol("invalid mirror checkpoint signature"));
        }
        if timestamp > now.saturating_add(MAX_FUTURE_SECS) {
            return Err(protocol("future mirror checkpoint timestamp"));
        }
        if best.as_ref().is_none_or(|(seen, _)| timestamp > *seen) {
            best = Some((timestamp, signature));
        }
    }
    best.map(|(_, signature)| signature)
        .ok_or_else(|| protocol("no mirror checkpoint signature"))
}

fn checkpoint_timestamp(blob: &[u8]) -> Option<u64> {
    let bytes = blob.get(..8)?;
    let mut head = [0u8; 8];
    head.copy_from_slice(bytes);
    Some(u64::from_be_bytes(head))
}

fn posix_now() -> Result<u64, MirrorError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| protocol("clock"))?
        .as_secs();
    if secs == 0 {
        return Err(protocol("clock"));
    }
    Ok(secs)
}

async fn sign_half(
    client: &MirrorClient,
    issuer: &mut IssuerAccess<'_>,
    checkpoint_size: u64,
    half: &Inclusion,
    reference: &Note,
    verifier: &SubtreeV1NoteVerifier,
    log_origin: &str,
) -> Result<CosignedHalf, MirrorError> {
    let subtree = Subtree::new(half.start, half.end)?;
    let body = issuer
        .with(|issuer| {
            let proof = subtree_consistency_proof(checkpoint_size, &subtree, issuer.log())?;
            Ok::<_, MirrorError>(serialize_sign_subtree_request(
                half.start, half.end, &half.hash, &proof, reference,
            )?)
        })
        .await?;
    let (status, _, bytes) = post_bytes(client, "sign-subtree", None, body).await?;
    // 403 is a client bug. Do not retry this body and do not send the CA note again.
    if status == StatusCode::FORBIDDEN {
        return Err(protocol("sign-subtree forbidden"));
    }
    if status == StatusCode::UNPROCESSABLE_ENTITY {
        return Err(protocol("sign-subtree proof"));
    }
    if status != StatusCode::OK {
        return Err(protocol(format!("sign-subtree {status}")));
    }
    let raw = parse_sign_subtree_response(&bytes)?;
    if !verifier.verify_subtree(log_origin, &subtree, &half.hash, &raw) {
        return Err(protocol("subtree signature"));
    }
    Ok(CosignedHalf {
        start: half.start,
        end: half.end,
        signature: raw,
    })
}

fn assemble(
    entry_bytes: &[u8],
    row: &IssuanceRecord,
    inclusion: &Inclusion,
    mirror_signature: &[u8],
    identity: &CaIdentity,
) -> Result<String, MirrorError> {
    if row.log_number != identity.log_number() {
        return Err(protocol("log number"));
    }
    let csr = CertReq::from_der(&row.csr_der).map_err(|_| protocol("csr"))?;
    let ca_id = identity.ca_trust_anchor_id().clone();
    let mirror_id = identity.mirror_trust_anchor_id().clone();
    let mut signatures = vec![
        Cosignature {
            cosigner_id: ca_id.clone(),
            signature: inclusion.signature.clone(),
        },
        Cosignature {
            cosigner_id: mirror_id,
            signature: mirror_signature.to_vec(),
        },
    ];
    signatures.sort_by(|left, right| anchor_order(&left.cosigner_id, &right.cosigner_id));
    let logged_entry = mtc::MtcLogEntry::decode(entry_bytes)?;
    let mtc::MtcLogEntryBody::Tbs(tbs) = logged_entry.body else {
        return Err(protocol("expected subscriber entry"));
    };
    let certificate = SubscriberCertificate {
        log_number: row.log_number,
        index: row.index,
        issuer: ca_id,
        not_before: unix_time(row.not_before)?,
        not_after: unix_time(row.not_after)?,
        subject: tbs.subject,
        extensions: tbs
            .extensions
            .ok_or_else(|| protocol("subscriber extensions"))?,
        spki: csr.info.public_key.clone(),
        proof: MtcProof {
            extensions: logged_entry.extensions,
            start: inclusion.start,
            end: inclusion.end,
            inclusion_proof: inclusion.proof.clone(),
            signatures,
        },
    };
    let encoded = certificate.log_entry()?.encode()?;
    if entry_bytes != encoded.as_slice() {
        return Err(protocol("entry"));
    }
    Ok(pem_encode("CERTIFICATE", &certificate.to_der()?))
}

fn anchor_order(left: &TrustAnchorId, right: &TrustAnchorId) -> std::cmp::Ordering {
    left.contents()
        .len()
        .cmp(&right.contents().len())
        .then_with(|| left.contents().cmp(right.contents()))
}

fn unix_time(secs: u64) -> Result<Time, MirrorError> {
    let date = der::DateTime::from_unix_duration(Duration::from_secs(secs))
        .map_err(|_| protocol("validity"))?;
    Ok(Time::from(date))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use arkavo_ca_api::keys::pem_decode;
    use arkavo_ca_api::{
        Identifier, IssuanceState, IssueRequest, MlDsaKey, MlDsaLevel, MlDsaPublicKey, Profile,
        Validation, ValidityHint,
    };
    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use http::{HeaderMap, StatusCode, header};
    use mtc::{SubscriberCertificate, evaluate_inclusion};
    use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_65};
    use signed_note::{KeyName, Note, NoteSignature, NoteVerifier};
    use tlog_checkpoint::CheckpointText;
    use tlog_core::Hash;
    use tlog_cosignature::subtree_v1::{
        SubtreeV1NoteVerifier, build_cosigned_message, checkpoint_cosignature,
    };
    use tlog_mirror::{AddEntriesRequestHeader, MIRROR_INFO_CONTENT_TYPE, MirrorInfo};
    use tlog_witness::{
        parse_add_checkpoint_request, parse_sign_subtree_request, serialize_sign_subtree_response,
    };

    use super::{MIRROR_COSIGNER_NAME, publish, verifier_for};
    use crate::log::LOG_ORIGIN;
    use crate::policy::{Client, Issuer};
    use crate::signer::{Signer, SignerRole, SoftwareSigner};

    const TICKET: &[u8] = b"mirror-ticket";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Happy,
        ForbidSubtree,
        CheckpointFails,
    }

    struct Live {
        mode: Mode,
        key: MlDsaKey,
        verifier: SubtreeV1NoteVerifier,
        db: PathBuf,
        logged_during_upload: bool,
        uploads: u32,
        size: u64,
        hash: Hash,
        ticket: Vec<u8>,
        next: u64,
        pending: u64,
    }

    type Shared = Arc<Mutex<Live>>;

    fn open_pair(dir: &Path) -> (SoftwareSigner, Issuer) {
        let pem = dir.join("cosigner.pem");
        let key = MlDsaKey::generate(MlDsaLevel::L44).expect("generate");
        key.write_pem_file(&pem).expect("pem");
        let signer = SoftwareSigner::open(SignerRole::CaCosigner, &pem).expect("signer");
        let issuer = Issuer::open(&dir.join("log"), &signer, &dir.join("ca.db")).expect("issuer");
        (signer, issuer)
    }

    fn request_one(now: u64) -> IssueRequest {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("key");
        let params = CertificateParams::new(vec!["mtc.example.test".to_owned()]).expect("params");
        let csr = params.serialize_request(&key).expect("csr");
        IssueRequest {
            request_id: "req-mirror".to_owned(),
            profile: Profile::MtcTlsServer,
            csr: URL_SAFE_NO_PAD.encode(csr.der()),
            identifiers: vec![Identifier {
                kind: "dns".to_owned(),
                value: "mtc.example.test".to_owned(),
                validation: Validation {
                    method: "http-01".to_owned(),
                    validated_at: now,
                },
            }],
            validity_hint: ValidityHint::default(),
        }
    }

    fn accept_one(issuer: &mut Issuer) -> String {
        let now = fixture_now();
        let issued = issuer
            .issue(&Client::v0(), "ra-1", &request_one(now), now)
            .expect("issue");
        assert_eq!(issued.state, IssuanceState::Logged);
        let row = issuer.status(&issued.issuance_id).expect("status");
        assert_eq!(row.state, IssuanceState::Logged);
        assert!(row.certificate_pem.is_none());
        issued.issuance_id
    }

    fn mirror_key() -> (MlDsaKey, MlDsaPublicKey) {
        let key = MlDsaKey::generate(MlDsaLevel::L44).expect("mirror");
        let public = key.public_key().clone();
        (key, public)
    }

    fn live(mode: Mode, key: MlDsaKey, db: PathBuf) -> Shared {
        let verifier = verifier_for(MIRROR_COSIGNER_NAME, key.public_key()).expect("verifier");
        Arc::new(Mutex::new(Live {
            mode,
            key,
            verifier,
            db,
            logged_during_upload: false,
            uploads: 0,
            size: 0,
            hash: Hash::default(),
            ticket: Vec::new(),
            next: 0,
            pending: 0,
        }))
    }

    fn router(state: Shared) -> Router {
        Router::new()
            .route("/mtc/mirror/add-checkpoint", post(add_checkpoint))
            .route("/mtc/mirror/add-entries", post(add_entries))
            .route("/mtc/mirror/sign-subtree", post(sign_subtree))
            .with_state(state)
    }

    async fn serve(shared: Shared) -> String {
        let app = router(shared);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let app = app.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let service = hyper_util::service::TowerToHyperService::new(app);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                });
            }
        });
        format!("http://{addr}")
    }

    fn remember_checkpoint(live: &mut Live, body: &[u8]) -> bool {
        let Ok(parsed) = parse_add_checkpoint_request(body) else {
            return false;
        };
        let Ok(text) = CheckpointText::from_bytes(parsed.checkpoint.text()) else {
            return false;
        };
        live.uploads = 0;
        live.size = text.size();
        live.hash = *text.hash();
        true
    }

    async fn add_checkpoint(State(state): State<Shared>, body: Bytes) -> Response {
        let mut live = state.lock().expect("mirror");
        if live.mode == Mode::CheckpointFails {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let Ok(request) = parse_add_checkpoint_request(&body) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if request.old_size != live.size {
            return (
                StatusCode::CONFLICT,
                [(header::CONTENT_TYPE, tlog_witness::CONTENT_TYPE_TLOG_SIZE)],
                format!("{}\n", live.size),
            )
                .into_response();
        }
        if !remember_checkpoint(&mut live, &body) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        StatusCode::OK.into_response()
    }

    fn is_octet_stream(headers: &HeaderMap) -> bool {
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| {
                value
                    .trim()
                    .eq_ignore_ascii_case("application/octet-stream")
            })
    }

    fn still_logged(db: &Path) -> bool {
        let Ok(store) = crate::store::Store::open(db) else {
            return false;
        };
        let Ok(rows) = store.list_logged() else {
            return false;
        };
        !rows.is_empty()
            && rows
                .iter()
                .all(|row| row.state == IssuanceState::Logged && row.certificate_pem.is_none())
    }

    async fn add_entries(State(state): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
        if !is_octet_stream(&headers) {
            return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
        }
        let mut cursor = std::io::Cursor::new(body.as_ref());
        let Ok(header) = AddEntriesRequestHeader::read_from(&mut cursor) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let mut live = state.lock().expect("mirror");
        live.uploads += 1;
        if live.uploads == 1 {
            return first_upload(&mut live, &header);
        }
        if header.ticket != live.ticket
            || header.upload_start != live.next
            || header.upload_end != live.pending
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let line = mirror_checkpoint_line(&live);
        (StatusCode::OK, line).into_response()
    }

    fn first_upload(live: &mut Live, header: &AddEntriesRequestHeader) -> Response {
        if !header.ticket.is_empty()
            || header.upload_start > live.size
            || header.upload_end != live.size
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        // Observed before the response is returned, while the row is still logged.
        live.logged_during_upload = still_logged(&live.db);
        let ticket = TICKET.to_vec();
        live.ticket = ticket.clone();
        live.next = header.upload_end;
        live.pending = header.upload_end;
        let info = MirrorInfo {
            tree_size: header.upload_end,
            next_entry: header.upload_end,
            ticket,
        };
        (
            StatusCode::ACCEPTED,
            [(header::CONTENT_TYPE, MIRROR_INFO_CONTENT_TYPE)],
            info.to_body(),
        )
            .into_response()
    }

    fn fixture_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            .max(1)
    }

    fn mirror_checkpoint_line(live: &Live) -> Vec<u8> {
        let name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).expect("name");
        let timestamp = fixture_now();
        let message =
            build_cosigned_message(&name, timestamp, LOG_ORIGIN, 0, live.size, &live.hash);
        let raw = live.key.sign(&message).expect("sign checkpoint");
        let blob = checkpoint_cosignature(timestamp, &raw);
        NoteSignature::new(name, live.verifier.key_id(), blob).to_bytes()
    }

    fn mirror_note(live: &Live, note: &Note) -> bool {
        let signatures = note.signatures();
        if signatures.len() != 1 {
            return false;
        }
        let signature = &signatures[0];
        signature.name().as_str() == MIRROR_COSIGNER_NAME
            && signature.id() == live.verifier.key_id()
            && live.verifier.verify(note.text(), signature.signature())
    }

    async fn sign_subtree(State(state): State<Shared>, body: Bytes) -> Response {
        let live = state.lock().expect("mirror");
        if live.mode == Mode::ForbidSubtree {
            return StatusCode::FORBIDDEN.into_response();
        }
        let Ok(parsed) = parse_sign_subtree_request(&body) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if !mirror_note(&live, &parsed.checkpoint) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).expect("name");
        let message = build_cosigned_message(
            &name,
            0,
            LOG_ORIGIN,
            parsed.subtree_start,
            parsed.subtree_end,
            &parsed.subtree_hash,
        );
        let raw = live.key.sign(&message).expect("sign subtree");
        (StatusCode::OK, serialize_sign_subtree_response(&raw)).into_response()
    }

    fn verify_cosignature(
        public: &MlDsaPublicKey,
        name: &str,
        start: u64,
        end: u64,
        hash: &Hash,
        signature: &[u8],
    ) {
        let key_name = KeyName::new(name.to_owned()).expect("name");
        let message = build_cosigned_message(&key_name, 0, LOG_ORIGIN, start, end, hash);
        public.verify(&message, signature).expect(name);
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn mirror_cosign_issues_the_logged_certificate() {
        let dir = tempfile::tempdir().expect("temp");
        let (signer, mut issuer) = open_pair(dir.path());
        let issuance_id = accept_one(&mut issuer);
        let (key, mirror_public) = mirror_key();
        let ca_public = signer.public_key().clone();
        let shared = live(Mode::Happy, key, dir.path().join("ca.db"));
        let url = serve(shared.clone()).await;
        publish(&mut issuer, &signer, &mirror_public, &url, None)
            .await
            .expect("publish");
        assert!(shared.lock().expect("live").logged_during_upload);
        let row = issuer.status(&issuance_id).expect("status");
        assert_eq!(row.state, IssuanceState::Issued);
        let pem = row.certificate_pem.expect("pem");
        let der = pem_decode(&pem, "CERTIFICATE").expect("der");
        let cert = SubscriberCertificate::from_der(&der).expect("cert");
        assert_eq!(cert.log_number, 1);
        assert_eq!(cert.index, 0);
        assert_eq!((cert.proof.start, cert.proof.end), (0, 1));
        let leaf = cert
            .log_entry()
            .expect("entry")
            .record_hash()
            .expect("leaf");
        let hash = evaluate_inclusion(&cert.proof, cert.index, leaf).expect("inclusion");
        assert_eq!(cert.proof.signatures.len(), 2);
        assert_eq!(cert.proof.signatures[0].cosigner_id.dotted(), "32473.1001");
        assert_eq!(cert.proof.signatures[1].cosigner_id.dotted(), "32473.1002");
        verify_cosignature(
            &ca_public,
            crate::COSIGNER_NAME,
            cert.proof.start,
            cert.proof.end,
            &hash,
            &cert.proof.signatures[0].signature,
        );
        verify_cosignature(
            &mirror_public,
            MIRROR_COSIGNER_NAME,
            cert.proof.start,
            cert.proof.end,
            &hash,
            &cert.proof.signatures[1].signature,
        );
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn mirror_sign_subtree_forbidden_stays_logged() {
        let dir = tempfile::tempdir().expect("temp");
        let (signer, mut issuer) = open_pair(dir.path());
        let issuance_id = accept_one(&mut issuer);
        let (key, mirror_public) = mirror_key();
        let shared = live(Mode::ForbidSubtree, key, dir.path().join("ca.db"));
        let url = serve(shared).await;
        let _ = publish(&mut issuer, &signer, &mirror_public, &url, None)
            .await
            .expect_err("forbidden");
        let row = issuer.status(&issuance_id).expect("status");
        assert_eq!(row.state, IssuanceState::Logged);
        assert!(row.certificate_pem.is_none());
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn publishes_old_and_new_intervals_after_restart() {
        let dir = tempfile::tempdir().expect("temp");
        let (signer, mut issuer) = open_pair(dir.path());
        let first = accept_one(&mut issuer);
        issuer
            .checkpoint(&signer)
            .expect("local checkpoint while mirror is offline");
        drop(issuer);
        let mut issuer = Issuer::open(&dir.path().join("log"), &signer, &dir.path().join("ca.db"))
            .expect("reopen");
        let now = fixture_now();
        let mut request = request_one(now);
        request.request_id = "second".to_owned();
        let second = issuer
            .issue(&Client::v0(), "ra-1", &request, now)
            .expect("second request");
        let (key, mirror_public) = mirror_key();
        let shared = live(Mode::Happy, key, dir.path().join("ca.db"));
        let url = serve(shared).await;
        publish(&mut issuer, &signer, &mirror_public, &url, None)
            .await
            .expect("recover");
        for (index, id) in [first, second.issuance_id].iter().enumerate() {
            let row = issuer.status(id).expect("stored issuance");
            assert_eq!(row.state, IssuanceState::Issued);
            let der = pem_decode(&row.certificate_pem.expect("pem"), "CERTIFICATE").expect("DER");
            let cert = SubscriberCertificate::from_der(&der).expect("certificate");
            assert_eq!(cert.index, index as u64);
            let leaf = cert
                .log_entry()
                .expect("entry")
                .record_hash()
                .expect("leaf hash");
            let root = evaluate_inclusion(&cert.proof, cert.index, leaf).expect("root");
            verify_cosignature(
                &mirror_public,
                MIRROR_COSIGNER_NAME,
                cert.proof.start,
                cert.proof.end,
                &root,
                &cert.proof.signatures[1].signature,
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn mirror_add_checkpoint_failure_stays_logged() {
        let dir = tempfile::tempdir().expect("temp");
        let (signer, mut issuer) = open_pair(dir.path());
        let issuance_id = accept_one(&mut issuer);
        let (key, mirror_public) = mirror_key();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("addr").port();
        drop(closed);
        let offline = format!("http://127.0.0.1:{port}");
        let _ = publish(&mut issuer, &signer, &mirror_public, &offline, None)
            .await
            .expect_err("offline");
        let row = issuer.status(&issuance_id).expect("status");
        assert_eq!(row.state, IssuanceState::Logged);
        assert!(row.certificate_pem.is_none());

        let shared = live(Mode::CheckpointFails, key, dir.path().join("ca.db"));
        let url = serve(shared).await;
        let _ = publish(&mut issuer, &signer, &mirror_public, &url, None)
            .await
            .expect_err("checkpoint");
        let row = issuer.status(&issuance_id).expect("status");
        assert_eq!(row.state, IssuanceState::Logged);
        assert!(row.certificate_pem.is_none());
    }

    #[test]
    fn select_mirror_signature_rejects_zero_timestamp_forged_and_malformed() {
        let (key, mirror_public) = mirror_key();
        let verifier = verifier_for(MIRROR_COSIGNER_NAME, &mirror_public).expect("verifier");
        let root = Hash([0x11u8; 32]);
        let checkpoint_text = format!(
            "{LOG_ORIGIN}\n1\n{}\n",
            base64::engine::general_purpose::STANDARD.encode(root.0)
        );
        let name = KeyName::new(MIRROR_COSIGNER_NAME.to_owned()).expect("name");

        // Subtree cosignature (timestamp == 0) must not be accepted as a checkpoint cosignature.
        let subtree_msg = build_cosigned_message(&name, 0, LOG_ORIGIN, 0, 1, &root);
        let subtree_sig = key.sign(&subtree_msg).expect("sign");
        let zero_ts_note_sig = NoteSignature::new(
            name.clone(),
            verifier.key_id(),
            checkpoint_cosignature(0, &subtree_sig),
        );
        let zero_body = zero_ts_note_sig.to_bytes();
        assert!(
            super::select_mirror_signature(
                &zero_body,
                checkpoint_text.as_bytes(),
                &verifier,
                MIRROR_COSIGNER_NAME,
                1_700_000_000,
            )
            .is_err()
        );

        // Valid timestamped checkpoint cosignature succeeds.
        let ts = 1_700_000_000u64;
        let cp_msg = build_cosigned_message(&name, ts, LOG_ORIGIN, 0, 1, &root);
        let cp_sig = key.sign(&cp_msg).expect("sign");
        let good_sig = NoteSignature::new(
            name.clone(),
            verifier.key_id(),
            checkpoint_cosignature(ts, &cp_sig),
        );
        let good_line = String::from_utf8(good_sig.to_bytes()).expect("utf8");
        assert!(good_line.ends_with('\n'));
        assert!(
            super::select_mirror_signature(
                good_line.as_bytes(),
                checkpoint_text.as_bytes(),
                &verifier,
                MIRROR_COSIGNER_NAME,
                ts,
            )
            .is_ok()
        );

        // Forged signature line for the same mirror key followed by a valid line must be rejected.
        let mut bad_cp_sig = cp_sig;
        bad_cp_sig[0] ^= 0xff;
        let bad_sig = NoteSignature::new(
            name,
            verifier.key_id(),
            checkpoint_cosignature(ts, &bad_cp_sig),
        );
        let bad_line = String::from_utf8(bad_sig.to_bytes()).expect("utf8");
        let mixed = format!("{bad_line}{good_line}");
        assert!(
            super::select_mirror_signature(
                mixed.as_bytes(),
                checkpoint_text.as_bytes(),
                &verifier,
                MIRROR_COSIGNER_NAME,
                ts,
            )
            .is_err()
        );

        // Non-signature / unframed lines must be rejected.
        let malformed = format!("garbage\n{good_line}");
        assert!(
            super::select_mirror_signature(
                malformed.as_bytes(),
                checkpoint_text.as_bytes(),
                &verifier,
                MIRROR_COSIGNER_NAME,
                ts,
            )
            .is_err()
        );
        let missing_newline = good_line.trim_end_matches('\n');
        assert!(
            super::select_mirror_signature(
                missing_newline.as_bytes(),
                checkpoint_text.as_bytes(),
                &verifier,
                MIRROR_COSIGNER_NAME,
                ts,
            )
            .is_err()
        );
    }

    #[test]
    fn validate_mirror_url_rejects_malformed_urls_and_normalizes_paths() {
        // Test URL validation directly (independent of trust-root PEM parsing).
        assert!(super::validate_mirror_url("https://127.0.0.1:8701", Some("pem")).is_ok());
        assert!(matches!(
            super::http_client("https://127.0.0.1:8701", Some("pem"), None),
            Err(super::MirrorError::Tls(_))
        ));

        for invalid in [
            " https://127.0.0.1:8701",
            "https://127.0.0.1:8701 ",
            "https://127.0.0.1:8701?x=1",
            "https://127.0.0.1:8701#frag",
            "https://user:pass@127.0.0.1:8701",
            "https://127.0.0.1:0",
            "https://127.0.0.1:0443",
            "https://mirror.example:65536",
            "https://mirror.example:999999",
            "https://mirror.example:",
            "https://mirror.example:abc",
            "https://mirror.example:+443",
            "https://[::1]:65536",
            "https://[::1]:0",
            "https://[::1]:",
            "https://",
            "https://mirror.example/%2e%2e/live",
            "https://mirror.example/a\\b",
        ] {
            let err = super::validate_mirror_url(invalid, Some("pem"))
                .expect_err(&format!("expected URL rejection for {invalid}"));
            assert!(
                matches!(err, super::MirrorError::Protocol(_)),
                "unexpected error kind for {invalid}: {err}"
            );
            assert!(
                super::parse_https_base_url(invalid).is_err(),
                "parse_https_base_url should reject {invalid}"
            );
        }

        assert!(matches!(
            super::validate_mirror_url("http://127.0.0.1:8701", Some("pem")),
            Err(super::MirrorError::Protocol(_))
        ));
        assert!(matches!(
            super::validate_mirror_url("http://example.com:8701", None),
            Err(super::MirrorError::Protocol(_))
        ));
        assert!(matches!(
            super::validate_mirror_url("https://127.0.0.1:8701", None),
            Err(super::MirrorError::Protocol(_))
        ));

        let v6 = super::validate_mirror_url("https://[::1]:8701/prefix/", Some("pem")).expect("v6");
        assert_eq!(v6.as_str(), "https://[::1]:8701/prefix");
        assert_eq!(v6.connect_host, "::1");
        assert_eq!(v6.port, 8701);

        let normalized = super::parse_https_base_url("https://mirror.example/staging/../live/")
            .expect("normalized dot segments");
        assert_eq!(normalized.as_str(), "https://mirror.example/live");
        assert_eq!(normalized.base_path, "/live");
        assert_eq!(normalized.port, 443);

        let dot_only =
            super::parse_https_base_url("https://mirror.example/a/./b/").expect("dot segment");
        assert_eq!(dot_only.base_path, "/a/b");

        let interior_empty = super::parse_https_base_url("https://mirror.example/tenant//log/")
            .expect("interior empty segment");
        assert_eq!(
            interior_empty.as_str(),
            "https://mirror.example/tenant//log"
        );
        assert_eq!(interior_empty.base_path, "/tenant//log");

        let pop_empty = super::parse_https_base_url("https://mirror.example/tenant//../log")
            .expect("dot-dot pops empty segment");
        assert_eq!(pop_empty.base_path, "/tenant/log");
    }

    #[tokio::test]
    async fn mirror_client_reuses_http1_connection_and_recovers_after_close() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let accepts = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let requests_handler = Arc::clone(&requests);
        let app = Router::new().route(
            "/mtc/mirror/ping",
            post(move || {
                let requests_handler = Arc::clone(&requests_handler);
                async move {
                    let count = requests_handler.fetch_add(1, Ordering::SeqCst);
                    let mut headers = HeaderMap::new();
                    if count == 1 {
                        headers.insert(header::CONNECTION, http::HeaderValue::from_static("close"));
                    }
                    (StatusCode::OK, headers, format!("ok-{count}")).into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts_server = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accepts_server.fetch_add(1, Ordering::SeqCst);
                let app = app.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let service = hyper_util::service::TowerToHyperService::new(app);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        let client = super::MirrorClient::new(&format!("http://{addr}"), None).expect("client");
        let (s0, _, b0) = super::post_bytes(&client, "ping", None, Vec::new())
            .await
            .expect("first");
        assert_eq!((s0, b0), (StatusCode::OK, b"ok-0".to_vec()));
        let (s1, _, b1) = super::post_bytes(&client, "ping", None, Vec::new())
            .await
            .expect("second");
        assert_eq!((s1, b1), (StatusCode::OK, b"ok-1".to_vec()));
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "second request should reuse the pooled HTTP/1.1 connection"
        );

        // Second response sent `Connection: close`; third request must reconnect cleanly.
        let (s2, _, b2) = super::post_bytes(&client, "ping", None, Vec::new())
            .await
            .expect("third");
        assert_eq!((s2, b2), (StatusCode::OK, b"ok-2".to_vec()));
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn mirror_client_recovers_when_peer_drops_idle_keep_alive_socket() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let accepts = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (close_first_tx, close_first_rx) = tokio::sync::oneshot::channel::<()>();
        let accepts_server = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            let mut close_first_rx = Some(close_first_rx);
            for idx in 0..2 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accepts_server.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                loop {
                    if stream.readable().await.is_err() {
                        break;
                    }
                    match stream.try_read(&mut buf) {
                        Ok(_) => break,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(_) => break,
                    }
                }
                let body = format!("ok-{idx}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let mut written = 0;
                while written < response.len() {
                    if stream.writable().await.is_err() {
                        break;
                    }
                    match stream.try_write(&response.as_bytes()[written..]) {
                        Ok(0) => break,
                        Ok(n) => written += n,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(_) => break,
                    }
                }
                if let Some(rx) = close_first_rx.take() {
                    // Hold the socket open until the client has pooled it, then drop it.
                    let _ = rx.await;
                }
                drop(stream);
            }
        });

        let client = super::MirrorClient::new(&format!("http://{addr}"), None).expect("client");
        let (s0, _, b0) = super::post_bytes(&client, "ping", None, Vec::new())
            .await
            .expect("first");
        assert_eq!((s0, b0), (StatusCode::OK, b"ok-0".to_vec()));
        assert!(
            client.pool.lock().await.is_some(),
            "first keep-alive connection must enter the pool"
        );

        // Close the first server socket and wait until the pooled connection observes EOF.
        let _ = close_first_tx.send(());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let stale = {
                let guard = client.pool.lock().await;
                guard
                    .as_ref()
                    .is_some_and(|conn| conn.sender.is_closed() || conn.conn_task.is_finished())
            };
            if stale {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "pooled connection did not observe peer close"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let (s1, _, b1) = super::post_bytes(&client, "ping", None, Vec::new())
            .await
            .expect("second after peer idle drop");
        assert_eq!((s1, b1), (StatusCode::OK, b"ok-1".to_vec()));
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
        let _ = server.await;
    }

    #[tokio::test]
    async fn mirror_client_evicts_expired_idle_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let accepts = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/mtc/mirror/ping",
            post(|| async { (StatusCode::OK, "ok") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (first_closed_tx, first_closed_rx) = tokio::sync::oneshot::channel::<()>();
        let accepts_server = Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            let mut first_closed_tx = Some(first_closed_tx);
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accepts_server.fetch_add(1, Ordering::SeqCst);
                let app = app.clone();
                let closed_tx = first_closed_tx.take();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let service = hyper_util::service::TowerToHyperService::new(app);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(io, service)
                        .await;
                    if let Some(tx) = closed_tx {
                        let _ = tx.send(());
                    }
                });
            }
        });

        let mut client = super::MirrorClient::new(&format!("http://{addr}"), None).expect("client");
        client.idle_timeout = std::time::Duration::from_millis(30);
        let (s0, _, _) = super::post_bytes(&client, "ping", None, Vec::new())
            .await
            .expect("first");
        assert_eq!(s0, StatusCode::OK);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert!(client.pool.lock().await.is_some());

        // Without sending a second request, the peer must observe closure at the idle deadline.
        tokio::time::timeout(std::time::Duration::from_secs(2), first_closed_rx)
            .await
            .expect("idle connection was not closed at its deadline")
            .expect("closed signal");
        assert!(
            client.pool.lock().await.is_none(),
            "idle connection should be evicted from pool at its deadline"
        );

        let (s1, _, _) = super::post_bytes(&client, "ping", None, Vec::new())
            .await
            .expect("second after idle expiry");
        assert_eq!(s1, StatusCode::OK);
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "expired idle connection must be replaced with a fresh connection"
        );
        server.abort();
    }
}
