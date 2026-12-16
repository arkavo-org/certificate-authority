//! Restricted COSE API and public MTC trust endpoints.
//!
//! Request handlers leave a row `logged`. [`CaHttp::publish_once`] promotes rows the mirror accepts.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};
use tokio_rustls::TlsAcceptor;

use arkavo_ca_api::envelope::verify_request;
use arkavo_ca_api::keys::{hex_lower, pem_encode};
use arkavo_ca_api::{
    COSE_SIGN1_MEDIA_TYPE, EnvelopeError, IssuanceState, IssueRequest, IssueResponse, MlDsaLevel,
    MlDsaPublicKey, Operation, PROBLEM_MEDIA_TYPE, Problem, Profile, ReplayGuard, StatusRequest,
    StatusResponse, VerifierPolicy,
};
use axum::Router;
use axum::body::Bytes;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use coset::{CoseSign1Builder, HeaderBuilder, TaggedCborSerializable, iana};
use der::Encode;
use http::{HeaderMap, HeaderValue, StatusCode};
use rustls::ServerConfig;
use serde::Serialize;
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::timeout::TimeoutLayer;

use crate::caa::{self, CaaResolver, CaaVerdict, CaaVerdicts};
use crate::hwm::{HighWaterMarkStore, SharedFencedHwm};
use crate::identity::{CaIdentity, DEFAULT_CA_TRUST_ANCHOR_ID, IdentityError};
use crate::log::AllocatedLandmark;
use crate::metrics::{CaMetrics, GaugeSnapshot, PROMETHEUS_CONTENT_TYPE};
use crate::mirror::{
    MirrorClient, MirrorStartupCheck, parse_https_base_url, sign_landmarks_document,
};
use crate::policy::{
    RECOVERED_CLIENT_KID, caa_lookup_names, require_production_hwm, validate_issuer_domain,
    validate_namespace_suffix_with_private,
};
use crate::{
    Client, IssueError, Issuer, Signer, SignerBackend, SignerRole, ValidationMethod,
    require_distinct_spkis,
};

/// Default log prefix URL for development/test documentation PEN when omitted.
pub const DEFAULT_LOG_PREFIX: &str = "https://127.0.0.1:8700/mtc/ca/32473.1001";
/// Domain-separation external AAD matching `mtc_rustls::TRUST_BUNDLE_AAD`.
pub const TRUST_BUNDLE_AAD: &[u8] = b"arkavo-mtc-trust-bundle-v1";
/// Maximum concurrent TLS connections on the restricted listener.
pub const MAX_RESTRICTED_CONNECTIONS: usize = 64;
/// Maximum concurrent TLS connections on the public trust listener.
pub const MAX_PUBLIC_CONNECTIONS: usize = 128;
/// Maximum concurrent plain-HTTP connections on the optional admin listener.
pub const MAX_ADMIN_CONNECTIONS: usize = 32;
/// Maximum concurrent connections from one source address on the public listener.
pub const MAX_PUBLIC_CONNECTIONS_PER_ADDRESS: usize = 16;
/// Replaces [`MAX_PUBLIC_CONNECTIONS_PER_ADDRESS`] while at least half of
/// [`MAX_PUBLIC_CONNECTIONS`] are open, so a few addresses cannot hold every slot.
pub const MAX_PUBLIC_CONNECTIONS_PER_ADDRESS_WHEN_BUSY: usize = 2;

const DEFAULT_BUNDLE_LIFETIME_SECS: u64 = 7 * 86_400;
const BUNDLE_RENEW_BEFORE_SECS: u64 = 86_400;
const RESTRICTED_BODY_LIMIT: usize = 128 * 1024;
const PUBLIC_BODY_LIMIT: usize = 4 * 1024;
const RESTRICTED_CONCURRENCY_LIMIT: usize = 64;
const PUBLIC_CONCURRENCY_LIMIT: usize = 128;
const RESTRICTED_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const PUBLIC_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a connection may stay open, however active it is.
const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(300);
/// Time a request in progress gets to finish once its connection is too old.
const CONNECTION_CLOSE_GRACE: Duration = Duration::from_secs(15);
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(5);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);
const ACCEPT_WARN_INTERVAL: Duration = Duration::from_secs(5);
const HTTP1_MAX_HEADERS: usize = 32;
const HTTP1_MAX_BUF_SIZE: usize = 32 * 1024;
const MAX_ISSUANCE_ID_LEN: usize = 128;

const MIRROR_OPERATOR: &str = "Arkavo Activity; same operator; not independent";
const UNAUTHORIZED: &str = "urn:arkavo:ca:error:unauthorized";
const REPLAY: &str = "urn:arkavo:ca:error:replay";
const MALFORMED: &str = "urn:arkavo:ca:error:malformed";
const NOT_FOUND: &str = "urn:arkavo:ca:error:not-found";
const OVERLOADED: &str = "urn:arkavo:ca:error:overloaded";
/// Seconds a client should wait when the replay guard is full.
const REPLAY_CAPACITY_RETRY_AFTER: &str = "5";
const TIMEOUT: &str = "urn:arkavo:ca:error:timeout";
const INTERNAL: &str = "urn:arkavo:ca:error:internal";
const CACHE_CONTROL_PUBLIC: &str = "public, max-age=300";
const CACHE_CONTROL_NO_STORE: &str = "no-store";
const X_CONTENT_TYPE_OPTIONS_NOSNIFF: &str = "nosniff";

/// Why the HTTP service could not be constructed.
#[derive(Debug, thiserror::Error)]
pub enum CaHttpError {
    /// The issuance log or index could not be opened.
    #[error(transparent)]
    Issue(#[from] IssueError),
    /// The CA certificate or a trust anchor id could not be encoded.
    #[error(transparent)]
    Mtc(#[from] mtc::Error),
    /// The CA/mirror identity or documentation PEN policy was refused.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// A configured key or origin is not usable.
    #[error("{0}")]
    Config(&'static str),
}

/// Registration for one authorized RA client (`kid` + ML-DSA-87 key + scoped policy).
#[derive(Clone, Debug)]
pub struct RaClientRegistration {
    /// Optional explicit COSE `kid`; defaults to `public_key.key_id()` when `None`.
    pub kid: Option<String>,
    /// ML-DSA-87 COSE public key.
    pub public_key: MlDsaPublicKey,
    /// Allowed certificate profiles (`None` defaults to `[Profile::MtcTlsServer]`).
    pub profiles: Option<Vec<Profile>>,
    /// Allowed DNS namespace suffixes (`None` defaults to `[".test"]`).
    pub namespace_suffixes: Option<Vec<String>>,
    /// Allowed DCV methods (`None` defaults to `ValidationMethod::ALL`).
    pub allowed_validation_methods: Option<Vec<ValidationMethod>>,
    /// Explicit opt-in allowing private enterprise suffixes (e.g. `.internal`,
    /// `.corp.internal`) without public RFC 8659 CAA lookups. Public suffixes on the
    /// same client still enforce fail-closed RFC 8659 CAA.
    pub private_namespace: bool,
}

impl RaClientRegistration {
    /// Default `.test` registration using `public_key.key_id()` as `kid`.
    #[must_use]
    pub fn default_for_key(public_key: MlDsaPublicKey) -> Self {
        Self {
            kid: None,
            public_key,
            profiles: None,
            namespace_suffixes: None,
            allowed_validation_methods: None,
            private_namespace: false,
        }
    }
}

/// Inputs for [`CaHttp::open`]. The mirror key is a public key, not a [`Signer`].
pub struct CaHttpConfig {
    /// Issuance log directory.
    pub log_dir: PathBuf,
    /// SQLite index, created mode `0600`.
    pub database: PathBuf,
    /// Validated CA/mirror Trust Anchor IDs and issuance log number.
    pub identity: CaIdentity,
    /// Explicit opt-in required to run with documentation PEN `32473` outside `.test`.
    pub allow_documentation_pen: bool,
    /// Explicit opt-in required to run with [`SignerBackend::Software`] outside `.test`.
    pub allow_software_signer_in_production: bool,
    /// Unsafe opt-in to run outside `.test` without [`Self::hwm_store`].
    pub allow_missing_hwm_in_production: bool,
    /// CA cosigner. Signs log checkpoints and covering subtrees.
    pub signer: Arc<dyn Signer>,
    /// Mirror cosigner public key. Not wrapped in [`Signer`].
    pub mirror: MlDsaPublicKey,
    /// Registered RA COSE clients (at least one, pairwise-distinct SPKIs and unique `kid`s).
    pub clients: Vec<RaClientRegistration>,
    /// Origin used in trust URLs, without a trailing slash.
    pub public_origin: String,
    /// Optional trust-distribution signer (`SignerRole::LogOperator`, ML-DSA-87)
    /// used to sign `/trust/bundle.cose` and `/landmarks`.
    pub bundle_signer: Option<Arc<dyn Signer>>,
    /// Log prefix URL placed in the CA certificate and bundle (defaults to
    /// `identity.default_log_prefix()`).
    pub log_prefix_url: Option<String>,
    /// Optional CA anchor validity `(not_before, not_after)` in Unix seconds.
    pub ca_validity: Option<(u64, u64)>,
    /// Additional infrastructure SPKI DERs (TLS leaves/roots) blocked from subscriber issuance.
    pub blocked_spkis: Vec<Vec<u8>>,
    /// Active and rolling 7-day landmark cap (`None` defaults to `CQRP_MAX_ACTIVE_LANDMARKS`).
    pub max_active_landmarks: Option<usize>,
    /// CAA (RFC 8659) checking for public names outside `.test`. `None` keeps every
    /// non-`.test` public name refused with `caa-unsupported`.
    pub caa: Option<CaaConfig>,
    /// Optional maximum allowed `log_size - mirror_cosigned_size` lag for `/readyz`.
    pub max_mirror_lag: Option<u64>,
    /// Optional external fenced high-water mark store preventing CA equivocation on DR restore.
    pub hwm_store: Option<Arc<dyn HighWaterMarkStore>>,
    /// Explicit one-time migration opt-in allowing an empty/uninitialized HWM
    /// store to be seeded from an already non-empty local log. Leave `false` in
    /// normal operation so an unmounted or wiped HWM backend fails closed.
    pub allow_hwm_bootstrap: bool,
    /// Optional startup mirror reconciliation outcome (`NoCheckpointPublished` on
    /// `404` or `Verified(MirrorCheckpoint)` on `200`). `None` means no mirror
    /// monitoring URL was configured.
    pub mirror_checkpoint: Option<MirrorStartupCheck>,
}

/// Signed and unsigned public trust and landmark artifacts exported from CA Core
/// so relying-party serving can run completely outside the signing process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicTrustArtifacts {
    /// `bundle.json` (version-1 MTC trust bundle).
    pub bundle_json: Vec<u8>,
    /// `bundle.cose` (ML-DSA-87 `COSE_Sign1` trust bundle when `LogOperator` is configured).
    pub bundle_cose: Option<Vec<u8>>,
    /// `mtc-ca.pem` (RFC 9925 unsigned MTC CA certificate PEM).
    pub ca_pem: String,
    /// `landmarks` (`c2sp.org/mtc-tlog@v0.2.0` UTF-8 landmarks document).
    pub landmarks: String,
    /// `landmarks.cose` (ML-DSA-87 `COSE_Sign1` landmarks document when `LogOperator` is configured).
    pub landmarks_cose: Option<Vec<u8>>,
}

/// CAA checking for names outside `.test`.
#[derive(Clone)]
pub struct CaaConfig {
    /// Issuer domain this CA accepts in an `issue` property, such as `ca.arkavo.net`.
    pub issuer_domain: String,
    /// Resolver used for the RFC 8659 §3 tree climb.
    pub resolver: Arc<dyn CaaResolver>,
}

struct CaaState {
    issuer_domain: String,
    resolver: Arc<dyn CaaResolver>,
}

/// Shared CA HTTP state. Cheap to clone.
#[derive(Clone)]
pub struct CaHttp {
    inner: Arc<Inner>,
}

struct LandmarksCache {
    history: Vec<AllocatedLandmark>,
    signed: Option<(String, Vec<u8>)>,
}

struct RegisteredClient {
    policy: Client,
    public_key: MlDsaPublicKey,
}

struct Inner {
    identity: CaIdentity,
    issuer: Arc<Mutex<Issuer>>,
    publish_lock: Mutex<()>,
    landmarks_cache: RwLock<LandmarksCache>,
    /// Held while a request signs a changed landmark document.
    landmarks_signing: Arc<Mutex<()>>,
    metrics: CaMetrics,
    signer: Arc<dyn Signer>,
    log_operator: Option<Arc<dyn Signer>>,
    mirror: MlDsaPublicKey,
    clients: HashMap<String, RegisteredClient>,
    caa: Option<CaaState>,
    guard: ReplayGuard,
    http_store: Arc<std::sync::Mutex<crate::store::HttpStore>>,
    hwm_lease: Option<SharedFencedHwm>,
    origin: String,
    bundle_ca: BundleCa,
    anchor_not_after: u64,
    bundle: std::sync::Mutex<BundleCache>,
    // Single-flight renewal. Held while reserving a sequence and signing, so
    // the cache lock above is never held across a signer call.
    bundle_refresh: std::sync::Mutex<()>,
    max_mirror_lag: Option<u64>,
}

impl CaHttp {
    /// Opens the log and index and builds the MTC trust bundle.
    ///
    /// # Errors
    ///
    /// Fails when the log, database, identity, cosigner role, RA client set,
    /// or trust material is unusable.
    pub fn open(config: CaHttpConfig) -> Result<Self, CaHttpError> {
        if config.signer.role() != SignerRole::CaCosigner {
            return Err(CaHttpError::Config("signer must be the CA cosigner"));
        }
        if config.mirror.level() != MlDsaLevel::L44 {
            return Err(CaHttpError::Config("mirror public key must be ML-DSA-44"));
        }
        if let Some(bundle_signer) = &config.bundle_signer
            && bundle_signer.role() != SignerRole::LogOperator
        {
            return Err(CaHttpError::Config(
                "bundle signer must be the log operator (ML-DSA-87)",
            ));
        }
        if config.clients.is_empty() {
            return Err(CaHttpError::Config(
                "at least one registered RA client is required",
            ));
        }
        let origin = parse_https_base_url(&config.public_origin)
            .map_err(|_| CaHttpError::Config("public origin must be https"))?
            .as_str()
            .to_owned();
        let caa = match config.caa {
            Some(caa) => Some(CaaState {
                issuer_domain: validate_issuer_domain(&caa.issuer_domain)
                    .map_err(CaHttpError::Config)?,
                resolver: caa.resolver,
            }),
            None => None,
        };

        let mut clients: HashMap<String, RegisteredClient> =
            HashMap::with_capacity(config.clients.len());
        let mut client_spkis: Vec<(String, Vec<u8>)> = Vec::with_capacity(config.clients.len());
        let mut issues_outside_test = false;

        for reg in config.clients {
            if reg.public_key.level() != MlDsaLevel::L87 {
                return Err(CaHttpError::Config("RA client key must be ML-DSA-87"));
            }
            let kid = match reg.kid {
                Some(explicit) => {
                    if !valid_client_kid(&explicit) || explicit == RECOVERED_CLIENT_KID {
                        return Err(CaHttpError::Config(
                            "RA client kid must be 1..=128 ASCII graphic characters",
                        ));
                    }
                    explicit
                }
                None => reg.public_key.key_id(),
            };
            if clients.contains_key(&kid) {
                return Err(CaHttpError::Config("duplicate RA client kid"));
            }
            let profiles = match reg.profiles {
                Some(profiles) => {
                    if profiles.is_empty() {
                        return Err(CaHttpError::Config("RA client profiles must not be empty"));
                    }
                    profiles
                }
                None => vec![Profile::MtcTlsServer],
            };
            let allowed_validation_methods = match reg.allowed_validation_methods {
                Some(methods) => {
                    if methods.is_empty() {
                        return Err(CaHttpError::Config(
                            "allowed validation methods must not be empty",
                        ));
                    }
                    methods
                }
                None => ValidationMethod::ALL.to_vec(),
            };
            let raw_suffixes = match reg.namespace_suffixes {
                Some(suffixes) => {
                    if suffixes.is_empty() {
                        return Err(CaHttpError::Config(
                            "RA client namespace suffixes must not be empty",
                        ));
                    }
                    suffixes
                }
                None => vec![".test".to_owned()],
            };
            let mut validated_suffixes = Vec::with_capacity(raw_suffixes.len());
            for raw in &raw_suffixes {
                let normalized = validate_namespace_suffix_with_private(raw, reg.private_namespace)
                    .map_err(CaHttpError::Config)?;
                if !validated_suffixes.contains(&normalized) {
                    validated_suffixes.push(normalized);
                }
            }
            let policy = Client {
                kid: kid.clone(),
                profiles,
                namespace_suffixes: validated_suffixes,
                private_namespace: reg.private_namespace,
                allowed_validation_methods,
            };
            if caa.is_none() && policy.requires_caa() {
                return Err(CaHttpError::Config(
                    "a namespace suffix outside .test requires a CAA issuer domain",
                ));
            }
            if policy.issues_outside_test() {
                issues_outside_test = true;
            }
            client_spkis.push((format!("ra-client:{kid}"), reg.public_key.spki_der()));
            clients.insert(
                kid,
                RegisteredClient {
                    policy,
                    public_key: reg.public_key,
                },
            );
        }

        config
            .identity
            .validate_pen_policy(issues_outside_test, config.allow_documentation_pen)?;

        let uses_software_signer = config.signer.backend() == SignerBackend::Software
            || config
                .bundle_signer
                .as_ref()
                .is_some_and(|signer| signer.backend() == SignerBackend::Software);
        if issues_outside_test
            && uses_software_signer
            && !config.allow_software_signer_in_production
        {
            return Err(CaHttpError::Config(
                "software signer backend is refused outside .test without --allow-software-signer-in-production",
            ));
        }

        require_production_hwm(
            issues_outside_test,
            config.hwm_store.is_some(),
            config.allow_missing_hwm_in_production,
        )
        .map_err(CaHttpError::Config)?;

        let log_prefix = match config.log_prefix_url.as_deref() {
            Some(url) => validate_log_prefix(url)?,
            None => {
                if issues_outside_test || !config.identity.uses_documentation_pen() {
                    return Err(CaHttpError::Config(
                        "log_prefix_url is required for non-documentation PEN or non-.test namespaces",
                    ));
                }
                let default_prefix = config.identity.default_log_prefix();
                validate_log_prefix(&default_prefix)?
            }
        };

        let signer_spki = config.signer.public_key().spki_der();
        let mirror_spki = config.mirror.spki_der();
        let bundle_spki = config
            .bundle_signer
            .as_ref()
            .map(|s| s.public_key().spki_der());
        let mut distinct: Vec<(&str, &[u8])> = vec![
            ("ca-cosigner", signer_spki.as_slice()),
            ("mirror", mirror_spki.as_slice()),
        ];
        if let Some(spki) = &bundle_spki {
            distinct.push(("bundle-signer", spki.as_slice()));
        }
        for (label, spki) in &client_spkis {
            distinct.push((label.as_str(), spki.as_slice()));
        }
        require_distinct_spkis(distinct)
            .map_err(|_| CaHttpError::Config("configured CA/mirror/RA SPKIs must be distinct"))?;

        let (bundle_ca, validity) = bundle_anchor(
            &config.identity,
            config.signer.as_ref(),
            &config.mirror,
            &log_prefix,
            config.ca_validity,
        )?;
        let mut issuer = Issuer::open_with_identity_and_startup(
            &config.log_dir,
            config.signer.as_ref(),
            &config.database,
            config.identity.clone(),
            config.hwm_store,
            config.allow_hwm_bootstrap,
            config.mirror_checkpoint.as_ref(),
        )?;
        let anchor_not_after = *validity.end();
        issuer.set_ca_validity(validity);
        if let Some(max_active) = config.max_active_landmarks {
            issuer
                .set_max_active_landmarks(max_active)
                .map_err(|_| CaHttpError::Config("invalid max active landmarks"))?;
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|_| CaHttpError::Config("system clock"))?;
        let http_store = crate::store::HttpStore::open(&config.database)?;
        let hwm_lease = issuer.log().hwm_lease();
        // Still start after the anchor expires so stored issuances stay
        // retrievable, but publish no bundle for it.
        let bundle = if now_secs < anchor_not_after {
            let sequence =
                reserve_bundle_sequence_from_store(hwm_lease.as_ref(), &http_store, now_secs)?;
            Some(Arc::new(TrustBundle::build(
                &bundle_ca,
                config.bundle_signer.as_deref(),
                sequence,
                now_secs,
                anchor_not_after,
            )?))
        } else {
            tracing::warn!(anchor_not_after, "trust.bundle.anchor_expired");
            None
        };
        let guard = ReplayGuard::default();
        for (kid, jti, retain_until) in http_store.load_active_replays(now_secs)? {
            if !guard.seed(&kid, &jti, retain_until, now_secs) {
                return Err(CaHttpError::Config(
                    "replay guard capacity exceeded during startup recovery",
                ));
            }
        }
        let mut blocked = vec![signer_spki, mirror_spki];
        if let Some(spki) = bundle_spki {
            blocked.push(spki);
        }
        blocked.extend(client_spkis.into_iter().map(|(_, spki)| spki));
        blocked.extend(config.blocked_spkis);
        issuer.block_spkis(blocked);
        let initial_landmarks = issuer.log().landmarks().to_vec();
        Ok(Self {
            inner: Arc::new(Inner {
                identity: config.identity,
                issuer: Arc::new(Mutex::new(issuer)),
                publish_lock: Mutex::new(()),
                landmarks_cache: RwLock::new(LandmarksCache {
                    history: initial_landmarks,
                    signed: None,
                }),
                landmarks_signing: Arc::new(Mutex::new(())),
                metrics: CaMetrics::new(),
                signer: config.signer,
                log_operator: config.bundle_signer,
                mirror: config.mirror,
                clients,
                caa,
                guard,
                http_store: Arc::new(std::sync::Mutex::new(http_store)),
                hwm_lease,
                origin,
                bundle_ca,
                anchor_not_after,
                bundle: std::sync::Mutex::new(BundleCache {
                    current: bundle,
                    retry_at: 0,
                }),
                bundle_refresh: std::sync::Mutex::new(()),
                max_mirror_lag: config.max_mirror_lag,
            }),
        })
    }

    /// Validated CA/mirror Trust Anchor IDs and log number.
    #[must_use]
    pub fn identity(&self) -> &CaIdentity {
        &self.inner.identity
    }

    /// Operational metrics registry.
    #[must_use]
    pub fn metrics(&self) -> &CaMetrics {
        &self.inner.metrics
    }

    /// Flushes and truncates the SQLite WAL cleanly during graceful shutdown.
    ///
    /// # Errors
    ///
    /// Fails if the SQLite WAL checkpoint cannot complete cleanly.
    pub async fn shutdown(&self) -> Result<(), IssueError> {
        let issuer = self.inner.issuer.lock().await;
        issuer.checkpoint_wal()
    }

    /// Entries currently in the issuance log.
    ///
    /// # Errors
    ///
    /// Fails when the issuance log cannot be read.
    pub async fn log_size(&self) -> Result<u64, IssueError> {
        let issuer = self.inner.issuer.lock().await;
        Ok(issuer.log().size())
    }

    /// One mirror handshake. Releases the issuer lock across network I/O.
    ///
    /// # Errors
    ///
    /// Returns the mirror error. A failure leaves rows `logged`.
    pub async fn publish_once(
        &self,
        mirror_url: &str,
        mirror_root: Option<&str>,
    ) -> Result<(), crate::mirror::MirrorError> {
        let _publish = self.inner.publish_lock.lock().await;
        let result = crate::mirror::publish_locked(
            &self.inner.issuer,
            Arc::clone(&self.inner.signer),
            &self.inner.mirror,
            mirror_url,
            mirror_root,
        )
        .await;
        if let Err(ref err) = result {
            self.inner.metrics.inc_mirror_rejected(&err.status_label());
        }
        result
    }

    /// One mirror handshake reusing a pre-built [`MirrorClient`].
    ///
    /// # Errors
    ///
    /// Returns the mirror error. A failure leaves rows `logged`.
    pub async fn publish_with_client(
        &self,
        client: &MirrorClient,
    ) -> Result<(), crate::mirror::MirrorError> {
        let _publish = self.inner.publish_lock.lock().await;
        let result = crate::mirror::publish_locked_with_client(
            &self.inner.issuer,
            Arc::clone(&self.inner.signer),
            &self.inner.mirror,
            client,
        )
        .await;
        if let Err(ref err) = result {
            self.inner.metrics.inc_mirror_rejected(&err.status_label());
        }
        result
    }

    /// Returns `true` when an ML-DSA-87 `SignerRole::LogOperator` key is configured
    /// for signing `/trust/bundle.cose` and `/landmarks` publications.
    #[must_use]
    pub fn has_log_operator(&self) -> bool {
        self.inner.log_operator.is_some()
    }

    /// Latest allocated landmark number (`0` when no landmarks exist yet).
    pub async fn latest_landmark_number(&self) -> u64 {
        let Ok(cache) = self.inner.landmarks_cache.read() else {
            let issuer = self.inner.issuer.lock().await;
            return issuer
                .log()
                .latest_landmark()
                .map_or(0, |landmark| landmark.number);
        };
        cache.history.last().map_or(0, |landmark| landmark.number)
    }

    /// `allocated_at` (Unix seconds) of the latest persisted landmark, if any.
    ///
    /// Used to time the landmark cadence from durable state rather than from
    /// process start, so frequent restarts do not postpone allocation.
    pub async fn latest_landmark_allocated_at(&self) -> Option<u64> {
        let Ok(cache) = self.inner.landmarks_cache.read() else {
            let issuer = self.inner.issuer.lock().await;
            return issuer
                .log()
                .latest_landmark()
                .map(|landmark| landmark.allocated_at);
        };
        cache.history.last().map(|landmark| landmark.allocated_at)
    }

    /// Allocates the next landmark at `now` covering mirror-cosigned entries
    /// (skipping cleanly when idle) and assembles landmark-relative MTCs.
    ///
    /// # Errors
    ///
    /// See [`Issuer::allocate_landmark`].
    pub async fn allocate_landmark_at(
        &self,
        now: u64,
    ) -> Result<Option<AllocatedLandmark>, IssueError> {
        let mut issuer = Arc::clone(&self.inner.issuer).lock_owned().await;
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let result = issuer.allocate_landmark(now);
            // The log may have committed before SQLite assembly failed. Sync
            // while still holding the issuer lock, even if the caller cancels.
            let history = issuer.log().landmarks();
            let mut cache = inner
                .landmarks_cache
                .write()
                .map_err(|_| IssueError::Encoding)?;
            let cached = cache.history.len();
            if history.len() > cached {
                cache.history.extend_from_slice(&history[cached..]);
                cache.signed = None;
            }
            result
        })
        .await
        .map_err(|_| IssueError::Encoding)?
    }

    /// Allocates the next landmark using the current system clock.
    ///
    /// # Errors
    ///
    /// Fails if the system clock is unavailable or landmark allocation fails.
    pub async fn allocate_landmark_now(&self) -> Result<Option<AllocatedLandmark>, IssueError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|_| crate::LogError::Timestamp)?;
        self.allocate_landmark_at(now).await
    }

    /// Signs the current `mtc-tlog@v0.2.0` `/landmarks` document with the
    /// configured `SignerRole::LogOperator` key and pushes it to
    /// `{mirror}/mtc/mirror/landmarks`.
    ///
    /// # Errors
    ///
    /// Fails closed if no log-operator signer is configured, the clock fails,
    /// or the serving host rejects the upload.
    pub async fn publish_landmarks_with_client(
        &self,
        client: &MirrorClient,
    ) -> Result<u64, crate::mirror::MirrorError> {
        let Some(operator) = self.inner.log_operator.as_deref() else {
            return Err(crate::mirror::MirrorError::Protocol(
                "log operator signer not configured".to_owned(),
            ));
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|_| crate::mirror::MirrorError::Protocol("clock".to_owned()))?;
        let _publish = self.inner.publish_lock.lock().await;
        let result = crate::mirror::publish_landmarks_locked_with_client(
            &self.inner.issuer,
            operator,
            client,
            now,
        )
        .await;
        if let Err(ref err) = result {
            self.inner.metrics.inc_mirror_rejected(&err.status_label());
        }
        result
    }

    fn bundle_cache(&self) -> Result<std::sync::MutexGuard<'_, BundleCache>, CaHttpError> {
        self.inner
            .bundle
            .lock()
            .map_err(|_| CaHttpError::Config("bundle cache poisoned"))
    }

    // Concurrent callers share one signed generation. Renewal holds only
    // `bundle_refresh` while reserving a sequence and signing, so readers keep
    // getting the cached bundle while it is unexpired, even if the signer stalls.
    fn bundle_at(&self, now: u64) -> Result<Arc<TrustBundle>, CaHttpError> {
        let anchor_not_after = self.inner.anchor_not_after;
        {
            let cache = self.bundle_cache()?;
            if !cache.renewal_due(now, anchor_not_after) {
                return cache.serve(now);
            }
        }
        let _refresh = match self.inner.bundle_refresh.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                if let Ok(bundle) = self.bundle_cache()?.serve(now) {
                    return Ok(bundle);
                }
                // Nothing servable: wait for the renewal in flight.
                self.inner
                    .bundle_refresh
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        };
        // Another caller may have renewed while this one waited.
        {
            let cache = self.bundle_cache()?;
            if !cache.renewal_due(now, anchor_not_after) {
                return cache.serve(now);
            }
        }
        let renewed = (|| {
            let sequence = self.reserve_bundle_sequence(now)?;
            TrustBundle::build(
                &self.inner.bundle_ca,
                self.inner.log_operator.as_deref(),
                sequence,
                now,
                anchor_not_after,
            )
        })();
        let mut cache = self.bundle_cache()?;
        match renewed {
            Ok(bundle) => cache.current = Some(Arc::new(bundle)),
            Err(err) => {
                tracing::warn!(error = %err, "trust.bundle.renewal_failed");
                cache.retry_at = now.saturating_add(60);
            }
        }
        cache.serve(now)
    }

    fn reserve_bundle_sequence(&self, now: u64) -> Result<u64, CaHttpError> {
        if let Some(hwm) = self.inner.hwm_lease.as_ref() {
            let local_seq = self
                .inner
                .http_store
                .lock()
                .map_err(|_| CaHttpError::Config("HTTP store poisoned"))?
                .current_bundle_sequence()?;
            let floor = now.max(local_seq.saturating_add(1)).max(1);
            let sequence = hwm
                .advance_bundle_sequence(floor)
                .map_err(|err| IssueError::Log(crate::LogError::HighWaterMark(err)))?;
            match self.inner.http_store.lock() {
                Ok(store) => {
                    if let Err(err) = store.mirror_bundle_sequence(sequence) {
                        tracing::warn!(
                            error = %err,
                            sequence,
                            "trust.bundle.sqlite_mirror_failed"
                        );
                    }
                }
                Err(_) => {
                    tracing::warn!(
                        sequence,
                        "trust.bundle.sqlite_mirror_failed: HTTP store poisoned"
                    );
                }
            }
            Ok(sequence)
        } else {
            Ok(self
                .inner
                .http_store
                .lock()
                .map_err(|_| CaHttpError::Config("HTTP store poisoned"))?
                .next_bundle_sequence(now)?)
        }
    }

    /// The landmark document as of now, and its signed form if that is cached.
    fn cached_landmarks_cose(&self) -> Result<(String, Option<Vec<u8>>), CaHttpError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CaHttpError::Config("system clock"))?
            .as_secs();
        let cache = self
            .inner
            .landmarks_cache
            .read()
            .map_err(|_| CaHttpError::Config("landmarks cache poisoned"))?;
        let encoded = encode_cached_landmarks(&cache.history, now)
            .ok_or(CaHttpError::Config("landmarks encode"))?;
        let signed = cache
            .signed
            .as_ref()
            .filter(|(text, _)| text == &encoded)
            .map(|(_, cose)| cose.clone());
        Ok((encoded, signed))
    }

    /// Returns the signed landmark document, signing it if an earlier caller has
    /// not. Callers hold `landmarks_signing`.
    fn sign_landmarks_cose(&self) -> Result<Vec<u8>, CaHttpError> {
        let (encoded, signed) = self.cached_landmarks_cose()?;
        if let Some(cose) = signed {
            return Ok(cose);
        }
        let operator = self
            .inner
            .log_operator
            .as_deref()
            .ok_or(CaHttpError::Config("log operator signer"))?;
        let cose = sign_landmarks_document(operator, self.inner.identity.log_origin(), &encoded)
            .map_err(|_| CaHttpError::Config("landmarks sign"))?;
        if let Ok(mut cache) = self.inner.landmarks_cache.write() {
            cache.signed = Some((encoded, cose.clone()));
        }
        Ok(cose)
    }

    async fn current_bundle(&self) -> Result<Arc<TrustBundle>, CaHttpError> {
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| CaHttpError::Config("system clock"))?
                .as_secs();
            state.bundle_at(now)
        })
        .await
        .map_err(|_| CaHttpError::Config("bundle task failed"))?
    }

    /// Refresh if due and return the bundle sequence and latest landmark.
    /// Publishers track both so an idle log still distributes new bundles.
    ///
    /// # Errors
    /// Fails if no current bundle can be served.
    pub async fn trust_artifact_version(&self) -> Result<(u64, u64), CaHttpError> {
        Ok((
            self.current_bundle().await?.sequence,
            self.latest_landmark_number().await,
        ))
    }

    /// Builds the full set of signed and unsigned public trust and landmark
    /// artifacts at `now` (`bundle.json`, `bundle.cose`, `mtc-ca.pem`,
    /// `landmarks`, `landmarks.cose`) without acquiring the issuance mutex.
    ///
    /// # Errors
    ///
    /// Fails if the landmark snapshot cannot be encoded or signed.
    pub fn public_trust_artifacts_at(&self, now: u64) -> Result<PublicTrustArtifacts, CaHttpError> {
        let bundle = self.bundle_at(now)?;
        let (encoded_landmarks, cached_cose) = {
            let cache = self
                .inner
                .landmarks_cache
                .read()
                .map_err(|_| CaHttpError::Config("landmarks cache poisoned"))?;
            let encoded = encode_cached_landmarks(&cache.history, now)
                .ok_or(CaHttpError::Config("landmarks encode"))?;
            let cached = cache
                .signed
                .as_ref()
                .filter(|(text, _)| text == &encoded)
                .map(|(_, cose)| cose.clone());
            (encoded, cached)
        };
        let landmarks_cose = match (self.inner.log_operator.as_deref(), cached_cose) {
            (Some(_), Some(cose)) => Some(cose),
            (Some(operator), None) => {
                let cose = sign_landmarks_document(
                    operator,
                    self.inner.identity.log_origin(),
                    &encoded_landmarks,
                )
                .map_err(|_| CaHttpError::Config("landmarks sign"))?;
                if let Ok(mut cache) = self.inner.landmarks_cache.write()
                    && encode_cached_landmarks(&cache.history, now).as_deref()
                        == Some(encoded_landmarks.as_str())
                {
                    cache.signed = Some((encoded_landmarks.clone(), cose.clone()));
                }
                Some(cose)
            }
            (None, _) => None,
        };
        Ok(PublicTrustArtifacts {
            bundle_json: bundle.json.clone(),
            bundle_cose: bundle.cose.clone(),
            ca_pem: self.inner.bundle_ca.ca_certificate_pem.clone(),
            landmarks: encoded_landmarks,
            landmarks_cose,
        })
    }

    /// Atomically exports public trust and landmark artifacts (`bundle.json`,
    /// `bundle.cose`, `mtc-ca.pem`, `landmarks`, `landmarks.cose`) to `dir`
    /// using `O_NOFOLLOW` temp+fsync+rename writes so an external object-storage
    /// or mirror pipeline can serve relying parties with zero CA Core ingress.
    ///
    /// # Errors
    ///
    /// Fails if the system clock is unavailable, artifacts cannot be encoded or
    /// signed, or atomic disk writes fail.
    pub fn export_trust_artifacts(&self, dir: &Path) -> Result<PublicTrustArtifacts, io::Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|_| io::Error::other("system clock unavailable"))?;
        self.export_trust_artifacts_at(dir, now)
    }

    /// Same as [`Self::export_trust_artifacts`], with an explicit Unix timestamp.
    ///
    /// # Errors
    ///
    /// Fails if artifacts cannot be encoded/signed or written durably to `dir`.
    pub fn export_trust_artifacts_at(
        &self,
        dir: &Path,
        now: u64,
    ) -> Result<PublicTrustArtifacts, io::Error> {
        let artifacts = self
            .public_trust_artifacts_at(now)
            .map_err(|err| io::Error::other(err.to_string()))?;
        crate::tiles::create_dir_durably(dir)?;
        // Remove obsolete signed files before replacing their unsigned peers.
        let mut removed_any = false;
        for (name, present) in [
            ("bundle.cose", artifacts.bundle_cose.is_some()),
            ("landmarks.cose", artifacts.landmarks_cose.is_some()),
        ] {
            if !present {
                match std::fs::remove_file(dir.join(name)) {
                    Ok(()) => removed_any = true,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
        }
        if removed_any {
            std::fs::File::open(dir)?.sync_all()?;
        }
        crate::tiles::write_durably(&dir.join("bundle.json"), &artifacts.bundle_json)?;
        if let Some(cose) = &artifacts.bundle_cose {
            crate::tiles::write_durably(&dir.join("bundle.cose"), cose)?;
        }
        crate::tiles::write_durably(&dir.join("mtc-ca.pem"), artifacts.ca_pem.as_bytes())?;
        crate::tiles::write_durably(&dir.join("landmarks"), artifacts.landmarks.as_bytes())?;
        if let Some(cose) = &artifacts.landmarks_cose {
            crate::tiles::write_durably(&dir.join("landmarks.cose"), cose)?;
        }
        Ok(artifacts)
    }

    /// Pushes all signed/public trust and landmark artifacts (`bundle.json`,
    /// `bundle.cose`, `mtc-ca.pem`, `landmarks`, `landmarks.cose`) out of CA Core
    /// over PQ-TLS to a downstream publishing endpoint.
    ///
    /// # Errors
    ///
    /// Fails if artifacts cannot be built/signed or any upload fails.
    pub async fn publish_trust_artifacts_with_client(
        &self,
        client: &MirrorClient,
    ) -> Result<(), crate::mirror::MirrorError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .map_err(|_| crate::mirror::MirrorError::Protocol("clock".to_owned()))?;
        let state = self.clone();
        let artifacts = tokio::task::spawn_blocking(move || state.public_trust_artifacts_at(now))
            .await
            .map_err(|_| {
                crate::mirror::MirrorError::Protocol("trust artifacts task failed".to_owned())
            })?
            .map_err(|err| crate::mirror::MirrorError::Protocol(err.to_string()))?;
        client
            .post_trust_artifact("bundle.json", "application/json", artifacts.bundle_json)
            .await?;
        if let Some(cose) = artifacts.bundle_cose {
            client
                .post_trust_artifact("bundle.cose", COSE_SIGN1_MEDIA_TYPE, cose)
                .await?;
        }
        client
            .post_trust_artifact(
                "mtc-ca.pem",
                "application/x-pem-file",
                artifacts.ca_pem.into_bytes(),
            )
            .await?;
        client
            .post_trust_artifact(
                "landmarks",
                mtc::LANDMARKS_CONTENT_TYPE,
                artifacts.landmarks.into_bytes(),
            )
            .await?;
        if let Some(cose) = artifacts.landmarks_cose {
            client
                .post_trust_artifact("landmarks.cose", COSE_SIGN1_MEDIA_TYPE, cose)
                .await?;
        }
        Ok(())
    }
}

/// Connection limits of one TLS listener.
#[derive(Clone, Copy, Debug)]
pub struct ConnectionLimits {
    max: usize,
    per_address: usize,
    /// Replaces `per_address` while at least half of `max` connections are open.
    per_address_when_busy: usize,
    lifetime: Duration,
}

impl ConnectionLimits {
    /// Limits of the public trust listener.
    pub const PUBLIC: Self = Self {
        max: MAX_PUBLIC_CONNECTIONS,
        per_address: MAX_PUBLIC_CONNECTIONS_PER_ADDRESS,
        per_address_when_busy: MAX_PUBLIC_CONNECTIONS_PER_ADDRESS_WHEN_BUSY,
        lifetime: MAX_CONNECTION_LIFETIME,
    };

    /// `max` connections in total, with no limit per address.
    #[must_use]
    pub const fn total(max: usize) -> Self {
        Self {
            max,
            per_address: max,
            per_address_when_busy: max,
            lifetime: MAX_CONNECTION_LIFETIME,
        }
    }
}

/// Open connections per source address.
#[derive(Clone, Default)]
struct AddressCounts(Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>);

/// Counts one open connection until dropped.
struct AddressSlot {
    counts: AddressCounts,
    address: IpAddr,
}

impl AddressCounts {
    fn try_open(&self, address: IpAddr, max: usize) -> Option<AddressSlot> {
        let address = address_key(address);
        let mut counts = self.0.lock().ok()?;
        let open = counts.get(&address).copied().unwrap_or(0);
        if open >= max {
            return None;
        }
        counts.insert(address, open + 1);
        Some(AddressSlot {
            counts: self.clone(),
            address,
        })
    }
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.counts.0.lock()
            && let Some(open) = counts.get_mut(&self.address)
        {
            *open = open.saturating_sub(1);
            if *open == 0 {
                counts.remove(&self.address);
            }
        }
    }
}

/// One IPv4 address, or one IPv6 /64, because an ordinary IPv6 network can use
/// any address in its /64.
fn address_key(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX))),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Serves `router` over PQ-TLS on `listener` with a hard concurrent-connection
/// cap, TLS handshake timeout, and HTTP/1.1-only header/buffer limits.
///
/// # Errors
///
/// Returns an I/O error if `listener.accept` fails non-transiently.
pub async fn serve_tls(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
    max_connections: usize,
) -> io::Result<()> {
    serve_tls_until(
        listener,
        tls,
        router,
        max_connections,
        std::future::pending(),
    )
    .await
}

/// Same as [`serve_tls`], stopping cleanly when `shutdown` resolves.
///
/// Tracks accepted connections and waits for them to terminate (with a bounded
/// graceful drain followed by abort) before returning.
///
/// # Errors
///
/// Returns an I/O error only if `listener.accept` fails with a fatal
/// listener-invalidating error.
pub async fn serve_tls_until<F>(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
    max_connections: usize,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()>,
{
    serve_tls_until_with_drain(
        listener,
        tls,
        router,
        max_connections,
        SHUTDOWN_DRAIN_TIMEOUT,
        shutdown,
    )
    .await
}

/// Same as [`serve_tls_until`], with an explicit connection drain timeout.
///
/// # Errors
///
/// Returns an I/O error only if `listener.accept` fails with a fatal
/// listener-invalidating error.
pub async fn serve_tls_until_with_drain<F>(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
    max_connections: usize,
    drain_timeout: Duration,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()>,
{
    serve_tls_with_limits(
        listener,
        tls,
        router,
        ConnectionLimits::total(max_connections),
        drain_timeout,
        shutdown,
    )
    .await
}

/// Same as [`serve_tls_until_with_drain`], with limits per source address.
///
/// # Errors
///
/// Returns an I/O error only if `listener.accept` fails with a fatal
/// listener-invalidating error.
pub async fn serve_tls_with_limits<F>(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
    limits: ConnectionLimits,
    drain_timeout: Duration,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()>,
{
    let acceptor = TlsAcceptor::from(tls);
    let permits = Arc::new(Semaphore::new(limits.max));
    let addresses = AddressCounts::default();
    let mut connections = tokio::task::JoinSet::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut shutdown = std::pin::pin!(shutdown);
    let mut accept_backoff = ACCEPT_BACKOFF_INITIAL;
    let mut last_accept_warn: Option<tokio::time::Instant> = None;
    let mut suppressed_accept_errors: u64 = 0;
    loop {
        let (stream, peer) = tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => {
                    accept_backoff = ACCEPT_BACKOFF_INITIAL;
                    accepted
                }
                Err(err) if is_fatal_accept_error(&err) => {
                    drop(listener);
                    shutdown_connections(&shutdown_tx, &mut connections, drain_timeout).await;
                    return Err(err);
                }
                Err(err) if is_connection_accept_error(&err) => continue,
                Err(err) => {
                    let now = tokio::time::Instant::now();
                    let should_warn = last_accept_warn
                        .is_none_or(|prev| now.duration_since(prev) >= ACCEPT_WARN_INTERVAL);
                    if should_warn {
                        tracing::warn!(
                            error = %err,
                            suppressed = suppressed_accept_errors,
                            backoff_ms = accept_backoff.as_millis(),
                            "accept error; backing off"
                        );
                        last_accept_warn = Some(now);
                        suppressed_accept_errors = 0;
                    } else {
                        suppressed_accept_errors = suppressed_accept_errors.saturating_add(1);
                    }
                    let delay = accept_backoff;
                    accept_backoff = accept_backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break,
                        () = tokio::time::sleep(delay) => continue,
                    }
                }
            },
        };
        let max_for_address = if permits.available_permits() <= limits.max / 2 {
            limits.per_address_when_busy
        } else {
            limits.per_address
        };
        let Some(address_slot) = addresses.try_open(peer.ip(), max_for_address) else {
            drop(stream);
            continue;
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        let mut conn_shutdown = shutdown_rx.clone();
        connections.spawn(async move {
            let _permit = permit;
            let _address_slot = address_slot;
            let tls_stream = tokio::select! {
                biased;
                () = wait_shutdown(&mut conn_shutdown) => return,
                accepted = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)) => {
                    let Ok(Ok(tls_stream)) = accepted else {
                        return;
                    };
                    tls_stream
                }
            };
            serve_http1_connection(
                tls_stream,
                router,
                &mut conn_shutdown,
                drain_timeout,
                limits.lifetime,
            )
            .await;
        });
    }
    drop(listener);
    shutdown_connections(&shutdown_tx, &mut connections, drain_timeout).await;
    Ok(())
}

/// Serves plain HTTP/1.1 on a loopback/admin listener (for `/healthz`, `/readyz`,
/// and `/metrics`) with bounded concurrency, timeouts, and graceful drain.
///
/// # Errors
///
/// Returns an I/O error only if `listener.accept` fails with a fatal
/// listener-invalidating error.
pub async fn serve_http_until<F>(
    listener: TcpListener,
    router: Router,
    max_connections: usize,
    drain_timeout: Duration,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()>,
{
    let permits = Arc::new(Semaphore::new(max_connections));
    let mut connections = tokio::task::JoinSet::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut shutdown = std::pin::pin!(shutdown);
    let mut accept_backoff = ACCEPT_BACKOFF_INITIAL;
    loop {
        let stream = tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    accept_backoff = ACCEPT_BACKOFF_INITIAL;
                    stream
                }
                Err(err) if is_fatal_accept_error(&err) => {
                    drop(listener);
                    shutdown_connections(&shutdown_tx, &mut connections, drain_timeout).await;
                    return Err(err);
                }
                Err(err) if is_connection_accept_error(&err) => continue,
                Err(_) => {
                    let delay = accept_backoff;
                    accept_backoff = accept_backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break,
                        () = tokio::time::sleep(delay) => continue,
                    }
                }
            },
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let router = router.clone();
        let mut conn_shutdown = shutdown_rx.clone();
        connections.spawn(async move {
            let _permit = permit;
            serve_http1_connection(
                stream,
                router,
                &mut conn_shutdown,
                drain_timeout,
                MAX_CONNECTION_LIFETIME,
            )
            .await;
        });
    }
    drop(listener);
    shutdown_connections(&shutdown_tx, &mut connections, drain_timeout).await;
    Ok(())
}

/// Serves one HTTP/1.1 connection until the client closes it, shutdown starts or
/// `lifetime` is over. A request in progress may still finish.
async fn serve_http1_connection<S>(
    stream: S,
    router: Router,
    conn_shutdown: &mut tokio::sync::watch::Receiver<bool>,
    drain_timeout: Duration,
    lifetime: Duration,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = hyper_util::rt::TokioIo::new(stream);
    let service = hyper_util::service::TowerToHyperService::new(router);
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT)
        .keep_alive(true)
        .max_headers(HTTP1_MAX_HEADERS)
        .max_buf_size(HTTP1_MAX_BUF_SIZE);
    let mut conn = std::pin::pin!(builder.serve_connection(io, service));
    let grace = tokio::select! {
        biased;
        () = wait_shutdown(conn_shutdown) => drain_timeout,
        () = tokio::time::sleep(lifetime) => CONNECTION_CLOSE_GRACE,
        _ = conn.as_mut() => return,
    };
    conn.as_mut().graceful_shutdown();
    let _ = tokio::time::timeout(grace, conn).await;
}

async fn wait_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|&stopped| stopped).await;
}

async fn shutdown_connections(
    shutdown_tx: &tokio::sync::watch::Sender<bool>,
    connections: &mut tokio::task::JoinSet<()>,
    drain_timeout: Duration,
) {
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(drain_timeout, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    connections.abort_all();
    while connections.join_next().await.is_some() {}
}

fn is_fatal_accept_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::EBADF | libc::EINVAL | libc::ENOTSOCK | libc::EFAULT)
        )
    }
    #[cfg(not(unix))]
    {
        matches!(err.kind(), io::ErrorKind::InvalidInput)
    }
}

fn is_connection_accept_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(
            libc::ECONNABORTED
                | libc::ECONNRESET
                | libc::EPIPE
                | libc::ETIMEDOUT
                | libc::ENETDOWN
                | libc::ENETUNREACH
                | libc::EHOSTDOWN
                | libc::EHOSTUNREACH
                | libc::EPROTO
                | libc::ENOPROTOOPT
                | libc::EOPNOTSUPP
        )
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if matches!(err.raw_os_error(), Some(libc::ENONET)) {
        return true;
    }
    false
}

/// `POST /v1/issue` and `/v1/issue/status`.
pub fn restricted_router(state: CaHttp) -> Router {
    Router::new()
        .route("/v1/issue", post(issue))
        .route("/v1/issue/status", post(issue_status))
        .layer(DefaultBodyLimit::max(RESTRICTED_BODY_LIMIT))
        .layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(middleware_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(RESTRICTED_CONCURRENCY_LIMIT))
                .layer(TimeoutLayer::new(RESTRICTED_REQUEST_TIMEOUT)),
        )
        .with_state(state)
}

/// Public MTC trust and landmark routes.
pub fn public_router(state: CaHttp) -> Router {
    let canonical_landmarks = state.inner.identity.canonical_landmarks_path();
    let is_default_ca_id = state.inner.identity.ca_id_dotted() == DEFAULT_CA_TRUST_ANCHOR_ID;
    let mut router = Router::new()
        .route("/trust", get(trust_index))
        .route("/trust/bundle.json", get(trust_bundle))
        .route("/trust/bundle.cose", get(trust_bundle_cose))
        .route("/trust/ca.pem", get(ca_pem))
        .route("/trust/landmarks", get(landmarks_text))
        .route("/trust/landmarks.cose", get(landmarks_cose))
        .route(&canonical_landmarks, get(landmarks_text));
    if is_default_ca_id {
        router = router.route("/trust/mtc-ca-1001.pem", get(ca_pem));
    }
    router
        .layer(DefaultBodyLimit::max(PUBLIC_BODY_LIMIT))
        .layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(middleware_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(PUBLIC_CONCURRENCY_LIMIT))
                .layer(TimeoutLayer::new(PUBLIC_REQUEST_TIMEOUT)),
        )
        .with_state(state)
}

/// Optional loopback/admin operational routes (`GET /healthz`, `GET /readyz`, `GET /metrics`).
pub fn admin_router(state: CaHttp) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_text))
        .layer(DefaultBodyLimit::max(PUBLIC_BODY_LIMIT))
        .layer(
            ServiceBuilder::new()
                .layer(HandleErrorLayer::new(middleware_error))
                .layer(LoadShedLayer::new())
                .layer(ConcurrencyLimitLayer::new(MAX_ADMIN_CONNECTIONS))
                .layer(TimeoutLayer::new(PUBLIC_REQUEST_TIMEOUT)),
        )
        .with_state(state)
}

async fn healthz() -> axum::response::Response {
    json_response(StatusCode::OK, &HealthResponse { status: "ok" })
}

async fn readyz(State(state): State<CaHttp>) -> axum::response::Response {
    let guard = state.inner.issuer.lock().await;
    if let Err(err) = guard.health_check() {
        tracing::warn!(error = %err, "readyz.unhealthy");
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &ReadyResponse {
                ready: false,
                log_size: 0,
                mirror_cosigned_size: 0,
                mirror_lag: 0,
                reason: Some("storage-unhealthy"),
            },
        );
    }
    let log_size = guard.log().size();
    let Ok(mirror_cosigned_size) = guard.mirror_cosigned_size() else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &ReadyResponse {
                ready: false,
                log_size,
                mirror_cosigned_size: 0,
                mirror_lag: 0,
                reason: Some("mirror-state-unreadable"),
            },
        );
    };
    let mirror_lag = log_size.saturating_sub(mirror_cosigned_size);
    if !unix_now().is_ok_and(|now| guard.anchor_can_issue(now)) {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &ReadyResponse {
                ready: false,
                log_size,
                mirror_cosigned_size,
                mirror_lag,
                reason: Some("inactive-anchor"),
            },
        );
    }
    if let Some(max_lag) = state.inner.max_mirror_lag
        && mirror_lag > max_lag
    {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &ReadyResponse {
                ready: false,
                log_size,
                mirror_cosigned_size,
                mirror_lag,
                reason: Some("mirror-lag-exceeded"),
            },
        );
    }
    json_response(
        StatusCode::OK,
        &ReadyResponse {
            ready: true,
            log_size,
            mirror_cosigned_size,
            mirror_lag,
            reason: None,
        },
    )
}

async fn metrics_text(State(state): State<CaHttp>) -> axum::response::Response {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (log_size, mirror_cosigned_size, oldest_logged, active_landmarks, latest_landmark) = {
        let guard = state.inner.issuer.lock().await;
        let log_size = guard.log().size();
        let mirror_cosigned_size = guard.mirror_cosigned_size().unwrap_or(0);
        let oldest_logged = guard.oldest_logged_created_at().ok().flatten();
        let landmarks = guard.log().landmarks();
        let active_landmarks = landmarks.iter().filter(|lm| lm.expiry >= now).count();
        let latest_landmark = landmarks.last().map_or(0, |lm| lm.number);
        (
            log_size,
            mirror_cosigned_size,
            oldest_logged,
            active_landmarks,
            latest_landmark,
        )
    };
    let issuance_logged_age_seconds = oldest_logged.map_or(0, |ts| now.saturating_sub(ts));
    let body = state.inner.metrics.render_prometheus(GaugeSnapshot {
        issuance_logged_age_seconds,
        log_size,
        mirror_cosigned_size,
        active_landmarks,
        latest_landmark,
    });
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(CACHE_CONTROL_NO_STORE),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS_NOSNIFF),
            ),
        ],
        body,
    )
        .into_response()
}

async fn middleware_error(err: tower::BoxError) -> axum::response::Response {
    if err.is::<tower::timeout::error::Elapsed>() {
        problem(StatusCode::REQUEST_TIMEOUT, TIMEOUT, Some("timeout"))
    } else if err.is::<tower::load_shed::error::Overloaded>() {
        problem(
            StatusCode::SERVICE_UNAVAILABLE,
            OVERLOADED,
            Some("overloaded"),
        )
    } else {
        problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None)
    }
}

async fn issue(
    State(state): State<CaHttp>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    state.handle_issue(&headers, &body).await
}

async fn issue_status(
    State(state): State<CaHttp>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    state.handle_status(&headers, &body).await
}

async fn trust_index(State(state): State<CaHttp>) -> axum::response::Response {
    let origin = &state.inner.origin;
    let signed_bundle_url = state
        .inner
        .log_operator
        .as_ref()
        .map(|_| format!("{origin}/trust/bundle.cose"));
    let signed_landmarks_url = state
        .inner
        .log_operator
        .as_ref()
        .map(|_| format!("{origin}/trust/landmarks.cose"));
    let ca_cert_path = if state.inner.identity.ca_id_dotted() == DEFAULT_CA_TRUST_ANCHOR_ID {
        "/trust/mtc-ca-1001.pem"
    } else {
        "/trust/ca.pem"
    };
    public_json_response(
        StatusCode::OK,
        &TrustIndex {
            bundle_url: format!("{origin}/trust/bundle.json"),
            signed_bundle_url,
            ca_certificate_url: format!("{origin}{ca_cert_path}"),
            landmarks_url: format!("{origin}/trust/landmarks"),
            signed_landmarks_url,
        },
    )
}

async fn trust_bundle(State(state): State<CaHttp>) -> axum::response::Response {
    let Ok(bundle) = state.current_bundle().await else {
        return problem(StatusCode::SERVICE_UNAVAILABLE, INTERNAL, None);
    };
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(CACHE_CONTROL_PUBLIC),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS_NOSNIFF),
            ),
        ],
        bundle.json.clone(),
    )
        .into_response()
}

async fn trust_bundle_cose(State(state): State<CaHttp>) -> axum::response::Response {
    let Ok(bundle) = state.current_bundle().await else {
        return problem(StatusCode::SERVICE_UNAVAILABLE, INTERNAL, None);
    };
    let Some(cose) = &bundle.cose else {
        return problem(StatusCode::NOT_FOUND, NOT_FOUND, None);
    };
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(COSE_SIGN1_MEDIA_TYPE),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(CACHE_CONTROL_PUBLIC),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS_NOSNIFF),
            ),
        ],
        cose.clone(),
    )
        .into_response()
}

async fn ca_pem(State(state): State<CaHttp>) -> axum::response::Response {
    pem_response(&state.inner.bundle_ca.ca_certificate_pem)
}

fn encode_cached_landmarks(history: &[AllocatedLandmark], now: u64) -> Option<String> {
    let items: Vec<mtc::Landmark> = history
        .iter()
        .copied()
        .map(AllocatedLandmark::to_landmark)
        .collect();
    mtc::LandmarkDocument::from_history(&items, now)
        .ok()?
        .encode(now)
        .ok()
}

async fn landmarks_text(State(state): State<CaHttp>) -> axum::response::Response {
    let now = match unix_now() {
        Ok(now) => now,
        Err(response) => return response,
    };
    // Read exclusively from the isolated landmark snapshot cache so public GETs
    // never contend with restricted issuance on the `issuer` mutex.
    let encoded = {
        let Ok(cache) = state.inner.landmarks_cache.read() else {
            return problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None);
        };
        match encode_cached_landmarks(&cache.history, now) {
            Some(encoded) => encoded,
            None => return problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None),
        }
    };
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(mtc::LANDMARKS_CONTENT_TYPE),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(CACHE_CONTROL_PUBLIC),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS_NOSNIFF),
            ),
        ],
        encoded.into_bytes(),
    )
        .into_response()
}

async fn landmarks_cose(State(state): State<CaHttp>) -> axum::response::Response {
    if state.inner.log_operator.is_none() {
        return problem(StatusCode::NOT_FOUND, NOT_FOUND, None);
    }
    // Serve from the isolated landmark cache without acquiring `issuer`, and
    // cache the signed COSE_Sign1 envelope keyed by exact encoded document text
    // so unauthenticated public GETs cannot trigger per-request ML-DSA signing.
    match state.cached_landmarks_cose() {
        Ok((_, Some(cose))) => return cose_landmarks_response(cose),
        Ok((_, None)) => {}
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None),
    }
    // The document changed. One request signs it while the others wait here. The
    // task owns the lock, so a client that disconnects can't start another one.
    let signing = Arc::clone(&state.inner.landmarks_signing)
        .lock_owned()
        .await;
    let signed = tokio::task::spawn_blocking(move || {
        let _signing = signing;
        state.sign_landmarks_cose()
    })
    .await;
    match signed {
        Ok(Ok(cose)) => cose_landmarks_response(cose),
        _ => problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None),
    }
}

fn cose_landmarks_response(cose: Vec<u8>) -> axum::response::Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(COSE_SIGN1_MEDIA_TYPE),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(CACHE_CONTROL_PUBLIC),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS_NOSNIFF),
            ),
        ],
        cose,
    )
        .into_response()
}

impl CaHttp {
    async fn handle_issue(&self, headers: &HeaderMap, body: &[u8]) -> axum::response::Response {
        let verified = match self.verify(headers, body, Operation::Issue).await {
            Ok(verified) => verified,
            Err(response) => return response,
        };
        let req_hash = hex_lower(&verified.request_sha256);
        let request = match verified.body::<IssueRequest>() {
            Ok(request) => request,
            Err(_) => {
                tracing::warn!(
                    client_kid = %verified.kid,
                    request_sha256 = %req_hash,
                    "issuance.malformed"
                );
                return problem(StatusCode::BAD_REQUEST, MALFORMED, Some("malformed"));
            }
        };
        let request_id = request.request_id.clone();
        let validation_methods = summarize_validation_methods(&request.identifiers);
        let Some(client) = self
            .inner
            .clients
            .get(&verified.kid)
            .map(|registered| registered.policy.clone())
        else {
            self.inner.metrics.inc_envelope_rejected("unknown-key");
            return problem(StatusCode::UNAUTHORIZED, UNAUTHORIZED, None);
        };
        let kid = verified.kid.clone();
        // CAA lookups happen before the issuer lock so DNS latency never blocks other
        // issuances or landmark work. Policy consumes only the verdicts.
        let caa = self
            .resolve_caa(&client, &request, &verified.kid, &request_id)
            .await;
        let mut guard = Arc::clone(&self.inner.issuer).lock_owned().await;
        // DNS and the issuer lock can both take time. Use the decision time.
        let now = match unix_now() {
            Ok(now) => now,
            Err(response) => return response,
        };
        let result = tokio::task::spawn_blocking(move || {
            guard.issue_with_caa(&client, &kid, &request, now, &caa)
        })
        .await;
        let logged = match result {
            Ok(Ok(logged)) => logged,
            Ok(Err(err)) => {
                if let IssueError::Policy { detail } = &err {
                    self.inner.metrics.inc_policy_rejected(detail);
                }
                return issue_problem(
                    "issue",
                    &verified.kid,
                    &request_id,
                    &req_hash,
                    Some(&validation_methods),
                    &err,
                );
            }
            Err(_) => {
                tracing::error!(
                    op = "issue",
                    client_kid = %verified.kid,
                    request_id = %request_id,
                    request_sha256 = %req_hash,
                    "issuance.error"
                );
                return problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None);
            }
        };
        tracing::info!(
            client_kid = %verified.kid,
            request_id = %request_id,
            issuance_id = %logged.issuance_id,
            serial = %logged.serial,
            log_index = logged.index,
            validation_methods = %validation_methods,
            request_sha256 = %req_hash,
            "issuance.logged"
        );
        json_response(
            StatusCode::ACCEPTED,
            &IssueResponse {
                issuance_id: logged.issuance_id,
                state: logged.state,
                serial: logged.serial,
                log_number: Some(logged.log_number),
                index: Some(logged.index),
                retry_after: 1,
            },
        )
    }

    async fn resolve_caa(
        &self,
        client: &Client,
        request: &IssueRequest,
        kid: &str,
        request_id: &str,
    ) -> CaaVerdicts {
        let Some(state) = &self.inner.caa else {
            return CaaVerdicts::disabled();
        };
        let names = caa_lookup_names(client, request);
        if names.is_empty() {
            return CaaVerdicts::enabled([]);
        }
        let verdicts = caa::check_all(
            Arc::clone(&state.resolver),
            &state.issuer_domain,
            names.clone(),
            caa::REQUEST_BUDGET,
        )
        .await;
        for name in &names {
            let verdict = match verdicts.verdict(name) {
                Some(CaaVerdict::Permitted) => "permitted",
                Some(CaaVerdict::Forbidden) => "forbidden",
                Some(CaaVerdict::LookupFailed) => "lookup-failed",
                None => "timeout",
            };
            tracing::info!(
                client_kid = %kid,
                request_id = %request_id,
                name = %name,
                verdict,
                "caa.checked"
            );
        }
        verdicts
    }

    async fn handle_status(&self, headers: &HeaderMap, body: &[u8]) -> axum::response::Response {
        let verified = match self.verify(headers, body, Operation::IssueStatus).await {
            Ok(verified) => verified,
            Err(response) => return response,
        };
        let req_hash = hex_lower(&verified.request_sha256);
        let request = match verified.body::<StatusRequest>() {
            Ok(request) => request,
            Err(_) => {
                tracing::warn!(
                    client_kid = %verified.kid,
                    request_sha256 = %req_hash,
                    "issuance.status.malformed"
                );
                return problem(StatusCode::BAD_REQUEST, MALFORMED, Some("malformed"));
            }
        };
        if request.issuance_id.is_empty() || request.issuance_id.len() > MAX_ISSUANCE_ID_LEN {
            return problem(StatusCode::NOT_FOUND, NOT_FOUND, None);
        }
        let issuance_id = request.issuance_id.clone();
        let kid = verified.kid.clone();
        let guard = Arc::clone(&self.inner.issuer).lock_owned().await;
        let result =
            tokio::task::spawn_blocking(move || guard.status_for_client(&kid, &issuance_id)).await;
        let record = match result {
            Ok(Ok(record)) => record,
            Ok(Err(err)) => {
                return issue_problem(
                    "issue-status",
                    &verified.kid,
                    &request.issuance_id,
                    &req_hash,
                    None,
                    &err,
                );
            }
            Err(_) => {
                tracing::error!(
                    op = "issue-status",
                    client_kid = %verified.kid,
                    issuance_id = %request.issuance_id,
                    request_sha256 = %req_hash,
                    "issuance.error"
                );
                return problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None);
            }
        };
        if record.state == IssuanceState::Rejected {
            return problem(StatusCode::NOT_FOUND, NOT_FOUND, None);
        }
        let (certificate_pem, landmark_certificate_pem) = if record.state == IssuanceState::Issued {
            (record.certificate_pem, record.landmark_certificate_pem)
        } else {
            (None, None)
        };
        json_response(
            StatusCode::OK,
            &StatusResponse {
                state: record.state,
                serial: record.serial,
                certificate_pem,
                landmark_certificate_pem,
                not_before: Some(record.not_before),
                not_after: Some(record.not_after),
                detail: None,
            },
        )
    }

    async fn verify(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        op: Operation,
    ) -> Result<arkavo_ca_api::VerifiedRequest, axum::response::Response> {
        let op_name = operation_name(op);
        if !is_cose(headers) {
            tracing::warn!(op = op_name, reason = "content-type", "auth.failed");
            self.inner.metrics.inc_envelope_rejected("content-type");
            return Err(problem(StatusCode::UNAUTHORIZED, UNAUTHORIZED, None));
        }
        let now = unix_now()?;
        let verified = verify_request(
            body,
            |kid| {
                self.inner
                    .clients
                    .get(kid)
                    .map(|registered| registered.public_key.clone())
            },
            &VerifierPolicy::new(self.inner.identity.cose_audience()),
            &self.inner.guard,
            op,
            now,
        )
        .map_err(|err| envelope_problem(op_name, &err, &self.inner.metrics))?;

        // Persist the active `(kid, jti)` replay entry durably via the dedicated
        // WAL replay connection so replays survive restart without contending on
        // the issuance/checkpoint mutex.
        let kid = verified.kid.clone();
        let jti = verified.claims.jti.clone();
        let retain_until = verified
            .claims
            .exp
            .saturating_add(self.inner.guard.grace_secs());
        let http_store = Arc::clone(&self.inner.http_store);
        let persisted = tokio::task::spawn_blocking(move || {
            let mut guard = http_store.lock().map_err(|_| IssueError::Encoding)?;
            guard.record_replay(&kid, &jti, retain_until, now)
        })
        .await;
        match persisted {
            Ok(Ok(true)) => Ok(verified),
            Ok(Ok(false)) => {
                tracing::warn!(op = op_name, "auth.replay");
                self.inner.metrics.inc_envelope_rejected("replay");
                Err(problem(StatusCode::UNAUTHORIZED, REPLAY, Some("replay")))
            }
            Ok(Err(err)) => {
                tracing::error!(op = op_name, error = %err, "auth.replay_persist_failed");
                Err(problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None))
            }
            Err(_) => {
                tracing::error!(op = op_name, "auth.replay_persist_panicked");
                Err(problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None))
            }
        }
    }

    #[cfg(test)]
    async fn lock(&self) -> tokio::sync::MutexGuard<'_, Issuer> {
        self.inner.issuer.lock().await
    }
}

fn operation_name(op: Operation) -> &'static str {
    match op {
        Operation::Issue => "issue",
        Operation::IssueStatus => "issue-status",
    }
}

fn is_cose(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        == Some(COSE_SIGN1_MEDIA_TYPE)
}

fn unix_now() -> Result<u64, axum::response::Response> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None))?;
    if secs == 0 {
        return Err(problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None));
    }
    Ok(secs)
}

fn valid_client_kid(kid: &str) -> bool {
    !kid.is_empty() && kid.len() <= 128 && kid.bytes().all(|byte| byte.is_ascii_graphic())
}

fn envelope_problem(
    op: &str,
    err: &EnvelopeError,
    metrics: &CaMetrics,
) -> axum::response::Response {
    match err {
        EnvelopeError::Replay => {
            tracing::warn!(op = op, "auth.replay");
            metrics.inc_envelope_rejected("replay");
            problem(StatusCode::UNAUTHORIZED, REPLAY, Some("replay"))
        }
        EnvelopeError::ReplayCapacity => {
            tracing::warn!(op = op, "auth.guard_full");
            metrics.inc_envelope_rejected("replay-capacity");
            let mut response = problem(
                StatusCode::TOO_MANY_REQUESTS,
                OVERLOADED,
                Some("replay-capacity"),
            );
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from_static(REPLAY_CAPACITY_RETRY_AFTER),
            );
            response
        }
        EnvelopeError::Malformed(reason) => {
            tracing::warn!(op = op, reason = *reason, "auth.failed");
            metrics.inc_envelope_rejected("malformed");
            problem(StatusCode::UNAUTHORIZED, UNAUTHORIZED, None)
        }
        EnvelopeError::UnknownKey => {
            tracing::warn!(op = op, reason = "unknown-key", "auth.failed");
            metrics.inc_envelope_rejected("unknown-key");
            problem(StatusCode::UNAUTHORIZED, UNAUTHORIZED, None)
        }
        EnvelopeError::BadSignature => {
            tracing::warn!(op = op, reason = "bad-signature", "auth.failed");
            metrics.inc_envelope_rejected("bad-signature");
            problem(StatusCode::UNAUTHORIZED, UNAUTHORIZED, None)
        }
        EnvelopeError::Rejected(reason) => {
            tracing::warn!(op = op, reason = *reason, "auth.failed");
            metrics.inc_envelope_rejected(reason);
            problem(StatusCode::UNAUTHORIZED, UNAUTHORIZED, None)
        }
        EnvelopeError::Key(_) => {
            tracing::warn!(op = op, reason = "key", "auth.failed");
            metrics.inc_envelope_rejected("key");
            problem(StatusCode::UNAUTHORIZED, UNAUTHORIZED, None)
        }
    }
}

fn summarize_validation_methods(identifiers: &[arkavo_ca_api::Identifier]) -> String {
    let mut tags: Vec<&'static str> = Vec::new();
    for id in identifiers {
        let tag = ValidationMethod::parse(&id.validation.method)
            .map_or("unsupported", ValidationMethod::as_str);
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    if tags.is_empty() {
        "none".to_owned()
    } else {
        tags.join(",")
    }
}

fn issue_problem(
    op: &str,
    client_kid: &str,
    request_id: &str,
    request_sha256: &str,
    validation_methods: Option<&str>,
    err: &IssueError,
) -> axum::response::Response {
    match err {
        IssueError::Policy { .. } => {
            tracing::warn!(
                client_kid = client_kid,
                request_id = request_id,
                request_sha256 = request_sha256,
                validation_methods = validation_methods.unwrap_or("n/a"),
                problem_type = err.problem_type(),
                reason = err.detail().unwrap_or("policy"),
                "issuance.rejected"
            );
        }
        IssueError::Conflict => {
            tracing::warn!(
                client_kid = client_kid,
                request_id = request_id,
                request_sha256 = request_sha256,
                "issuance.conflict"
            );
        }
        IssueError::NotFound => {}
        IssueError::InactiveAnchor
        | IssueError::Encoding
        | IssueError::Log(_)
        | IssueError::Sqlite(_)
        | IssueError::Io(_) => {
            tracing::error!(
                op = op,
                client_kid = client_kid,
                request_id = request_id,
                request_sha256 = request_sha256,
                error = %err,
                "issuance.error"
            );
        }
    }
    let status =
        StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    problem(status, err.problem_type(), err.detail())
}

fn problem(status: StatusCode, kind: &str, detail: Option<&str>) -> axum::response::Response {
    let body = Problem {
        kind: kind.to_owned(),
        title: problem_title(status).to_owned(),
        status: status.as_u16(),
        detail: detail.map(str::to_owned),
    };
    match serde_json::to_vec(&body) {
        Ok(bytes) => (
            status,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(PROBLEM_MEDIA_TYPE),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(CACHE_CONTROL_NO_STORE),
                ),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS_NOSNIFF),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn problem_title(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 => "Malformed",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn json_response(status: StatusCode, body: &impl Serialize) -> axum::response::Response {
    match serde_json::to_vec(body) {
        Ok(bytes) => (
            status,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(CACHE_CONTROL_NO_STORE),
                ),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS_NOSNIFF),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None),
    }
}

fn public_json_response(status: StatusCode, body: &impl Serialize) -> axum::response::Response {
    match serde_json::to_vec(body) {
        Ok(bytes) => (
            status,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(CACHE_CONTROL_PUBLIC),
                ),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS_NOSNIFF),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, None),
    }
}

fn pem_response(pem: &str) -> axum::response::Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-pem-file"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(CACHE_CONTROL_PUBLIC),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS_NOSNIFF),
            ),
        ],
        pem.as_bytes().to_vec(),
    )
        .into_response()
}

fn validate_log_prefix(url: &str) -> Result<String, CaHttpError> {
    let parsed =
        parse_https_base_url(url).map_err(|_| CaHttpError::Config("invalid log prefix url"))?;
    Ok(parsed.as_str().to_owned())
}

fn reserve_bundle_sequence_from_store(
    hwm_lease: Option<&SharedFencedHwm>,
    http_store: &crate::store::HttpStore,
    now: u64,
) -> Result<u64, CaHttpError> {
    if let Some(hwm) = hwm_lease {
        let local_seq = http_store.current_bundle_sequence()?;
        let floor = now.max(local_seq.saturating_add(1)).max(1);
        let sequence = hwm
            .advance_bundle_sequence(floor)
            .map_err(|err| IssueError::Log(crate::LogError::HighWaterMark(err)))?;
        if let Err(err) = http_store.mirror_bundle_sequence(sequence) {
            tracing::warn!(error = %err, sequence, "trust.bundle.sqlite_mirror_failed");
        }
        Ok(sequence)
    } else {
        Ok(http_store.next_bundle_sequence(now)?)
    }
}

struct BundleCache {
    // `None` once the anchor expired before any bundle could be built.
    current: Option<Arc<TrustBundle>>,
    retry_at: u64,
}

impl BundleCache {
    // Renew only when it extends the expiry: never past the anchor's
    // notAfter, so the anchor's last day does not re-sign on every call.
    fn renewal_due(&self, now: u64, anchor_not_after: u64) -> bool {
        if now < self.retry_at || now >= anchor_not_after {
            return false;
        }
        self.current.as_ref().is_none_or(|bundle| {
            bundle.expires_at < anchor_not_after
                && now >= bundle.expires_at.saturating_sub(BUNDLE_RENEW_BEFORE_SECS)
        })
    }

    fn serve(&self, now: u64) -> Result<Arc<TrustBundle>, CaHttpError> {
        match &self.current {
            Some(bundle) if now <= bundle.expires_at => Ok(Arc::clone(bundle)),
            Some(_) => Err(CaHttpError::Config("trust bundle expired")),
            None => Err(CaHttpError::Config("trust bundle unavailable")),
        }
    }
}

struct TrustBundle {
    sequence: u64,
    expires_at: u64,
    json: Vec<u8>,
    cose: Option<Vec<u8>>,
}

impl TrustBundle {
    fn build(
        ca: &BundleCa,
        signer: Option<&dyn Signer>,
        sequence: u64,
        issued_at: u64,
        anchor_not_after: u64,
    ) -> Result<Self, CaHttpError> {
        if issued_at == 0 {
            return Err(CaHttpError::Config("system clock"));
        }
        let expires_at = issued_at
            .checked_add(DEFAULT_BUNDLE_LIFETIME_SECS)
            .ok_or(CaHttpError::Config("bundle expiry"))?
            .min(anchor_not_after);
        if expires_at <= issued_at {
            return Err(CaHttpError::Config("CA anchor expired"));
        }
        let document = BundleDocument {
            version: 1,
            sequence,
            issued_at,
            expires_at,
            mtc_cas: [ca],
        };
        let json = serde_json::to_vec(&document).map_err(|_| CaHttpError::Config("bundle json"))?;
        let cose = signer.map(|s| sign_bundle(s, &json)).transpose()?;
        Ok(Self {
            sequence,
            expires_at,
            json,
            cose,
        })
    }
}

fn bundle_anchor(
    identity: &CaIdentity,
    signer: &dyn Signer,
    mirror: &MlDsaPublicKey,
    log_prefix: &str,
    ca_validity: Option<(u64, u64)>,
) -> Result<(BundleCa, std::ops::RangeInclusive<u64>), CaHttpError> {
    let spki = mtc::ml_dsa_spki(mtc::MlDsaLevel::L44, signer.public_key().raw())?;
    let built = spki
        .to_der()
        .map_err(|_| CaHttpError::Config("cosigner spki"))?;
    if built != signer.public_key().spki_der() {
        return Err(CaHttpError::Config("cosigner spki mismatch"));
    }
    let (not_before, not_after) = match ca_validity {
        Some((nb, na)) => {
            if nb == 0 || nb >= na {
                return Err(CaHttpError::Config("ca validity window"));
            }
            (unix_cert_time(nb)?, unix_cert_time(na)?)
        }
        None => (cert_time(2026)?, cert_time(2036)?),
    };
    let ca_id_str = identity.ca_id_dotted().to_owned();
    let mirror_id_str = identity.mirror_id_dotted().to_owned();
    let certificate = mtc::CaCertificate {
        serial: vec![1],
        id: identity.ca_trust_anchor_id().clone(),
        not_before,
        not_after,
        spki,
        min_serial: mtc::MIN_SERIAL,
        max_serial: mtc::MAX_SERIAL,
        prefix_urls: vec![log_prefix.to_owned()],
    };
    let pem = pem_encode("CERTIFICATE", &certificate.to_der()?);
    let validity = certificate.not_before.to_unix_duration().as_secs()
        ..=certificate.not_after.to_unix_duration().as_secs();
    let ca = BundleCa {
        ca_id: ca_id_str.clone(),
        hash: "sha256".to_owned(),
        ca_certificate_pem: pem,
        log_prefix_urls: vec![log_prefix.to_owned()],
        cosigners: vec![
            BundleCosigner {
                id: ca_id_str.clone(),
                role: "ca".to_owned(),
                algorithm: MlDsaLevel::L44.name().to_owned(),
                public_key_spki_b64: STANDARD.encode(built),
                operator: None,
            },
            BundleCosigner {
                id: mirror_id_str.clone(),
                role: "mirror".to_owned(),
                algorithm: MlDsaLevel::L44.name().to_owned(),
                public_key_spki_b64: STANDARD.encode(mirror.spki_der()),
                operator: Some(MIRROR_OPERATOR.to_owned()),
            },
        ],
        policy: BundlePolicy {
            require: vec![ca_id_str],
            quorum: BundleQuorum {
                min: 1,
                of: vec![mirror_id_str],
            },
        },
        revoked_ranges: vec![
            ["0".to_owned(), "281474976710656".to_owned()],
            [
                "1688849860263936".to_owned(),
                "18446744073709551616".to_owned(),
            ],
        ],
    };
    Ok((ca, validity))
}

fn sign_bundle(signer: &dyn Signer, bundle_json: &[u8]) -> Result<Vec<u8>, CaHttpError> {
    if signer.role() != SignerRole::LogOperator || signer.public_key().level() != MlDsaLevel::L87 {
        return Err(CaHttpError::Config("bundle signer must be ML-DSA-87"));
    }
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::ML_DSA_87)
        .key_id(signer.public_key().key_id().into_bytes())
        .content_type("application/json".to_owned())
        .build();
    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(bundle_json.to_vec())
        .try_create_signature(TRUST_BUNDLE_AAD, |tbs| {
            signer
                .sign(tbs)
                .map_err(|_| CaHttpError::Config("bundle sign"))
        })?
        .build();
    sign1
        .to_tagged_vec()
        .map_err(|_| CaHttpError::Config("bundle cose"))
}

fn cert_time(year: u16) -> Result<x509_cert::time::Time, CaHttpError> {
    let date =
        der::DateTime::new(year, 1, 1, 0, 0, 0).map_err(|_| CaHttpError::Config("ca time"))?;
    Ok(x509_cert::time::Time::from(date))
}

fn unix_cert_time(unix: u64) -> Result<x509_cert::time::Time, CaHttpError> {
    let date = der::DateTime::from_unix_duration(Duration::from_secs(unix))
        .map_err(|_| CaHttpError::Config("ca time"))?;
    Ok(x509_cert::time::Time::from(date))
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
}

#[derive(Serialize)]
struct ReadyResponse {
    ready: bool,
    log_size: u64,
    mirror_cosigned_size: u64,
    mirror_lag: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

#[derive(Serialize)]
struct TrustIndex {
    bundle_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_bundle_url: Option<String>,
    ca_certificate_url: String,
    landmarks_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_landmarks_url: Option<String>,
}

#[derive(Serialize)]
struct BundleDocument<'a> {
    version: u32,
    sequence: u64,
    issued_at: u64,
    expires_at: u64,
    mtc_cas: [&'a BundleCa; 1],
}

#[derive(Serialize)]
struct BundleCa {
    ca_id: String,
    hash: String,
    ca_certificate_pem: String,
    log_prefix_urls: Vec<String>,
    cosigners: Vec<BundleCosigner>,
    policy: BundlePolicy,
    revoked_ranges: Vec<[String; 2]>,
}

#[derive(Serialize)]
struct BundleCosigner {
    id: String,
    role: String,
    algorithm: String,
    public_key_spki_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    operator: Option<String>,
}

#[derive(Serialize)]
struct BundlePolicy {
    require: Vec<String>,
    quorum: BundleQuorum,
}

#[derive(Serialize)]
struct BundleQuorum {
    min: u32,
    of: Vec<String>,
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use arkavo_ca_api::envelope::sign_request;
    use arkavo_ca_api::keys::MlDsaKey;
    use arkavo_ca_api::pqtls::{client_config, root_store, server_config};
    use arkavo_ca_api::{Identifier, Profile, StatusRequest, Validation, ValidityHint};
    use axum::body::Body;
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use http::{HeaderMap, Request, StatusCode};
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_65, PKCS_ML_DSA_87,
    };
    use rustls::ClientConfig;
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tower::ServiceExt;

    use super::*;
    use crate::{SignerRole, SoftwareSigner};

    const CA_ID: &str = crate::identity::DEFAULT_CA_TRUST_ANCHOR_ID;
    const MIRROR_ID: &str = crate::identity::DEFAULT_MIRROR_TRUST_ANCHOR_ID;
    const AUDIENCE: &str = crate::COSIGNER_NAME;

    struct Fixture {
        dir: tempfile::TempDir,
        app: CaHttp,
        ra: MlDsaKey,
        cosigner: MlDsaPublicKey,
        operator_spki: Vec<u8>,
    }

    fn fixture() -> Fixture {
        fixture_with(None, None).expect("ca http")
    }

    fn fixture_with(
        namespace_suffix: Option<&str>,
        caa: Option<CaaConfig>,
    ) -> Result<Fixture, CaHttpError> {
        fixture_options(namespace_suffix, caa, true, None)
    }
    type OperatorWrap = Box<dyn FnOnce(SoftwareSigner) -> Arc<dyn Signer>>;

    fn fixture_options(
        namespace_suffix: Option<&str>,
        caa: Option<CaaConfig>,
        signed: bool,
        validity: Option<(u64, u64)>,
    ) -> Result<Fixture, CaHttpError> {
        let operator = signed
            .then(|| Box::new(|signer: SoftwareSigner| Arc::new(signer) as Arc<dyn Signer>) as _);
        fixture_full(namespace_suffix, caa, operator, validity)
    }

    fn fixture_full(
        namespace_suffix: Option<&str>,
        caa: Option<CaaConfig>,
        operator: Option<OperatorWrap>,
        validity: Option<(u64, u64)>,
    ) -> Result<Fixture, CaHttpError> {
        let dir = tempfile::tempdir().expect("tempdir");
        let pem = dir.path().join("cosigner.pem");
        let signing = MlDsaKey::generate(MlDsaLevel::L44).expect("cosigner");
        signing.write_pem_file(&pem).expect("write cosigner");
        let signer = SoftwareSigner::open(SignerRole::CaCosigner, &pem).expect("open cosigner");
        let cosigner = signer.public_key().clone();
        let mirror = MlDsaKey::generate(MlDsaLevel::L44)
            .expect("mirror")
            .public_key()
            .clone();
        let ra = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");
        let op_pem = dir.path().join("operator.pem");
        let op_key = MlDsaKey::generate(MlDsaLevel::L87).expect("operator");
        let operator_spki = op_key.public_key().spki_der();
        op_key.write_pem_file(&op_pem).expect("write operator");
        let bundle_signer =
            SoftwareSigner::open(SignerRole::LogOperator, &op_pem).expect("open operator");
        let app = CaHttp::open(CaHttpConfig {
            log_dir: dir.path().join("log"),
            database: dir.path().join("ca.db"),
            identity: CaIdentity::documentation_default(),
            allow_documentation_pen: true,
            allow_software_signer_in_production: true,
            allow_missing_hwm_in_production: true,
            signer: Arc::new(signer),
            mirror,
            clients: vec![RaClientRegistration {
                kid: None,
                public_key: ra.public_key().clone(),
                profiles: None,
                namespace_suffixes: namespace_suffix.map(|s| vec![s.to_owned()]),
                allowed_validation_methods: None,
                private_namespace: false,
            }],
            public_origin: "https://127.0.0.1:8443".to_owned(),
            bundle_signer: operator.map(|wrap| wrap(bundle_signer)),
            log_prefix_url: namespace_suffix.map(|_| DEFAULT_LOG_PREFIX.to_owned()),
            ca_validity: validity,
            blocked_spkis: Vec::new(),
            max_active_landmarks: None,
            caa,
            max_mirror_lag: None,
            hwm_store: None,
            allow_hwm_bootstrap: false,
            mirror_checkpoint: None,
        })?;
        assert!(dir.path().join("ca.db").is_file());
        Ok(Fixture {
            dir,
            app,
            ra,
            cosigner,
            operator_spki,
        })
    }

    fn unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
    }

    fn csr_b64(names: &[&str]) -> String {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("ml-dsa-65");
        let owned: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let params = CertificateParams::new(owned).expect("params");
        let csr = params.serialize_request(&key).expect("csr");
        URL_SAFE_NO_PAD.encode(csr.der())
    }

    fn issue_request(id: &str, profile: Profile, name: &str) -> IssueRequest {
        let now = unix_secs();
        IssueRequest {
            request_id: id.to_owned(),
            profile,
            csr: csr_b64(&[name]),
            identifiers: vec![Identifier {
                kind: "dns".to_owned(),
                value: name.to_owned(),
                validation: Validation {
                    method: "http-01".to_owned(),
                    validated_at: now,
                },
            }],
            validity_hint: ValidityHint::default(),
        }
    }

    fn cose(key: &MlDsaKey, op: Operation, body: &impl serde::Serialize) -> Vec<u8> {
        sign_request(key, "ra", AUDIENCE, op, body, unix_secs()).expect("sign")
    }

    async fn oneshot(
        router: Router,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        let request = builder.body(Body::from(body)).expect("request");
        let response = router.oneshot(request).await.expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body");
        (status, headers, bytes)
    }

    fn content_type(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
    }

    fn problem_of(bytes: &[u8]) -> serde_json::Value {
        serde_json::from_slice(bytes).expect("problem")
    }

    #[tokio::test]
    async fn http_unregistered_cose_key_is_unauthorized() {
        let fixture = fixture();
        let stranger = MlDsaKey::generate(MlDsaLevel::L87).expect("stranger");
        let request = issue_request("req-stranger", Profile::MtcTlsServer, "mtc.example.test");
        let (status, headers, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&stranger, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(content_type(&headers), Some(PROBLEM_MEDIA_TYPE));
        let problem = problem_of(&body);
        assert_eq!(problem["type"], UNAUTHORIZED);
        assert!(
            !body
                .windows(request.csr.len())
                .any(|window| window == request.csr.as_bytes())
        );
        assert_eq!(fixture.app.log_size().await.expect("size"), 0);
    }

    #[tokio::test]
    async fn http_mtc_issue_is_logged_without_pem() {
        let fixture = fixture();
        let request = issue_request("req-ok", Profile::MtcTlsServer, "mtc.example.test");
        let (status, headers, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(content_type(&headers), Some("application/json"));
        let issued: serde_json::Value = serde_json::from_slice(&body).expect("issue");
        assert_eq!(issued["state"], "logged");
        assert_eq!(issued["retry_after"], 1);
        assert!(issued.get("certificate_pem").is_none());
        assert!(
            issued["serial"]
                .as_str()
                .is_some_and(|serial| serial.starts_with("0x"))
        );
        let issuance_id = issued["issuance_id"].as_str().expect("id").to_owned();
        let status_body = StatusRequest { issuance_id };
        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue/status",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::IssueStatus, &status_body),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let polled: serde_json::Value = serde_json::from_slice(&body).expect("status");
        assert_eq!(polled["state"], "logged");
        assert_eq!(polled["serial"], issued["serial"]);
        assert!(polled.get("certificate_pem").is_none());
        assert!(
            !body
                .windows(request.csr.len())
                .any(|window| window == request.csr.as_bytes())
        );
        assert_eq!(fixture.app.log_size().await.expect("size"), 1);
    }

    #[tokio::test]
    async fn http_example_com_is_caa_unsupported_and_unknown_status_is_404() {
        let fixture = fixture();
        let before = fixture.app.log_size().await.expect("size");
        let request = issue_request("req-com", Profile::MtcTlsServer, "example.com");
        let (status, headers, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(content_type(&headers), Some(PROBLEM_MEDIA_TYPE));
        let problem = problem_of(&body);
        assert_eq!(problem["type"], "urn:arkavo:ca:error:policy");
        assert_eq!(problem["detail"], "caa-unsupported");
        assert!(
            !body
                .windows(request.csr.len())
                .any(|window| window == request.csr.as_bytes())
        );
        let status_body = StatusRequest {
            issuance_id: "fresh-after-403".to_owned(),
        };
        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue/status",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::IssueStatus, &status_body),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let problem = problem_of(&body);
        assert_eq!(problem["type"], NOT_FOUND);
        assert_ne!(problem["detail"], "rejected");
        assert!(!String::from_utf8_lossy(&body).contains("rejected"));
        assert_eq!(fixture.app.log_size().await.expect("size"), before);
    }

    /// Records every CAA query so tests can assert which names were looked up.
    struct Recording {
        zone: crate::MapCaaResolver,
        queried: std::sync::Mutex<Vec<String>>,
    }

    impl CaaResolver for Recording {
        fn query_caa<'a>(
            &'a self,
            name: &'a str,
        ) -> caa::BoxFuture<'a, Result<Vec<caa::CaaRecord>, caa::CaaError>> {
            if let Ok(mut queried) = self.queried.lock() {
                queried.push(name.to_owned());
            }
            self.zone.query_caa(name)
        }
    }

    async fn issue_detail(fixture: &Fixture, id: &str, name: &str) -> (StatusCode, String) {
        let request = issue_request(id, Profile::MtcTlsServer, name);
        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &request),
        )
        .await;
        let detail = if status == StatusCode::ACCEPTED {
            String::new()
        } else {
            problem_of(&body)["detail"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        };
        (status, detail)
    }

    #[tokio::test]
    async fn http_real_domain_needs_suffix_and_permitting_caa() {
        let zone = crate::MapCaaResolver::new();
        zone.set(
            "arkavo.net",
            vec![caa::CaaRecord::new(0, "issue", b"ca.arkavo.net")],
        );
        zone.set(
            "deny.arkavo.net",
            vec![caa::CaaRecord::new(0, "issue", b"letsencrypt.org")],
        );
        zone.set(
            "critical.arkavo.net",
            vec![
                caa::CaaRecord::new(0, "issue", b"ca.arkavo.net"),
                caa::CaaRecord::new(0x80, "tbs", b"x"),
            ],
        );
        zone.fail("broken.arkavo.net", caa::CaaError::ServFail);
        let recording = Arc::new(Recording {
            zone,
            queried: std::sync::Mutex::new(Vec::new()),
        });
        let fixture = fixture_with(
            Some(".arkavo.net"),
            Some(CaaConfig {
                issuer_domain: "ca.arkavo.net".to_owned(),
                resolver: Arc::clone(&recording) as Arc<dyn CaaResolver>,
            }),
        )
        .expect("ca http");

        let (status, _) = issue_detail(&fixture, "ok", "svc.arkavo.net").await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(fixture.app.log_size().await.expect("size"), 1);
        for (id, name, want) in [
            ("deny", "x.deny.arkavo.net", "caa-forbidden"),
            ("crit", "critical.arkavo.net", "caa-forbidden"),
            ("fail", "a.broken.arkavo.net", "caa-lookup-failed"),
            ("out", "example.com", "namespace"),
            ("apex", "arkavo.net", "namespace"),
            ("test", "mtc.example.test", "namespace"),
        ] {
            let (status, detail) = issue_detail(&fixture, id, name).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{name}");
            assert_eq!(detail, want, "{name}");
        }
        assert_eq!(fixture.app.log_size().await.expect("size"), 1);
        let queried = recording.queried.lock().expect("queried").clone();
        // Names outside the suffix, the apex, and `.test` names are never looked up.
        assert!(
            queried
                .iter()
                .all(|name| name.ends_with("arkavo.net") || name == "net"),
            "{queried:?}"
        );
        assert!(!queried.iter().any(|name| name == "example.com"));
        assert!(!queried.iter().any(|name| name.ends_with(".test")));
        assert!(queried.iter().any(|name| name == "svc.arkavo.net"));
    }

    #[tokio::test]
    async fn http_test_suffix_with_caa_configured_is_unchanged_for_test_names() {
        let fixture = fixture_with(
            None,
            Some(CaaConfig {
                issuer_domain: "ca.arkavo.net".to_owned(),
                resolver: Arc::new(crate::MapCaaResolver::new()),
            }),
        )
        .expect("ca http");
        let (status, _) = issue_detail(&fixture, "ok", "mtc.example.test").await;
        assert_eq!(status, StatusCode::ACCEPTED);
        // With CAA configured but a `.test` suffix, public names fail the namespace.
        let (status, detail) = issue_detail(&fixture, "pub", "example.com").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(detail, "namespace");
    }

    #[test]
    fn http_namespace_and_caa_startup_validation() {
        let caa = || CaaConfig {
            issuer_domain: "ca.arkavo.net".to_owned(),
            resolver: Arc::new(crate::MapCaaResolver::new()),
        };
        for bad in [
            "",
            ".",
            ".net",
            "com",
            ".*.arkavo.net",
            "*.arkavo.net",
            ".Arkavo.net",
            ".arkavo.net.",
            ".ark_avo.net",
            ".-arkavo.net",
            ".co.uk",
            ".corp.local",
            ".x.localhost",
            "..arkavo.net",
        ] {
            assert!(
                matches!(
                    fixture_with(Some(bad), Some(caa())),
                    Err(CaHttpError::Config(_))
                ),
                "{bad:?}"
            );
        }
        // A real-domain suffix without a CAA issuer is refused at startup.
        assert!(matches!(
            fixture_with(Some(".arkavo.net"), None),
            Err(CaHttpError::Config(_))
        ));
        for bad_issuer in ["", "net", "*.arkavo.net", "CA.arkavo.net", "ca.arkavo.net."] {
            let config = CaaConfig {
                issuer_domain: bad_issuer.to_owned(),
                ..caa()
            };
            assert!(
                matches!(
                    fixture_with(Some(".arkavo.net"), Some(config)),
                    Err(CaHttpError::Config(_))
                ),
                "{bad_issuer:?}"
            );
        }
        // Accepted forms.
        assert!(fixture_with(Some(".arkavo.net"), Some(caa())).is_ok());
        assert!(fixture_with(Some("arkavo.net"), Some(caa())).is_ok());
        assert!(fixture_with(Some(".lab.test"), None).is_ok());
        assert!(fixture_with(Some("test"), None).is_ok());
    }

    #[test]
    fn policy_rejection_logs_issuance_rejected() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);

        impl Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buf = Capture::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let policy_resp = issue_problem(
                "issue",
                "kid-1",
                "req-1",
                "deadbeef",
                Some("dns-01"),
                &IssueError::Policy {
                    detail: "caa-unsupported",
                },
            );
            assert_eq!(policy_resp.status(), StatusCode::FORBIDDEN);
            let conflict_resp = issue_problem(
                "issue",
                "kid-1",
                "req-2",
                "cafebabe",
                Some("http-01"),
                &IssueError::Conflict,
            );
            assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
            let metrics = CaMetrics::new();
            let auth_resp = envelope_problem("issue", &EnvelopeError::BadSignature, &metrics);
            assert_eq!(auth_resp.status(), StatusCode::UNAUTHORIZED);
            let replay_resp = envelope_problem("issue", &EnvelopeError::Replay, &metrics);
            assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);
            let full_resp = envelope_problem("issue", &EnvelopeError::ReplayCapacity, &metrics);
            assert_eq!(full_resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(full_resp.headers().contains_key(header::RETRY_AFTER));
        });
        let logged = String::from_utf8(
            buf.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
        .expect("utf8");
        assert_eq!(logged.matches("issuance.rejected").count(), 1, "{logged}");
        assert_eq!(logged.matches("issuance.conflict").count(), 1, "{logged}");
        assert_eq!(logged.matches("auth.failed").count(), 1, "{logged}");
        assert_eq!(logged.matches("auth.replay").count(), 1, "{logged}");
        assert!(logged.contains("caa-unsupported"), "{logged}");
        assert!(logged.contains("deadbeef"), "{logged}");
        assert!(logged.contains("dns-01"), "{logged}");
    }

    #[tokio::test]
    async fn http_accepts_dns01_and_tls_alpn01_and_serves_landmarks() {
        let fixture = fixture();
        // Public /trust/landmarks and /trust/landmarks.cose start at empty `0\n0 0\n`.
        let (status, headers, raw_landmarks) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust/landmarks",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type(&headers), Some(mtc::LANDMARKS_CONTENT_TYPE));
        assert_eq!(raw_landmarks.as_ref(), b"0\n0 0\n");

        let (status, cose_headers, cose_landmarks) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust/landmarks.cose",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type(&cose_headers), Some(COSE_SIGN1_MEDIA_TYPE));
        let op_pub = MlDsaPublicKey::from_spki_der(&fixture.operator_spki).expect("op pub");
        let verified_empty =
            arkavo_ca_api::verify_landmarks(&cose_landmarks, crate::LOG_ORIGIN, &op_pub)
                .expect("verify empty landmarks cose");
        assert_eq!(verified_empty, b"0\n0 0\n");

        // dns-01 and tls-alpn-01 pass; malformed/unsupported methods fail closed with 403.
        let mut dns_req = issue_request("req-dns01", Profile::MtcTlsServer, "dns01.example.test");
        dns_req.identifiers[0].validation.method = "dns-01".to_owned();
        let (status, _, dns_body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &dns_req),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let dns_issued: serde_json::Value = serde_json::from_slice(&dns_body).expect("dns json");
        let dns_id = dns_issued["issuance_id"]
            .as_str()
            .expect("dns id")
            .to_owned();

        let mut alpn_req =
            issue_request("req-alpn01", Profile::MtcTlsServer, "alpn01.example.test");
        alpn_req.identifiers[0].validation.method = "tls-alpn-01".to_owned();
        let (status, _, _) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &alpn_req),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);

        for bad_method in ["", "HTTP-01", "email-01"] {
            let mut bad_req = issue_request(
                &format!("req-bad-{bad_method}"),
                Profile::MtcTlsServer,
                "bad.example.test",
            );
            bad_req.identifiers[0].validation.method = bad_method.to_owned();
            let (status, _, body) = oneshot(
                restricted_router(fixture.app.clone()),
                "POST",
                "/v1/issue",
                Some(COSE_SIGN1_MEDIA_TYPE),
                cose(&fixture.ra, Operation::Issue, &bad_req),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "method={bad_method}");
            let prob: serde_json::Value = serde_json::from_slice(&body).expect("problem");
            assert_eq!(prob["detail"], "validation-stale");
        }

        // Simulate checkpoint + mirror cosigning + standalone issuance, then check status
        // before and after landmark allocation.
        {
            let mut guard = fixture.app.lock().await;
            let signer = Arc::clone(&fixture.app.inner.signer);
            let cp = guard.checkpoint(signer.as_ref()).expect("checkpoint");
            guard
                .record_mirror_cosigned_size(cp.size)
                .expect("record cosigned");
            guard
                .mark_issued(
                    &dns_id,
                    "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
                )
                .expect("mark issued");
        }
        let status_req = StatusRequest {
            issuance_id: dns_id.clone(),
        };
        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue/status",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::IssueStatus, &status_req),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let before: StatusResponse = serde_json::from_slice(&body).expect("status before");
        assert_eq!(before.state, IssuanceState::Issued);
        assert!(before.certificate_pem.is_some());
        assert!(before.landmark_certificate_pem.is_none());

        let allocated = fixture
            .app
            .allocate_landmark_now()
            .await
            .expect("allocate")
            .expect("allocated landmark 1");
        assert_eq!(allocated.number, 1);
        assert_eq!(allocated.tree_size, 2);

        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue/status",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::IssueStatus, &status_req),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let after: StatusResponse = serde_json::from_slice(&body).expect("status after");
        assert_eq!(after.state, IssuanceState::Issued);
        let lm_pem = after
            .landmark_certificate_pem
            .as_deref()
            .expect("landmark cert pem");
        let lm_der = arkavo_ca_api::keys::pem_decode(lm_pem, "CERTIFICATE").expect("lm der");
        let lm_cert = mtc::SubscriberCertificate::from_der(&lm_der).expect("parse lm cert");
        assert!(lm_cert.proof.signatures.is_empty());
        assert_eq!(lm_cert.index, 0);

        // Public /mtc/ca/32473.1001/1/landmarks and /trust/landmarks.cose now reflect landmark 1.
        let (status, _, text_bytes) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/mtc/ca/32473.1001/1/landmarks",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let parsed = mtc::LandmarkDocument::parse(&text_bytes, unix_secs()).expect("parse doc");
        assert_eq!(parsed.latest_landmark, 1);
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].tree_size, 2);
        assert_eq!(parsed.entries[1], mtc::Landmark::ZERO);

        let (status, _, cose_bytes) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust/landmarks.cose",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let verified_bytes =
            arkavo_ca_api::verify_landmarks(&cose_bytes, crate::LOG_ORIGIN, &op_pub)
                .expect("verify non-empty landmarks cose");
        assert_eq!(verified_bytes, text_bytes);

        // Public /trust/landmarks and /trust/landmarks.cose never acquire the
        // `issuer` mutex and serve identical cached COSE bytes without re-signing.
        let _hold_issuer = fixture.app.lock().await;
        let (status, _, text_while_locked) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust/landmarks",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(text_while_locked, text_bytes);

        let (status, _, cached_cose) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust/landmarks.cose",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(cached_cose, cose_bytes);
    }

    #[tokio::test]
    async fn http_trust_bundle_and_index_are_mtc_only() {
        let fixture = fixture();
        let (status, headers, body) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust/bundle.json",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some(X_CONTENT_TYPE_OPTIONS_NOSNIFF)
        );
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some(CACHE_CONTROL_PUBLIC)
        );
        let bundle: serde_json::Value = serde_json::from_slice(&body).expect("bundle");
        assert_eq!(bundle["version"], 1);
        let sequence = bundle["sequence"].as_u64().expect("sequence");
        assert!(
            bundle["issued_at"]
                .as_u64()
                .is_some_and(|v| v > 0 && sequence >= v)
        );
        assert!(
            bundle["expires_at"]
                .as_u64()
                .is_some_and(|v| v > bundle["issued_at"].as_u64().unwrap_or(0))
        );
        assert!(bundle.get("x509_roots_pem").is_none());
        let ca = &bundle["mtc_cas"][0];
        assert_eq!(ca["ca_id"], CA_ID);
        assert_eq!(ca["hash"], "sha256");
        assert_eq!(
            ca["log_prefix_urls"],
            serde_json::json!([DEFAULT_LOG_PREFIX])
        );
        assert!(ca.get("crl_urls").is_none());
        assert_eq!(
            ca["revoked_ranges"],
            serde_json::json!([
                ["0", "281474976710656"],
                ["1688849860263936", "18446744073709551616"]
            ])
        );
        assert_eq!(ca["policy"]["require"], serde_json::json!([CA_ID]));
        assert_eq!(ca["policy"]["quorum"]["min"], 1);
        assert_eq!(ca["policy"]["quorum"]["of"], serde_json::json!([MIRROR_ID]));
        assert_eq!(ca["cosigners"][0]["role"], "ca");
        assert_eq!(ca["cosigners"][0]["algorithm"], "ML-DSA-44");
        assert!(ca["cosigners"][0].get("operator").is_none());
        assert_eq!(ca["cosigners"][1]["role"], "mirror");
        assert_eq!(ca["cosigners"][1]["id"], MIRROR_ID);
        assert_eq!(ca["cosigners"][1]["operator"], MIRROR_OPERATOR);
        let ca_spki = STANDARD
            .decode(
                ca["cosigners"][0]["public_key_spki_b64"]
                    .as_str()
                    .expect("spki"),
            )
            .expect("b64");
        assert_eq!(ca_spki, fixture.cosigner.spki_der());
        let mirror = MlDsaPublicKey::from_spki_der(
            &STANDARD
                .decode(
                    ca["cosigners"][1]["public_key_spki_b64"]
                        .as_str()
                        .expect("mirror"),
                )
                .expect("mirror b64"),
        )
        .expect("mirror key");
        assert_eq!(mirror.level(), MlDsaLevel::L44);
        assert_ne!(mirror.spki_der(), fixture.cosigner.spki_der());
        let (status, _, pem) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust/mtc-ca-1001.pem",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            pem,
            ca["ca_certificate_pem"].as_str().expect("pem").as_bytes()
        );
        let (status, _, index) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let index: serde_json::Value = serde_json::from_slice(&index).expect("index");
        assert_eq!(
            index["bundle_url"],
            "https://127.0.0.1:8443/trust/bundle.json"
        );
        assert_eq!(
            index["signed_bundle_url"],
            "https://127.0.0.1:8443/trust/bundle.cose"
        );
        let (status, cose_headers, cose_bytes) = oneshot(
            public_router(fixture.app.clone()),
            "GET",
            "/trust/bundle.cose",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type(&cose_headers), Some(COSE_SIGN1_MEDIA_TYPE));
        assert!(!cose_bytes.is_empty());
        let now = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(unix_secs()));
        let verifier = mtc_rustls::MtcServerVerifier::from_signed_bundle(
            &cose_bytes,
            &fixture.operator_spki,
            1,
            now,
        )
        .expect("signed bundle verifies in mtc-rustls");
        assert_eq!(verifier.bundle_sequence(), Some(sequence));
        assert_eq!(
            index["ca_certificate_url"],
            "https://127.0.0.1:8443/trust/mtc-ca-1001.pem"
        );
        assert!(index.get("x509_roots_url").is_none());
        assert!(index.get("mtc_crl_url").is_none());
        for removed in ["/trust/x509-roots.pem", "/crl/mtc-1001.crl", "/ocsp"] {
            let (status, _, _) = oneshot(
                public_router(fixture.app.clone()),
                "GET",
                removed,
                None,
                Vec::new(),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{removed}");
        }
    }

    #[tokio::test]
    async fn http_idempotent_issue_replay_preserves_issued_state() {
        let fixture = fixture();
        let request = issue_request("req-replay", Profile::MtcTlsServer, "replay.example.test");
        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let first: serde_json::Value = serde_json::from_slice(&body).expect("first");
        let id = first["issuance_id"].as_str().expect("id");
        fixture
            .app
            .lock()
            .await
            .mark_issued(
                id,
                "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
            )
            .expect("mark issued");
        let (status, _, body) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&fixture.ra, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let second: serde_json::Value = serde_json::from_slice(&body).expect("second");
        assert_eq!(second["state"], "issued");
    }

    struct IssuedLeaf {
        cert: rcgen::Certificate,
        key: KeyPair,
    }

    fn test_time() -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc()
    }

    fn root_issuer(
        cn: &str,
        now: time::OffsetDateTime,
    ) -> rcgen::CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("root params");
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now - time::Duration::minutes(1);
        params.not_after = now + time::Duration::days(2);
        let key = KeyPair::generate_for(&PKCS_ML_DSA_87).expect("root key");
        rcgen::CertifiedIssuer::self_signed(params, key).expect("root")
    }

    fn leaf(
        cn: &str,
        issuer: &rcgen::CertifiedIssuer<'_, KeyPair>,
        eku: ExtendedKeyUsagePurpose,
        sans: &[&str],
        now: time::OffsetDateTime,
    ) -> IssuedLeaf {
        let names: Vec<String> = sans.iter().map(|name| (*name).to_owned()).collect();
        let mut params = CertificateParams::new(names).expect("leaf params");
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![eku];
        params.use_authority_key_identifier_extension = true;
        params.not_before = now - time::Duration::minutes(1);
        params.not_after = now + time::Duration::days(2);
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).expect("leaf key");
        let cert = params.signed_by(&key, issuer).expect("leaf");
        IssuedLeaf { cert, key }
    }

    fn cert_der(cert: &rcgen::Certificate) -> CertificateDer<'static> {
        CertificateDer::from(cert.der().to_vec())
    }

    fn key_der(key: &KeyPair) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))
    }

    struct TlsGuard {
        shutdown: Option<tokio::sync::oneshot::Sender<()>>,
        done: mpsc::Receiver<()>,
    }

    impl Drop for TlsGuard {
        fn drop(&mut self) {
            if let Some(tx) = self.shutdown.take() {
                let _ = tx.send(());
            }
            let _ = self.done.recv_timeout(Duration::from_secs(2));
        }
    }

    fn spawn_tls(listener: TcpListener, config: ServerConfig, router: Router) -> TlsGuard {
        listener.set_nonblocking(true).expect("nonblocking");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let (tx, done) = mpsc::channel();
        let tls = Arc::new(config);
        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .expect("runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("from std");
                let _ = serve_tls_until(
                    listener,
                    tls,
                    router,
                    MAX_RESTRICTED_CONNECTIONS,
                    async move {
                        let _ = shutdown_rx.await;
                    },
                )
                .await;
            });
            let _ = tx.send(());
        });
        TlsGuard {
            shutdown: Some(shutdown_tx),
            done,
        }
    }

    fn http_over_tls(
        addr: SocketAddr,
        config: ClientConfig,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
            .map_err(|err| err.to_string())?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|err| err.to_string())?;
        tcp.set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|err| err.to_string())?;
        let name = ServerName::try_from("127.0.0.1")
            .map_err(|_| "server name".to_owned())?
            .to_owned();
        let mut conn =
            rustls::ClientConnection::new(Arc::new(config), name).map_err(|err| err.to_string())?;
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
        let header = format!(
            "POST /v1/issue HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: {COSE_SIGN1_MEDIA_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(header.as_bytes())
            .map_err(|err| err.to_string())?;
        tls.write_all(body).map_err(|err| err.to_string())?;
        tls.flush().map_err(|err| err.to_string())?;
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).map_err(|err| err.to_string())?;
        let text = String::from_utf8_lossy(&buf);
        let status = text
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| "status line".to_owned())?
            .parse::<u16>()
            .map_err(|err| err.to_string())?;
        Ok((status, buf))
    }

    #[test]
    fn http_mtls_accepts_only_the_client_auth_root() {
        let fixture = fixture();
        let now = test_time();
        let server_root = root_issuer("arkavo-testbed-server-root", now);
        let client_root = root_issuer("arkavo-testbed-client-root", now);
        let restricted = leaf(
            "arkavo-testbed-restricted",
            &server_root,
            ExtendedKeyUsagePurpose::ServerAuth,
            &["127.0.0.1"],
            now,
        );
        let public = leaf(
            "arkavo-testbed-public",
            &server_root,
            ExtendedKeyUsagePurpose::ServerAuth,
            &["127.0.0.1"],
            now,
        );
        let good = leaf(
            "arkavo-testbed-ra",
            &client_root,
            ExtendedKeyUsagePurpose::ClientAuth,
            &[],
            now,
        );
        let bad = leaf(
            "arkavo-testbed-wrong-client",
            &server_root,
            ExtendedKeyUsagePurpose::ClientAuth,
            &[],
            now,
        );
        let client_roots = root_store(&[cert_der(client_root.as_ref())]).expect("client roots");
        let restricted_tls = server_config(
            vec![cert_der(&restricted.cert)],
            key_der(&restricted.key),
            Some(client_roots),
        )
        .expect("restricted tls");
        let public_tls = server_config(vec![cert_der(&public.cert)], key_der(&public.key), None)
            .expect("public tls");
        let restricted_listener = TcpListener::bind("127.0.0.1:0").expect("restricted bind");
        let public_listener = TcpListener::bind("127.0.0.1:0").expect("public bind");
        let restricted_addr = restricted_listener.local_addr().expect("restricted addr");
        let _public_addr = public_listener.local_addr().expect("public addr");
        let _restricted_guard = spawn_tls(
            restricted_listener,
            restricted_tls,
            restricted_router(fixture.app.clone()),
        );
        let _public_guard = spawn_tls(
            public_listener,
            public_tls,
            public_router(fixture.app.clone()),
        );
        let server_roots = root_store(&[cert_der(server_root.as_ref())]).expect("server roots");
        let good_config = client_config(
            server_roots.clone(),
            Some((vec![cert_der(&good.cert)], key_der(&good.key))),
        )
        .expect("good client");
        let request = issue_request("req-mtls", Profile::MtcTlsServer, "mtls.example.test");
        let signed = cose(&fixture.ra, Operation::Issue, &request);
        let mut last = String::new();
        let mut posted = None;
        for _ in 0..40 {
            match http_over_tls(restricted_addr, good_config.clone(), &signed) {
                Ok(response) => {
                    posted = Some(response);
                    break;
                }
                Err(err) => {
                    last = err;
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
        let (status, raw) = posted.expect(&last);
        assert_eq!(status, 202, "{}", String::from_utf8_lossy(&raw));
        let bad_config = client_config(
            server_roots,
            Some((vec![cert_der(&bad.cert)], key_der(&bad.key))),
        )
        .expect("bad client");
        let bad_body = cose(
            &fixture.ra,
            Operation::Issue,
            &issue_request("req-mtls-bad", Profile::MtcTlsServer, "bad.example.test"),
        );
        let err = http_over_tls(restricted_addr, bad_config, &bad_body).expect_err("bad handshake");
        assert!(
            !err.to_ascii_lowercase().contains("refused"),
            "server was down: {err}"
        );
        assert!(fixture.dir.path().join("ca.db").is_file());
    }

    #[tokio::test]
    async fn restricted_router_enforces_body_limit() {
        let fixture = fixture();
        let oversized = vec![0x42u8; RESTRICTED_BODY_LIMIT + 1];
        let (status, _, _) = oneshot(
            restricted_router(fixture.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            oversized,
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[cfg(unix)]
    #[test]
    fn accept_error_classification_keeps_listener_alive_on_network_errors() {
        for code in [
            libc::ENETUNREACH,
            libc::EHOSTUNREACH,
            libc::ENETDOWN,
            libc::EHOSTDOWN,
            libc::ECONNRESET,
            libc::ECONNABORTED,
            libc::EPROTO,
            libc::ETIMEDOUT,
        ] {
            let err = io::Error::from_raw_os_error(code);
            assert!(
                !is_fatal_accept_error(&err),
                "code {code} must not be fatal"
            );
            assert!(
                is_connection_accept_error(&err),
                "code {code} should be classified as a connection error"
            );
        }
        for code in [libc::EMFILE, libc::ENFILE] {
            let err = io::Error::from_raw_os_error(code);
            assert!(!is_fatal_accept_error(&err));
            assert!(!is_connection_accept_error(&err));
        }
        for code in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK] {
            let err = io::Error::from_raw_os_error(code);
            assert!(is_fatal_accept_error(&err), "code {code} must be fatal");
        }
    }

    #[test]
    fn public_connections_are_counted_by_ipv4_address_or_ipv6_network() {
        let ip = |text: &str| text.parse::<IpAddr>().expect("ip");
        let counts = AddressCounts::default();
        let held = counts.try_open(ip("2001:db8:1:2::1"), 1);
        assert!(held.is_some());
        assert!(counts.try_open(ip("2001:db8:1:2:ffff::9"), 1).is_none());
        let other = counts.try_open(ip("2001:db8:1:3::1"), 1);
        assert!(other.is_some());
        drop(held);
        let mapped = counts.try_open(ip("::ffff:192.0.2.7"), 1);
        assert!(mapped.is_some());
        assert!(counts.try_open(ip("192.0.2.7"), 1).is_none());
        assert!(counts.try_open(ip("2001:db8:1:2::2"), 1).is_some());
        drop((other, mapped));
        assert!(counts.0.lock().expect("counts").is_empty());
    }

    type ClientStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

    /// Serves the public router with `limits` and returns a TLS client for it.
    async fn serve_public(
        app: CaHttp,
        limits: ConnectionLimits,
    ) -> (std::net::SocketAddr, tokio_rustls::TlsConnector) {
        let now = test_time();
        let root = root_issuer("arkavo-testbed-limits-root", now);
        let public = leaf(
            "arkavo-testbed-limits-public",
            &root,
            ExtendedKeyUsagePurpose::ServerAuth,
            &["127.0.0.1"],
            now,
        );
        let tls = server_config(vec![cert_der(&public.cert)], key_der(&public.key), None)
            .expect("public tls");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(serve_tls_with_limits(
            listener,
            Arc::new(tls),
            public_router(app),
            limits,
            Duration::from_secs(1),
            std::future::pending(),
        ));
        let roots = root_store(&[cert_der(root.as_ref())]).expect("roots");
        let client = client_config(roots, None).expect("client tls");
        (addr, tokio_rustls::TlsConnector::from(Arc::new(client)))
    }

    /// Opens a connection that served one request, or `None` if it was refused.
    async fn open_public(
        (addr, tls): &(std::net::SocketAddr, tokio_rustls::TlsConnector),
    ) -> Option<ClientStream> {
        let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
        let name = ServerName::try_from("127.0.0.1").expect("name");
        let mut stream = tls.connect(name, tcp).await.ok()?;
        request_on(&mut stream).await.then_some(stream)
    }

    /// Sends one small request. `false` once the server closed the connection.
    async fn request_on(stream: &mut ClientStream) -> bool {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let request = b"GET /missing HTTP/1.1\r\nhost: 127.0.0.1\r\n\r\n";
        let mut response = [0_u8; 4096];
        stream.write_all(request).await.is_ok()
            && stream.read(&mut response).await.is_ok_and(|read| read > 0)
    }

    #[tokio::test]
    async fn active_connection_is_closed_after_its_lifetime() {
        let fixture = fixture();
        let server = serve_public(
            fixture.app.clone(),
            ConnectionLimits {
                lifetime: Duration::from_millis(500),
                ..ConnectionLimits::PUBLIC
            },
        )
        .await;
        let mut stream = open_public(&server).await.expect("connection");
        let closed = tokio::time::timeout(Duration::from_secs(10), async {
            while request_on(&mut stream).await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        assert!(closed.await.is_ok(), "the connection stayed open");
        assert!(open_public(&server).await.is_some());
    }

    #[tokio::test]
    async fn one_address_cannot_hold_every_public_connection() {
        let fixture = fixture();
        for (limits, allowed) in [
            // Stopped by the limit per address.
            ((8, 3, 3), 3),
            // Stopped by the lower limit once half of all slots are used.
            ((8, 8, 2), 4),
        ] {
            let (max, per_address, per_address_when_busy) = limits;
            let server = serve_public(
                fixture.app.clone(),
                ConnectionLimits {
                    max,
                    per_address,
                    per_address_when_busy,
                    lifetime: Duration::from_secs(60),
                },
            )
            .await;
            let mut held = Vec::new();
            for _ in 0..allowed {
                held.push(open_public(&server).await.expect("connection"));
            }
            assert!(open_public(&server).await.is_none());
        }
    }

    struct CountingSigner {
        inner: SoftwareSigner,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Signer for CountingSigner {
        fn role(&self) -> SignerRole {
            self.inner.role()
        }
        fn public_key(&self) -> &MlDsaPublicKey {
            self.inner.public_key()
        }
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, crate::SignerError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // Long enough for the other requests to find the cache empty too.
            thread::sleep(Duration::from_millis(100));
            self.inner.sign(msg)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_requests_sign_a_landmark_document_once() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let operator: OperatorWrap = Box::new(move |inner| {
            Arc::new(CountingSigner {
                inner,
                calls: counter,
            })
        });
        let f = fixture_full(None, None, Some(operator), None).expect("CA");
        calls.store(0, std::sync::atomic::Ordering::SeqCst);
        let mut requests = tokio::task::JoinSet::new();
        for _ in 0..16 {
            requests.spawn(oneshot(
                public_router(f.app.clone()),
                "GET",
                "/trust/landmarks.cose",
                None,
                Vec::new(),
            ));
        }
        let mut bodies = Vec::new();
        while let Some(response) = requests.join_next().await {
            let (status, _, body) = response.expect("request");
            assert_eq!(status, StatusCode::OK);
            bodies.push(body);
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(bodies.windows(2).all(|pair| pair[0] == pair[1]));
    }

    #[tokio::test]
    async fn serve_tls_until_stops_keep_alive_connections_on_shutdown() {
        use http_body_util::{BodyExt, Empty};

        let fixture = fixture();
        let now = test_time();
        let server_root = root_issuer("arkavo-testbed-shutdown-root", now);
        let public = leaf(
            "arkavo-testbed-shutdown-public",
            &server_root,
            ExtendedKeyUsagePurpose::ServerAuth,
            &["127.0.0.1"],
            now,
        );
        let public_tls = server_config(vec![cert_der(&public.cert)], key_der(&public.key), None)
            .expect("public tls");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_tls_until(
            listener,
            Arc::new(public_tls),
            public_router(fixture.app.clone()),
            MAX_PUBLIC_CONNECTIONS,
            async move {
                let _ = shutdown_rx.await;
            },
        ));

        let server_roots = root_store(&[cert_der(server_root.as_ref())]).expect("server roots");
        let client_tls = client_config(server_roots, None).expect("client tls");
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client_tls))
            .connect(ServerName::try_from("127.0.0.1").expect("name"), tcp)
            .await
            .expect("tls");
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .expect("handshake");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri("/trust")
            .header(header::HOST, "127.0.0.1")
            .body(Empty::<Bytes>::new())
            .expect("req");
        let resp = sender.send_request(req).await.expect("first request");
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.expect("body");

        // Trigger shutdown and wait for serve_tls_until to finish.
        let _ = shutdown_tx.send(());
        server
            .await
            .expect("server join")
            .expect("server clean shutdown");

        // The previously established keep-alive connection must no longer accept requests.
        let req2 = http::Request::builder()
            .method(http::Method::GET)
            .uri("/trust")
            .header(header::HOST, "127.0.0.1")
            .body(Empty::<Bytes>::new())
            .expect("req2");
        let second = match sender.ready().await {
            Ok(()) => sender.send_request(req2).await,
            Err(err) => Err(err),
        };
        assert!(
            second.is_err(),
            "keep-alive connection remained usable after shutdown returned"
        );
        conn_task.abort();
    }

    #[test]
    fn idle_bundle_renews_before_expiry_and_sequence_survives_reopen() {
        let f = fixture();
        let initial = f.app.bundle_at(unix_secs()).expect("initial bundle");
        let due = initial.expires_at - BUNDLE_RENEW_BEFORE_SECS;
        let before = f.app.bundle_at(due - 1).expect("not due");
        assert!(Arc::ptr_eq(&initial, &before));
        let renewed = f.app.public_trust_artifacts_at(due).expect("renewal");
        let later = initial.expires_at + 1;
        let fresh = f
            .app
            .public_trust_artifacts_at(later)
            .expect("after original expiry");
        assert_eq!(fresh, renewed);
        let bundle: serde_json::Value = serde_json::from_slice(&fresh.bundle_json).expect("JSON");
        let sequence = bundle["sequence"].as_u64().expect("sequence");
        assert!(sequence > initial.sequence);
        assert_eq!(bundle["issued_at"], due);
        let now = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(later));
        let verifier = mtc_rustls::MtcServerVerifier::from_signed_bundle(
            fresh.bundle_cose.as_ref().expect("signed bundle"),
            &f.operator_spki,
            initial.sequence + 1,
            now,
        )
        .expect("renewed bundle verifies");
        assert_eq!(verifier.bundle_sequence(), Some(sequence));
        drop(f.app);
        let db = f.dir.path().join("ca.db");
        let store = crate::store::HttpStore::open(&db).expect("reopen");
        assert_eq!(store.next_bundle_sequence(0).expect("next"), sequence + 1);

        // A restored or recreated database must not roll the sequence back.
        rusqlite::Connection::open(&db)
            .expect("db")
            .execute("UPDATE bundle_state SET sequence = 1", [])
            .expect("restore older backup");
        assert!(store.next_bundle_sequence(later).expect("restored") > sequence);
        let recreated = tempfile::tempdir().expect("tempdir");
        let store = crate::store::HttpStore::open(&recreated.path().join("ca.db")).expect("new db");
        assert!(store.next_bundle_sequence(later).expect("recreated") > sequence);
    }

    #[test]
    fn renewal_failure_keeps_only_unexpired_bundle_and_retries() {
        let f = fixture();
        let initial = f.app.bundle_at(unix_secs()).expect("initial bundle");
        let db = rusqlite::Connection::open(f.dir.path().join("ca.db")).expect("db");
        db.execute_batch(
            "CREATE TRIGGER fail_renewal BEFORE UPDATE ON bundle_state
            BEGIN SELECT RAISE(ABORT, 'transient write failure'); END;",
        )
        .expect("trigger");
        let old = f.app.bundle_at(initial.expires_at).expect("still valid");
        assert!(Arc::ptr_eq(&old, &initial));
        assert!(f.app.bundle_at(initial.expires_at + 1).is_err());
        db.execute_batch("DROP TRIGGER fail_renewal;")
            .expect("restore");
        let renewed = f.app.bundle_at(initial.expires_at + 60).expect("retry");
        assert!(renewed.sequence > initial.sequence);
    }

    #[test]
    fn bundle_never_outlives_anchor_and_stops_renewing_at_its_end() {
        let now = unix_secs();
        let anchor_end = now + 10 * 86_400;
        let f = fixture_options(None, None, true, Some((now - 86_400, anchor_end)))
            .expect("CA anchor ending in ten days");
        let initial = f.app.bundle_at(now).expect("initial bundle");
        // Built when the fixture opened, at or after `now`.
        assert!(initial.expires_at >= now + DEFAULT_BUNDLE_LIFETIME_SECS);
        assert!(initial.expires_at < anchor_end);
        let due = initial.expires_at - BUNDLE_RENEW_BEFORE_SECS;
        let capped = f.app.bundle_at(due).expect("renewal");
        assert!(capped.sequence > initial.sequence);
        assert_eq!(capped.expires_at, anchor_end);
        // Renewal cannot extend past the anchor, so the last day re-signs nothing.
        for at in [
            anchor_end - BUNDLE_RENEW_BEFORE_SECS,
            anchor_end - 1,
            anchor_end,
        ] {
            let same = f.app.bundle_at(at).expect("still valid");
            assert!(Arc::ptr_eq(&same, &capped), "re-signed at {at}");
        }
        assert!(f.app.bundle_at(anchor_end + 1).is_err());
        assert!(f.app.bundle_at(anchor_end + 86_400).is_err());
        let store = f.app.inner.http_store.lock().expect("store");
        assert_eq!(
            store.next_bundle_sequence(0).expect("next"),
            capped.sequence + 1
        );
    }

    struct GatedSigner {
        inner: SoftwareSigner,
        armed: Arc<std::sync::atomic::AtomicBool>,
        entered: std::sync::Mutex<mpsc::Sender<()>>,
        release: std::sync::Mutex<mpsc::Receiver<()>>,
    }

    impl Signer for GatedSigner {
        fn role(&self) -> SignerRole {
            self.inner.role()
        }
        fn public_key(&self) -> &MlDsaPublicKey {
            self.inner.public_key()
        }
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, crate::SignerError> {
            if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = self.entered.lock().expect("entered").send(());
                let _ = self.release.lock().expect("release").recv();
            }
            self.inner.sign(msg)
        }
    }

    #[test]
    fn stalled_bundle_signer_does_not_block_readers() {
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let gate = Arc::clone(&armed);
        let operator: OperatorWrap = Box::new(move |inner| {
            Arc::new(GatedSigner {
                inner,
                armed: gate,
                entered: std::sync::Mutex::new(entered_tx),
                release: std::sync::Mutex::new(release_rx),
            })
        });
        let f = fixture_full(None, None, Some(operator), None).expect("CA");
        let initial = f.app.bundle_at(unix_secs()).expect("initial bundle");
        let due = initial.expires_at - BUNDLE_RENEW_BEFORE_SECS;
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        let app = f.app.clone();
        let renewer = thread::spawn(move || app.bundle_at(due));
        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("renewal reached the signer");
        let (read_tx, read_rx) = mpsc::channel();
        let app = f.app.clone();
        let reader = thread::spawn(move || {
            // `bundle_at` alone: landmark signing uses the same (stalled) signer.
            let _ = read_tx.send(app.bundle_at(due).map(|b| b.json.clone()));
        });
        let served = read_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("reader blocked behind the stalled signer")
            .expect("current bundle");
        assert_eq!(served, initial.json);
        armed.store(false, std::sync::atomic::Ordering::SeqCst);
        release_tx.send(()).expect("release signer");
        let renewed = renewer.join().expect("renewer").expect("renewed");
        reader.join().expect("reader");
        assert!(renewed.sequence > initial.sequence);
        assert!(Arc::ptr_eq(
            &renewed,
            &f.app.bundle_at(due).expect("cached")
        ));
    }

    #[tokio::test]
    async fn landmark_cache_tracks_commit_even_if_assembly_fails() {
        let f = fixture();
        let (sequence, _) = f.app.trust_artifact_version().await.expect("version");
        let db = rusqlite::Connection::open(f.dir.path().join("ca.db")).expect("db");
        for n in 1..=2 {
            let request = issue_request(
                &format!("req-retry-{n}"),
                Profile::MtcTlsServer,
                "retry.example.test",
            );
            let (status, _, body) = oneshot(
                restricted_router(f.app.clone()),
                "POST",
                "/v1/issue",
                Some(COSE_SIGN1_MEDIA_TYPE),
                cose(&f.ra, Operation::Issue, &request),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED);
            let first: serde_json::Value = serde_json::from_slice(&body).expect("response");
            let id = first["issuance_id"].as_str().expect("issuance id");
            {
                let mut issuer = f.app.lock().await;
                issuer
                    .checkpoint(f.app.inner.signer.as_ref())
                    .expect("checkpoint");
                issuer.record_mirror_cosigned_size(n).expect("mirror size");
                issuer.mark_issued(id, "dummy").expect("mark issued");
            }
            let now = unix_secs() + n;
            if n == 1 {
                db.execute_batch(
                    "CREATE TRIGGER simulate_failure
                    BEFORE UPDATE OF landmark_certificate_pem ON issuances
                    BEGIN SELECT RAISE(ABORT, 'transient write failure'); END;",
                )
                .expect("trigger");
                assert!(matches!(
                    f.app.allocate_landmark_at(now).await,
                    Err(IssueError::Sqlite(_))
                ));
                assert_eq!(f.app.latest_landmark_number().await, 1);
                db.execute_batch("DROP TRIGGER simulate_failure;")
                    .expect("restore");
                assert_eq!(f.app.allocate_landmark_at(now).await.expect("retry"), None);
            } else {
                assert!(
                    f.app
                        .allocate_landmark_at(now)
                        .await
                        .expect("allocate")
                        .is_some()
                );
            }
            let exported = f.app.public_trust_artifacts_at(now).expect("export");
            let durable = f.app.lock().await.landmarks_document(now).expect("log");
            assert_eq!(exported.landmarks, durable.encode(now).expect("encode"));
            assert_eq!(
                f.app.trust_artifact_version().await.expect("version"),
                (sequence, n)
            );
        }
    }

    #[test]
    fn unsigned_export_removes_only_obsolete_signed_artifacts() {
        let f = fixture();
        let dest = f.dir.path().join("export");
        let prev = f.app.export_trust_artifacts(&dest).expect("signed export");
        std::fs::write(dest.join("other.cose"), b"keep").expect("unrelated file");
        let g = fixture_options(None, None, false, None).expect("unsigned CA");
        let next = g
            .app
            .export_trust_artifacts(&dest)
            .expect("unsigned export");
        assert_ne!(prev.bundle_json, next.bundle_json);
        assert!(next.bundle_cose.is_none() && next.landmarks_cose.is_none());
        for path in ["bundle.cose", "landmarks.cose"] {
            assert!(!dest.join(path).exists());
        }
        assert!(dest.join("other.cose").exists());
        g.app.export_trust_artifacts(&dest).expect("repeat export");
    }

    #[tokio::test]
    async fn expired_anchor_blocks_readiness_and_new_issuance() {
        let now = unix_secs();
        let f = fixture_options(None, None, true, Some((now - 2 * 86400, now - 86400)))
            .expect("expired CA");
        let (status, _, _) = oneshot(
            admin_router(f.app.clone()),
            "GET",
            "/readyz",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let request = issue_request(
            "req-expired-anchor",
            Profile::MtcTlsServer,
            "expired.example.test",
        );
        let (status, _, _) = oneshot(
            restricted_router(f.app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&f.ra, Operation::Issue, &request),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(f.app.log_size().await.expect("size"), 0);
        // No bundle is built or renewed for an expired anchor.
        assert!(f.app.trust_artifact_version().await.is_err());
        let (status, _, _) = oneshot(
            public_router(f.app.clone()),
            "GET",
            "/trust/bundle.json",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let store = f.app.inner.http_store.lock().expect("store");
        assert_eq!(store.next_bundle_sequence(0).expect("next"), 1);
    }

    #[tokio::test]
    async fn anchor_with_under_an_hour_left_is_not_ready() {
        let now = unix_secs();
        let f = fixture_options(None, None, true, Some((now - 86_400, now + 1800)))
            .expect("CA anchor ending in 30 minutes");
        let (status, _, body) = oneshot(
            admin_router(f.app.clone()),
            "GET",
            "/readyz",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let ready: serde_json::Value = serde_json::from_slice(&body).expect("readyz");
        assert_eq!(ready["reason"], "inactive-anchor");
        let bundle = f.app.bundle_at(now).expect("bundle");
        assert_eq!(bundle.expires_at, now + 1800);
    }

    fn open_ca_http_with_hwm(
        dir: &std::path::Path,
        db_path: &std::path::Path,
        cosigner_pem: &std::path::Path,
        operator_pem: &std::path::Path,
        mirror: MlDsaPublicKey,
        ra_pub: MlDsaPublicKey,
        hwm_store: Arc<dyn HighWaterMarkStore>,
    ) -> CaHttp {
        let signer =
            SoftwareSigner::open(SignerRole::CaCosigner, cosigner_pem).expect("open cosigner");
        let bundle_signer =
            SoftwareSigner::open(SignerRole::LogOperator, operator_pem).expect("open operator");
        CaHttp::open(CaHttpConfig {
            log_dir: dir.join("log"),
            database: db_path.to_path_buf(),
            identity: CaIdentity::documentation_default(),
            allow_documentation_pen: true,
            allow_software_signer_in_production: true,
            allow_missing_hwm_in_production: true,
            signer: Arc::new(signer),
            mirror,
            clients: vec![RaClientRegistration::default_for_key(ra_pub)],
            public_origin: "https://127.0.0.1:8443".to_owned(),
            bundle_signer: Some(Arc::new(bundle_signer)),
            log_prefix_url: None,
            ca_validity: None,
            blocked_spkis: Vec::new(),
            max_active_landmarks: None,
            caa: None,
            max_mirror_lag: None,
            hwm_store: Some(hwm_store),
            allow_hwm_bootstrap: false,
            mirror_checkpoint: None,
        })
        .expect("open CaHttp with HWM")
    }

    #[test]
    fn hwm_bundle_sequence_survives_sqlite_wipe_snapshot_rollback_and_clock_skew() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cosigner_pem = dir.path().join("cosigner.pem");
        MlDsaKey::generate(MlDsaLevel::L44)
            .expect("cosigner")
            .write_pem_file(&cosigner_pem)
            .expect("write cosigner");
        let operator_pem = dir.path().join("operator.pem");
        let operator_key = MlDsaKey::generate(MlDsaLevel::L87).expect("operator");
        let operator_spki = operator_key.public_key().spki_der();
        operator_key
            .write_pem_file(&operator_pem)
            .expect("write operator");
        let mirror = MlDsaKey::generate(MlDsaLevel::L44)
            .expect("mirror")
            .public_key()
            .clone();
        let ra = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");
        let db_path = dir.path().join("ca.db");
        let hwm_path = dir.path().join("external-hwm.json");
        let hwm_store: Arc<dyn HighWaterMarkStore> =
            Arc::new(crate::FileHighWaterMarkStore::new(&hwm_path).expect("hwm file"));
        let id = CaIdentity::documentation_default();

        // 1. Start CA with external HWM and renew at `due` (6 days in the future so
        //    `renewed.sequence` is strictly ahead of real wall-clock `SystemTime::now()`!).
        let app1 = open_ca_http_with_hwm(
            dir.path(),
            &db_path,
            &cosigner_pem,
            &operator_pem,
            mirror.clone(),
            ra.public_key().clone(),
            Arc::clone(&hwm_store),
        );
        let initial = app1.bundle_at(unix_secs()).expect("initial bundle");
        assert_eq!(
            hwm_store
                .read(id.log_origin(), id.log_number())
                .expect("read hwm")
                .expect("hwm")
                .bundle_sequence,
            initial.sequence
        );
        let due = initial.expires_at - BUNDLE_RENEW_BEFORE_SECS;
        let renewed = app1.bundle_at(due).expect("renew at due");
        assert!(renewed.sequence >= due);
        assert!(renewed.sequence > unix_secs() + 100_000);
        assert_eq!(
            hwm_store
                .read(id.log_origin(), id.log_number())
                .expect("read hwm")
                .expect("hwm")
                .bundle_sequence,
            renewed.sequence
        );
        drop(app1);

        // 2. Wipe SQLite completely (and its WAL/SHM sidecars), then reopen at current
        //    wall-clock time (6 days earlier than `renewed.sequence`!).
        for suffix in ["", "-wal", "-shm"] {
            let mut p = db_path.as_os_str().to_owned();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
        let app2 = open_ca_http_with_hwm(
            dir.path(),
            &db_path,
            &cosigner_pem,
            &operator_pem,
            mirror.clone(),
            ra.public_key().clone(),
            Arc::clone(&hwm_store),
        );
        let after_wipe = app2.bundle_at(unix_secs()).expect("after wipe");
        assert_eq!(after_wipe.sequence, renewed.sequence + 1);
        let verifier = mtc_rustls::MtcServerVerifier::from_signed_bundle(
            after_wipe.cose.as_ref().expect("signed bundle"),
            &operator_spki,
            renewed.sequence + 1,
            rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(unix_secs())),
        )
        .expect("relying party accepts post-wipe bundle without rollback");
        assert_eq!(verifier.bundle_sequence(), Some(after_wipe.sequence));
        drop(app2);

        // 3. Simulate SQLite DR snapshot rollback (`bundle_state.sequence = 1`) and reopen.
        rusqlite::Connection::open(&db_path)
            .expect("db")
            .execute("UPDATE bundle_state SET sequence = 1", [])
            .expect("rollback sqlite");
        let app3 = open_ca_http_with_hwm(
            dir.path(),
            &db_path,
            &cosigner_pem,
            &operator_pem,
            mirror,
            ra.public_key().clone(),
            Arc::clone(&hwm_store),
        );
        let after_rollback = app3.bundle_at(unix_secs()).expect("after rollback");
        assert_eq!(after_rollback.sequence, after_wipe.sequence + 1);
        // SQLite mirror is healed forward as well.
        let mirrored: i64 = rusqlite::Connection::open(&db_path)
            .expect("db")
            .query_row(
                "SELECT sequence FROM bundle_state WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .expect("mirrored sequence");
        assert_eq!(mirrored as u64, after_rollback.sequence);
    }

    #[test]
    fn hwm_bundle_sequence_inherits_legacy_sqlite_floor_on_upgrade() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cosigner_pem = dir.path().join("cosigner.pem");
        MlDsaKey::generate(MlDsaLevel::L44)
            .expect("cosigner")
            .write_pem_file(&cosigner_pem)
            .expect("write cosigner");
        let operator_pem = dir.path().join("operator.pem");
        MlDsaKey::generate(MlDsaLevel::L87)
            .expect("operator")
            .write_pem_file(&operator_pem)
            .expect("write operator");
        let mirror = MlDsaKey::generate(MlDsaLevel::L44)
            .expect("mirror")
            .public_key()
            .clone();
        let ra = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");
        let db_path = dir.path().join("ca.db");
        let id = CaIdentity::documentation_default();

        // Pre-seed SQLite `bundle_state` with a high sequence (from a pre-HWM-bundle-seq deployment)
        // while external HWM has a legacy record with `bundle_sequence = 0`.
        let future_seq = unix_secs() + 1_000_000;
        let http_store = crate::store::HttpStore::open(&db_path).expect("http store");
        assert_eq!(
            http_store.next_bundle_sequence(future_seq).expect("seed"),
            future_seq
        );
        drop(http_store);

        let hwm_store: Arc<dyn HighWaterMarkStore> =
            Arc::new(crate::InMemoryHighWaterMarkStore::new());
        let _ = hwm_store
            .acquire_fence(id.log_origin(), id.log_number())
            .expect("seed legacy hwm");

        let app = open_ca_http_with_hwm(
            dir.path(),
            &db_path,
            &cosigner_pem,
            &operator_pem,
            mirror,
            ra.public_key().clone(),
            Arc::clone(&hwm_store),
        );
        let bundle = app.bundle_at(unix_secs()).expect("upgraded bundle");
        assert_eq!(bundle.sequence, future_seq + 1);
        assert_eq!(
            hwm_store
                .read(id.log_origin(), id.log_number())
                .expect("read")
                .expect("present")
                .bundle_sequence,
            future_seq + 1
        );
    }

    #[tokio::test]
    async fn fenced_writer_refuses_bundle_renewal_and_marks_readyz_unhealthy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cosigner_pem = dir.path().join("cosigner.pem");
        MlDsaKey::generate(MlDsaLevel::L44)
            .expect("cosigner")
            .write_pem_file(&cosigner_pem)
            .expect("write cosigner");
        let operator_pem = dir.path().join("operator.pem");
        MlDsaKey::generate(MlDsaLevel::L87)
            .expect("operator")
            .write_pem_file(&operator_pem)
            .expect("write operator");
        let mirror = MlDsaKey::generate(MlDsaLevel::L44)
            .expect("mirror")
            .public_key()
            .clone();
        let ra = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");
        let db_path = dir.path().join("ca.db");
        let id = CaIdentity::documentation_default();
        let hwm_store: Arc<dyn HighWaterMarkStore> =
            Arc::new(crate::InMemoryHighWaterMarkStore::new());

        let app = open_ca_http_with_hwm(
            dir.path(),
            &db_path,
            &cosigner_pem,
            &operator_pem,
            mirror,
            ra.public_key().clone(),
            Arc::clone(&hwm_store),
        );
        let initial = app.bundle_at(unix_secs()).expect("initial");

        // A replacement CA task acquires a strictly higher fencing token.
        let new_fence = hwm_store
            .acquire_fence(id.log_origin(), id.log_number())
            .expect("replacement fence");
        assert_eq!(new_fence.fencing_token, 2);

        // Stale CA attempts renewal past expiry -> fails closed and poisons log handle.
        assert!(app.bundle_at(initial.expires_at + 1).is_err());
        assert!(app.lock().await.log().is_poisoned());

        // /readyz immediately reflects the poisoned/fenced state.
        let (status, _, body) = oneshot(
            admin_router(app.clone()),
            "GET",
            "/readyz",
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let ready: serde_json::Value = serde_json::from_slice(&body).expect("readyz");
        assert_eq!(ready["reason"], "storage-unhealthy");
    }

    #[tokio::test]
    async fn hwm_interleaves_checkpoint_landmark_and_bundle_renewal_without_conflict() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cosigner_pem = dir.path().join("cosigner.pem");
        MlDsaKey::generate(MlDsaLevel::L44)
            .expect("cosigner")
            .write_pem_file(&cosigner_pem)
            .expect("write cosigner");
        let operator_pem = dir.path().join("operator.pem");
        MlDsaKey::generate(MlDsaLevel::L87)
            .expect("operator")
            .write_pem_file(&operator_pem)
            .expect("write operator");
        let mirror = MlDsaKey::generate(MlDsaLevel::L44)
            .expect("mirror")
            .public_key()
            .clone();
        let ra = MlDsaKey::generate(MlDsaLevel::L87).expect("ra");
        let db_path = dir.path().join("ca.db");
        let id = CaIdentity::documentation_default();
        let hwm_store: Arc<dyn HighWaterMarkStore> =
            Arc::new(crate::InMemoryHighWaterMarkStore::new());

        let app = open_ca_http_with_hwm(
            dir.path(),
            &db_path,
            &cosigner_pem,
            &operator_pem,
            mirror,
            ra.public_key().clone(),
            Arc::clone(&hwm_store),
        );
        let initial = app.bundle_at(unix_secs()).expect("initial");

        // Issue + checkpoint + landmark.
        let req1 = issue_request("req-hwm-1", Profile::MtcTlsServer, "hwm1.example.test");
        let (status, _, body) = oneshot(
            restricted_router(app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&ra, Operation::Issue, &req1),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let id1: serde_json::Value = serde_json::from_slice(&body).expect("json");
        {
            let mut issuer = app.lock().await;
            issuer
                .checkpoint(app.inner.signer.as_ref())
                .expect("checkpoint 1");
            issuer.record_mirror_cosigned_size(1).expect("mirror 1");
            issuer
                .mark_issued(id1["issuance_id"].as_str().expect("id"), "dummy")
                .expect("issued 1");
        }
        assert!(
            app.allocate_landmark_at(unix_secs() + 1)
                .await
                .expect("lm 1")
                .is_some()
        );

        // Renew trust bundle -> shares the exact same HWM lease/version cleanly!
        let due = initial.expires_at - BUNDLE_RENEW_BEFORE_SECS;
        let renewed = app.bundle_at(due).expect("renew bundle");
        assert!(renewed.sequence > initial.sequence);

        // Issue + checkpoint again -> zero CAS conflicts!
        let req2 = issue_request("req-hwm-2", Profile::MtcTlsServer, "hwm2.example.test");
        let (status, _, _) = oneshot(
            restricted_router(app.clone()),
            "POST",
            "/v1/issue",
            Some(COSE_SIGN1_MEDIA_TYPE),
            cose(&ra, Operation::Issue, &req2),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        {
            let mut issuer = app.lock().await;
            let cp2 = issuer
                .checkpoint(app.inner.signer.as_ref())
                .expect("checkpoint 2");
            assert_eq!(cp2.size, 2);
        }

        let final_hwm = hwm_store
            .read(id.log_origin(), id.log_number())
            .expect("read")
            .expect("hwm");
        assert_eq!(final_hwm.size, 2);
        assert_eq!(final_hwm.landmark_number, 1);
        assert_eq!(final_hwm.bundle_sequence, renewed.sequence);
    }
}
