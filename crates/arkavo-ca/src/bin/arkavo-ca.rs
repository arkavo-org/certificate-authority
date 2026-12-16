//! CA process. Restricted mTLS on `:8445`, public MTC trust on `:8443`,
//! optional loopback/admin HTTP (`/healthz`, `/readyz`, `/metrics`) via `--admin-listen`.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arkavo_ca::caa::{CaaResolver, DnsCaaResolver};
use arkavo_ca::config::{CaFileConfig, ConfigError, RaClientFileConfig};
use arkavo_ca::http::{
    CaHttp, CaHttpConfig, CaHttpError, CaaConfig, ConnectionLimits, MAX_ADMIN_CONNECTIONS,
    MAX_RESTRICTED_CONNECTIONS, RaClientRegistration, admin_router, public_router,
    restricted_router, serve_http_until, serve_tls_until_with_drain, serve_tls_with_limits,
};
use arkavo_ca::hwm::{
    CommandHighWaterMarkStore, FileHighWaterMarkStore, HighWaterMarkStore, HwmCommandConfig,
    HwmError,
};
use arkavo_ca::identity::{
    CaIdentity, DEFAULT_CA_TRUST_ANCHOR_ID, DEFAULT_LOG_NUMBER, DEFAULT_MIRROR_TRUST_ANCHOR_ID,
    IdentityError,
};
use arkavo_ca::mirror::{MirrorClient, MirrorError, MirrorStartupCheck};
use arkavo_ca::policy::{
    namespace_bypasses_caa, namespace_is_test, require_production_hwm, validate_issuer_domain,
    validate_namespace_suffix_with_private,
};
use arkavo_ca::signer::{
    KmsEnvelopeConfig, SignerBackend, SignerConfig, open_signer, require_distinct_spkis,
};
use arkavo_ca::{AwsKmsConfig, DynamoDbHwmConfig, DynamoDbHwmStore, check_hardened_file};
use arkavo_ca::{IssueError, SignerError, SignerRole, ValidationMethod};
use arkavo_ca_api::keys::pem_decode;
use arkavo_ca_api::pqtls::{self, TlsError};
use arkavo_ca_api::{KeyError, MlDsaKey, MlDsaLevel, MlDsaPublicKey, Profile};
use clap::Parser;
use der::{Decode, Encode};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// Rolling landmark window (7 days, CQRP §2.6.2).
const LANDMARK_WINDOW_SECS: u64 = 604_800;
/// How often the mirror loop checks whether a landmark is due.
const LANDMARK_CHECK_EVERY: Duration = Duration::from_secs(10);
/// Default graceful shutdown drain timeout in seconds.
const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, thiserror::Error)]
enum StartupError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Signer(#[from] SignerError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error(transparent)]
    Http(#[from] CaHttpError),
    #[error(transparent)]
    Issue(#[from] IssueError),
    #[error(transparent)]
    Mirror(#[from] MirrorError),
    #[error(transparent)]
    Hwm(#[from] HwmError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Der(#[from] der::Error),
    #[error(transparent)]
    Join(#[from] tokio::task::JoinError),
    #[error("{0}")]
    Message(&'static str),
}

#[derive(Parser)]
#[command(name = "arkavo-ca")]
struct Args {
    /// Optional TOML configuration file (strict unknown-field rejection; CLI flags override).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Issuance log directory.
    #[arg(long)]
    log_dir: Option<PathBuf>,
    /// SQLite issuance index.
    #[arg(long)]
    sqlite: Option<PathBuf>,

    /// CA Trust Anchor ID (`RELATIVE-OID`, e.g. `54321.1001`). Defaults to `32473.1001` for `.test`.
    #[arg(long)]
    ca_trust_anchor_id: Option<String>,
    /// Mirror Trust Anchor ID (`RELATIVE-OID`, e.g. `54321.1002`). Defaults to `32473.1002` for `.test`.
    #[arg(long)]
    mirror_trust_anchor_id: Option<String>,
    /// Issuance log number (`1..=5`, default `1`).
    #[arg(long)]
    log_number: Option<u16>,
    /// Explicit opt-in required to run with documentation PEN `32473.*` outside `.test`.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    allow_documentation_pen: Option<bool>,
    /// Explicit opt-in required to run with `SignerBackend::Software` outside `.test`.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    allow_software_signer_in_production: Option<bool>,
    /// UNSAFE: run outside `.test` without an external high-water mark. A log directory
    /// restored from an older copy is then not detected at startup.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    allow_missing_hwm_in_production: Option<bool>,

    /// CA cosigner backend (`software` | `pkcs11` | `kms-envelope`).
    #[arg(long)]
    ca_cosigner_backend: Option<String>,
    /// CA cosigner PEM (`PRIVATE KEY`, mode 0600, ML-DSA-44) or sealed envelope JSON.
    #[arg(long)]
    ca_cosigner: Option<PathBuf>,
    /// Passphrase file (`0600`) when `--ca-cosigner-backend kms-envelope`.
    #[arg(long)]
    ca_cosigner_passphrase_file: Option<PathBuf>,
    /// Local 32-byte KEK file (`0600`) when `--ca-cosigner-backend kms-envelope`.
    #[arg(long)]
    ca_cosigner_kek_file: Option<PathBuf>,

    /// Mirror cosigner SPKI PEM (`PUBLIC KEY`, ML-DSA-44).
    #[arg(long)]
    mirror_spki: Option<PathBuf>,
    /// Registered RA client COSE public key PEM (`PUBLIC KEY`, ML-DSA-87; repeatable).
    #[arg(long = "ra-client-spki")]
    ra_client_spki: Vec<PathBuf>,

    /// Optional log-operator / bundle signer backend (`software` | `pkcs11` | `kms-envelope`).
    #[arg(long, alias = "log-operator-backend")]
    bundle_signer_backend: Option<String>,
    /// Optional trust-bundle and `/landmarks` distribution signer PEM (`PRIVATE KEY`, mode 0600, ML-DSA-87)
    /// or sealed envelope JSON.
    #[arg(long, alias = "log-operator")]
    bundle_signer: Option<PathBuf>,
    /// Passphrase file (`0600`) when `--bundle-signer-backend kms-envelope`.
    #[arg(long, alias = "log-operator-passphrase-file")]
    bundle_signer_passphrase_file: Option<PathBuf>,
    /// Local 32-byte KEK file (`0600`) when `--bundle-signer-backend kms-envelope`.
    #[arg(long, alias = "log-operator-kek-file")]
    bundle_signer_kek_file: Option<PathBuf>,

    /// Allowed DCV methods (`http-01`, `dns-01`, `tls-alpn-01`); defaults to all three.
    #[arg(long = "allow-dcv-method")]
    allow_dcv_method: Vec<String>,
    /// Landmark allocation cadence in seconds (`0` disables periodic allocation; default 3600 = 1h per CQRP §2.6.2).
    #[arg(long)]
    landmark_interval_secs: Option<u64>,
    /// Maximum active / rolling 7-day landmarks (`1..=220`, CQRP §2.6.2).
    #[arg(long)]
    max_active_landmarks: Option<usize>,
    /// Permit testbed cadences where `landmark-interval-secs * max-active-landmarks < 7 days`.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    allow_short_landmark_interval: Option<bool>,
    /// Optional HTTPS log prefix URL embedded in the CA certificate and trust bundle.
    #[arg(long)]
    log_prefix: Option<String>,
    /// Optional CA anchor notBefore Unix seconds (must be paired with `--ca-not-after`).
    #[arg(long)]
    ca_not_before: Option<u64>,
    /// Optional CA anchor notAfter Unix seconds (must be paired with `--ca-not-before`).
    #[arg(long)]
    ca_not_after: Option<u64>,
    /// Restricted mTLS listen address (default `127.0.0.1:8445`).
    #[arg(long)]
    restricted_listen: Option<SocketAddr>,
    /// Public listen address (default `127.0.0.1:8443`). Also the origin in trust URLs.
    #[arg(long)]
    public_listen: Option<SocketAddr>,
    /// Disable the in-process public trust/landmarks TLS listener so CA Core requires
    /// zero internet ingress (`--public-cert` and `--public-key` are not required).
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    disable_public_listen: Option<bool>,
    /// Optional HTTPS public trust origin URL used when `--disable-public-listen` is set.
    #[arg(long)]
    public_trust_origin: Option<String>,
    /// Optional directory where signed/public trust artifacts (`bundle.json`, `bundle.cose`,
    /// `mtc-ca.pem`, `landmarks`, `landmarks.cose`) are atomically exported on startup and
    /// landmark updates for external object-storage / CDN / mirror pipelines.
    #[arg(long)]
    trust_export_dir: Option<PathBuf>,
    /// Optional HTTPS base URL to push signed/public trust artifacts out of CA Core over PQ-TLS.
    #[arg(long)]
    trust_publish_url: Option<String>,
    /// PEM trust root for `--trust-publish-url` (paired with `--trust-publish-url`).
    #[arg(long)]
    trust_publish_root: Option<PathBuf>,
    /// Optional loopback/admin plain HTTP listen address exposing `/healthz`, `/readyz`, `/metrics`.
    #[arg(long)]
    admin_listen: Option<SocketAddr>,
    /// Bounded graceful shutdown drain timeout in seconds (default `15`).
    #[arg(long)]
    shutdown_timeout_secs: Option<u64>,
    /// Optional maximum mirror lag (`log_size - mirror_cosigned_size`) tolerated by `/readyz`.
    #[arg(long)]
    max_mirror_lag: Option<u64>,
    /// Restricted listener certificate chain PEM.
    #[arg(long)]
    restricted_cert: Option<PathBuf>,
    /// Restricted listener private key PEM (mode 0600).
    #[arg(long)]
    restricted_key: Option<PathBuf>,
    /// Public listener certificate chain PEM.
    #[arg(long)]
    public_cert: Option<PathBuf>,
    /// Public listener private key PEM (mode 0600).
    #[arg(long)]
    public_key: Option<PathBuf>,
    /// Client-auth root PEM. The only trust anchor for restricted mTLS.
    #[arg(long)]
    client_auth_root: Option<PathBuf>,
    /// Activity submission base URL. With `--mirror-root`, publish about once a second.
    #[arg(long)]
    mirror_url: Option<String>,
    /// PEM trust anchor for an https `--mirror-url`.
    #[arg(long)]
    mirror_root: Option<PathBuf>,
    /// Optional ML-DSA client certificate chain PEM for PQ-mTLS to `--mirror-url`
    /// (paired with `--mirror-client-key`; issued by a dedicated mirror client-auth root).
    #[arg(long)]
    mirror_client_cert: Option<PathBuf>,
    /// Optional ML-DSA client private key PEM (mode 0600) paired with `--mirror-client-cert`.
    #[arg(long)]
    mirror_client_key: Option<PathBuf>,
    /// Optional HTTPS mirror monitoring prefix URL (`https://mirror/mtc/ca/<id>/<log>`)
    /// queried on startup (`GET /checkpoint`) to fail closed on disk snapshot rollback.
    #[arg(long)]
    mirror_monitor_url: Option<String>,
    /// Optional PEM trust anchor for `--mirror-monitor-url` (defaults to `--mirror-root`).
    #[arg(long)]
    mirror_monitor_root: Option<PathBuf>,
    /// Optional external file-backed fenced high-water mark path (must reside outside `--log-dir`).
    #[arg(long)]
    hwm_file: Option<PathBuf>,
    /// Explicit one-time CLI-only migration opt-in allowing an empty external HWM store
    /// to be initialized from an already non-empty local log. Intentionally omitted from
    /// TOML config so it cannot be left enabled permanently.
    #[arg(long, default_value_t = false)]
    allow_hwm_bootstrap: bool,
    /// Explicitly recover missing local tail entries `[local_size..mirror_size)` from
    /// `--mirror-monitor-url` verified against `--hwm-file` / `[hwm_command]`, then exit.
    #[arg(long, default_value_t = false)]
    recover_tail_from_mirror: bool,
    /// RA client namespace suffix; names must be strictly below it (default `.test`; repeatable).
    /// A public suffix outside `.test` needs at least two labels and `--caa-issuer-domain`.
    #[arg(long = "ra-namespace-suffix")]
    ra_namespace_suffix: Vec<String>,
    /// Explicit opt-in enabling private enterprise suffixes (such as `.internal`, `.corp.internal`)
    /// without public RFC 8659 CAA lookups. Public suffixes still require fail-closed CAA.
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    allow_private_namespace: Option<bool>,
    /// Issuer domain this CA looks for in CAA `issue` properties (RFC 8659), such as
    /// `ca.arkavo.net`. Enables CAA checking for public names outside `.test`.
    #[arg(long)]
    caa_issuer_domain: Option<String>,
    /// Recursive DNS resolver for CAA lookups (`IP` or `IP:PORT`, repeatable). Defaults to
    /// the `nameserver` lines of `/etc/resolv.conf`. Use a DNSSEC-validating resolver.
    #[arg(long = "caa-dns-server")]
    caa_dns_server: Vec<String>,
}

/// Validated runtime configuration merged from optional TOML config + CLI overrides.
struct ResolvedConfig {
    log_dir: PathBuf,
    sqlite: PathBuf,
    identity: CaIdentity,
    issues_outside_test: bool,
    allow_documentation_pen: bool,
    allow_software_signer_in_production: bool,
    allow_missing_hwm_in_production: bool,
    allow_hwm_bootstrap: bool,
    recover_tail_from_mirror: bool,
    ca_signer: SignerConfig,
    bundle_signer: Option<SignerConfig>,
    mirror_spki: PathBuf,
    ra_clients: Vec<ResolvedRaClientSpec>,
    landmark_interval_secs: u64,
    max_active_landmarks: usize,
    log_prefix: Option<String>,
    ca_validity: Option<(u64, u64)>,
    restricted_listen: SocketAddr,
    public_listen: Option<SocketAddr>,
    public_origin: String,
    trust_export_dir: Option<PathBuf>,
    trust_publish_url: Option<String>,
    trust_publish_root: Option<PathBuf>,
    admin_listen: Option<SocketAddr>,
    shutdown_timeout: Duration,
    max_mirror_lag: Option<u64>,
    restricted_cert: PathBuf,
    restricted_key: PathBuf,
    public_cert: Option<PathBuf>,
    public_key: Option<PathBuf>,
    client_auth_root: PathBuf,
    mirror_url: Option<String>,
    mirror_root: Option<PathBuf>,
    mirror_client_cert: Option<PathBuf>,
    mirror_client_key: Option<PathBuf>,
    mirror_monitor_url: Option<String>,
    mirror_monitor_root: Option<PathBuf>,
    hwm_file: Option<PathBuf>,
    hwm_command: Option<HwmCommandConfig>,
    hwm_dynamodb: Option<DynamoDbHwmConfig>,
    caa: Option<(String, Vec<SocketAddr>)>,
}

impl ResolvedConfig {
    /// The files in use that [`CaFileConfig::trust_files`] describes, wherever they were set.
    fn trust_files(&self) -> Vec<(&'static str, &Path)> {
        let ra_clients = self.ra_clients.iter().map(|ra| &ra.spki_path);
        ra_clients
            .map(|path| ("RA client SPKI", path))
            .chain([
                ("client_auth_root", &self.client_auth_root),
                ("mirror_spki", &self.mirror_spki),
            ])
            .chain(
                [
                    ("mirror_root", &self.mirror_root),
                    ("mirror_monitor_root", &self.mirror_monitor_root),
                    ("trust_publish_root", &self.trust_publish_root),
                ]
                .into_iter()
                .filter_map(|(name, path)| Some((name, path.as_ref()?))),
            )
            .map(|(name, path)| (name, path.as_path()))
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResolvedRaClientSpec {
    kid: Option<String>,
    spki_path: PathBuf,
    profiles: Vec<Profile>,
    namespace_suffixes: Vec<String>,
    allowed_validation_methods: Vec<ValidationMethod>,
    private_namespace: bool,
}

fn resolve_config(args: &Args, file: &CaFileConfig) -> Result<ResolvedConfig, StartupError> {
    let log_dir = args
        .log_dir
        .clone()
        .or_else(|| file.log_dir.clone())
        .ok_or(StartupError::Message("log-dir is required"))?;
    let sqlite = args
        .sqlite
        .clone()
        .or_else(|| file.sqlite.clone())
        .ok_or(StartupError::Message("sqlite is required"))?;
    let mirror_spki = args
        .mirror_spki
        .clone()
        .or_else(|| file.mirror_spki.clone())
        .ok_or(StartupError::Message("mirror-spki is required"))?;
    let restricted_cert = args
        .restricted_cert
        .clone()
        .or_else(|| file.restricted_cert.clone())
        .ok_or(StartupError::Message("restricted-cert is required"))?;
    let restricted_key = args
        .restricted_key
        .clone()
        .or_else(|| file.restricted_key.clone())
        .ok_or(StartupError::Message("restricted-key is required"))?;
    let disable_public_listen = args
        .disable_public_listen
        .or(file.disable_public_listen)
        .unwrap_or(false);
    let public_cert = args
        .public_cert
        .clone()
        .or_else(|| file.public_cert.clone());
    let public_key = args.public_key.clone().or_else(|| file.public_key.clone());
    if !disable_public_listen {
        if public_cert.is_none() {
            return Err(StartupError::Message("public-cert is required"));
        }
        if public_key.is_none() {
            return Err(StartupError::Message("public-key is required"));
        }
    } else if args.public_listen.is_some() || file.public_listen.is_some() {
        return Err(StartupError::Message(
            "cannot configure public-listen when disable-public-listen is true",
        ));
    }
    let client_auth_root = args
        .client_auth_root
        .clone()
        .or_else(|| file.client_auth_root.clone())
        .ok_or(StartupError::Message("client-auth-root is required"))?;

    let ca_id = args
        .ca_trust_anchor_id
        .as_deref()
        .or(file.ca_trust_anchor_id.as_deref())
        .unwrap_or(DEFAULT_CA_TRUST_ANCHOR_ID);
    let mirror_id = args
        .mirror_trust_anchor_id
        .as_deref()
        .or(file.mirror_trust_anchor_id.as_deref())
        .unwrap_or(DEFAULT_MIRROR_TRUST_ANCHOR_ID);
    let log_number = args
        .log_number
        .or(file.log_number)
        .unwrap_or(DEFAULT_LOG_NUMBER);
    let identity = CaIdentity::new(ca_id, mirror_id, log_number)?;
    let allow_documentation_pen = args
        .allow_documentation_pen
        .or(file.allow_documentation_pen)
        .unwrap_or(false);
    let allow_software_signer_in_production = args
        .allow_software_signer_in_production
        .or(file.allow_software_signer_in_production)
        .unwrap_or(false);
    let allow_missing_hwm_in_production = args
        .allow_missing_hwm_in_production
        .or(file.allow_missing_hwm_in_production)
        .unwrap_or(false);
    let allow_hwm_bootstrap = args.allow_hwm_bootstrap;
    let recover_tail_from_mirror = args.recover_tail_from_mirror;

    let ca_signer = resolve_signer_config(
        true,
        args.ca_cosigner_backend.as_deref(),
        file.ca_cosigner_backend,
        args.ca_cosigner.as_ref(),
        file.ca_cosigner.as_ref(),
        file.ca_cosigner_pkcs11.as_ref(),
        file.ca_cosigner_envelope.as_ref(),
        file.ca_cosigner_aws_kms.as_ref(),
        args.ca_cosigner_passphrase_file.as_ref(),
        args.ca_cosigner_kek_file.as_ref(),
    )?
    .ok_or(StartupError::Message(
        "ca-cosigner configuration is required",
    ))?;

    let bundle_signer = resolve_signer_config(
        false,
        args.bundle_signer_backend.as_deref(),
        file.bundle_signer_backend,
        args.bundle_signer.as_ref(),
        file.bundle_signer.as_ref(),
        file.bundle_signer_pkcs11.as_ref(),
        file.bundle_signer_envelope.as_ref(),
        file.bundle_signer_aws_kms.as_ref(),
        args.bundle_signer_passphrase_file.as_ref(),
        args.bundle_signer_kek_file.as_ref(),
    )?;

    let raw_caa_servers = if !args.caa_dns_server.is_empty() {
        &args.caa_dns_server
    } else if let Some(servers) = &file.caa_dns_server {
        servers
    } else {
        &Vec::new()
    };
    let mut servers = Vec::with_capacity(raw_caa_servers.len());
    for raw in raw_caa_servers {
        let addr = raw
            .parse::<SocketAddr>()
            .or_else(|_| raw.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
            .map_err(|_| StartupError::Message("caa-dns-server must be IP or IP:PORT"))?;
        if addr.port() == 0 || addr.ip().is_unspecified() {
            return Err(StartupError::Message(
                "caa-dns-server must not use an unspecified IP or port 0",
            ));
        }
        servers.push(addr);
    }
    let caa_issuer_raw = args
        .caa_issuer_domain
        .as_deref()
        .or(file.caa_issuer_domain.as_deref());
    let caa = match caa_issuer_raw {
        Some(raw) => Some((
            validate_issuer_domain(raw).map_err(StartupError::Message)?,
            servers,
        )),
        None if !servers.is_empty() => {
            return Err(StartupError::Message(
                "caa-dns-server requires caa-issuer-domain",
            ));
        }
        None => None,
    };

    let default_dcv_raw = if !args.allow_dcv_method.is_empty() {
        Some(args.allow_dcv_method.as_slice())
    } else {
        file.allow_dcv_method.as_deref()
    };
    let default_dcv = parse_dcv_methods(default_dcv_raw)?;
    let default_private_namespace = args
        .allow_private_namespace
        .or(file.allow_private_namespace)
        .unwrap_or(false);
    let default_suffixes_raw: Vec<String> = if !args.ra_namespace_suffix.is_empty() {
        args.ra_namespace_suffix.clone()
    } else if let Some(suffix) = &file.ra_namespace_suffix {
        vec![suffix.clone()]
    } else {
        vec![".test".to_owned()]
    };

    let ra_clients = resolve_ra_clients(
        &args.ra_client_spki,
        file.ra_client_spki.as_ref(),
        file.ra_clients.as_deref(),
        &default_suffixes_raw,
        default_private_namespace,
        &default_dcv,
        caa.is_some(),
    )?;

    let issues_outside_test = ra_clients.iter().any(|client| {
        client
            .namespace_suffixes
            .iter()
            .any(|suffix| !namespace_is_test(suffix))
    });
    identity.validate_pen_policy(issues_outside_test, allow_documentation_pen)?;
    let uses_software_signer = matches!(ca_signer, SignerConfig::Software { .. })
        || matches!(bundle_signer, Some(SignerConfig::Software { .. }));
    if issues_outside_test && uses_software_signer && !allow_software_signer_in_production {
        return Err(StartupError::Message(
            "software signer backend is refused outside .test without --allow-software-signer-in-production",
        ));
    }
    let uses_static_aws_env = matches!(
        ca_signer,
        SignerConfig::AwsKms(ref c) if c.allow_static_env_credentials
    ) || matches!(
        bundle_signer,
        Some(SignerConfig::AwsKms(ref c)) if c.allow_static_env_credentials
    ) || file
        .hwm_dynamodb
        .as_ref()
        .is_some_and(|d| d.allow_static_env_credentials);
    if issues_outside_test && uses_static_aws_env && !allow_documentation_pen {
        return Err(StartupError::Message(
            "allow_static_env_credentials is refused outside .test without --allow-documentation-pen (use EKS Pod Identity in production)",
        ));
    }

    let mirror_url = args.mirror_url.clone().or_else(|| file.mirror_url.clone());
    let mirror_root = args
        .mirror_root
        .clone()
        .or_else(|| file.mirror_root.clone());
    if mirror_url.is_some() != mirror_root.is_some() {
        return Err(StartupError::Message("mirror url and mirror root"));
    }
    let mirror_client_cert = args
        .mirror_client_cert
        .clone()
        .or_else(|| file.mirror_client_cert.clone());
    let mirror_client_key = args
        .mirror_client_key
        .clone()
        .or_else(|| file.mirror_client_key.clone());
    if mirror_client_cert.is_some() != mirror_client_key.is_some() {
        return Err(StartupError::Message(
            "mirror-client-cert and mirror-client-key must be paired",
        ));
    }
    if mirror_client_cert.is_some() && mirror_url.is_none() {
        return Err(StartupError::Message(
            "mirror-client-cert and mirror-client-key require mirror-url",
        ));
    }
    let mirror_monitor_url = args
        .mirror_monitor_url
        .clone()
        .or_else(|| file.mirror_monitor_url.clone());
    let explicit_monitor_root = args
        .mirror_monitor_root
        .clone()
        .or_else(|| file.mirror_monitor_root.clone());
    if mirror_monitor_url.is_none() && explicit_monitor_root.is_some() {
        return Err(StartupError::Message(
            "mirror-monitor-root requires mirror-monitor-url",
        ));
    }
    let mirror_monitor_root = if mirror_monitor_url.is_some() {
        Some(
            explicit_monitor_root
                .or_else(|| mirror_root.clone())
                .ok_or(StartupError::Message(
                    "mirror-monitor-url requires mirror-monitor-root or mirror-root",
                ))?,
        )
    } else {
        None
    };

    let trust_export_dir = args
        .trust_export_dir
        .clone()
        .or_else(|| file.trust_export_dir.clone());
    let trust_publish_url = args
        .trust_publish_url
        .clone()
        .or_else(|| file.trust_publish_url.clone());
    let trust_publish_root = args
        .trust_publish_root
        .clone()
        .or_else(|| file.trust_publish_root.clone());
    if trust_publish_url.is_some() != trust_publish_root.is_some() {
        return Err(StartupError::Message(
            "trust-publish-url and trust-publish-root must be paired",
        ));
    }

    let hwm_file = args.hwm_file.clone().or_else(|| file.hwm_file.clone());
    let hwm_command = file.hwm_command.clone();
    let hwm_dynamodb = file.hwm_dynamodb.clone();
    let hwm_count = usize::from(hwm_file.is_some())
        + usize::from(hwm_command.is_some())
        + usize::from(hwm_dynamodb.is_some());
    if hwm_count > 1 {
        return Err(StartupError::Message(
            "cannot configure more than one of hwm_file, [hwm_command], and [hwm_dynamodb]",
        ));
    }
    require_production_hwm(
        issues_outside_test,
        hwm_count > 0,
        allow_missing_hwm_in_production,
    )
    .map_err(StartupError::Message)?;
    if let Some(ref path) = hwm_file {
        let store = FileHighWaterMarkStore::new(path)?;
        store.ensure_outside_dir(&log_dir)?;
        if issues_outside_test && store.is_same_filesystem(&log_dir)? {
            return Err(StartupError::Message(
                "hwm-file must reside on a separate filesystem/volume from log-dir outside .test",
            ));
        }
    }

    let ca_not_before = args.ca_not_before.or(file.ca_not_before);
    let ca_not_after = args.ca_not_after.or(file.ca_not_after);
    if ca_not_before.is_some() != ca_not_after.is_some() {
        return Err(StartupError::Message("ca validity requires both bounds"));
    }
    let ca_validity = ca_not_before.zip(ca_not_after);

    let landmark_interval_secs = args
        .landmark_interval_secs
        .or(file.landmark_interval_secs)
        .unwrap_or(3600);
    let max_active_landmarks = args
        .max_active_landmarks
        .or(file.max_active_landmarks)
        .unwrap_or(mtc::CQRP_MAX_ACTIVE_LANDMARKS);
    let allow_short_landmark_interval = args
        .allow_short_landmark_interval
        .or(file.allow_short_landmark_interval)
        .unwrap_or(false);
    if max_active_landmarks == 0 || max_active_landmarks > mtc::CQRP_MAX_ACTIVE_LANDMARKS {
        return Err(StartupError::Message(
            "max-active-landmarks must be within 1..=220",
        ));
    }
    if landmark_interval_secs > 0
        && !allow_short_landmark_interval
        && landmark_interval_secs.saturating_mul(max_active_landmarks as u64) < LANDMARK_WINDOW_SECS
    {
        return Err(StartupError::Message(
            "landmark-interval-secs x max-active-landmarks must cover 7 days (604800s)",
        ));
    }

    let restricted_listen = args
        .restricted_listen
        .or(file.restricted_listen)
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8445)));
    let public_listen = if disable_public_listen {
        None
    } else {
        Some(
            args.public_listen
                .or(file.public_listen)
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8443))),
        )
    };
    let admin_listen = args.admin_listen.or(file.admin_listen);
    let shutdown_timeout_secs = args
        .shutdown_timeout_secs
        .or(file.shutdown_timeout_secs)
        .unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT_SECS);
    if shutdown_timeout_secs == 0 {
        return Err(StartupError::Message(
            "shutdown-timeout-secs must be at least 1",
        ));
    }
    let max_mirror_lag = args.max_mirror_lag.or(file.max_mirror_lag);
    let log_prefix = args.log_prefix.clone().or_else(|| file.log_prefix.clone());
    if log_prefix.is_none() && (issues_outside_test || !identity.uses_documentation_pen()) {
        return Err(StartupError::Message(
            "log-prefix is required for non-documentation PEN or non-.test namespaces",
        ));
    }
    let public_origin = args
        .public_trust_origin
        .clone()
        .or_else(|| file.public_trust_origin.clone())
        .unwrap_or_else(|| match public_listen {
            Some(addr) => format!("https://{addr}"),
            None => log_prefix
                .clone()
                .unwrap_or_else(|| identity.default_log_prefix()),
        });

    Ok(ResolvedConfig {
        log_dir,
        sqlite,
        identity,
        issues_outside_test,
        allow_documentation_pen,
        allow_software_signer_in_production,
        allow_missing_hwm_in_production,
        allow_hwm_bootstrap,
        recover_tail_from_mirror,
        ca_signer,
        bundle_signer,
        mirror_spki,
        ra_clients,
        landmark_interval_secs,
        max_active_landmarks,
        log_prefix,
        ca_validity,
        restricted_listen,
        public_listen,
        public_origin,
        trust_export_dir,
        trust_publish_url,
        trust_publish_root,
        admin_listen,
        shutdown_timeout: Duration::from_secs(shutdown_timeout_secs),
        max_mirror_lag,
        restricted_cert,
        restricted_key,
        public_cert,
        public_key,
        client_auth_root,
        mirror_url,
        mirror_root,
        mirror_client_cert,
        mirror_client_key,
        mirror_monitor_url,
        mirror_monitor_root,
        hwm_file,
        hwm_command,
        hwm_dynamodb,
        caa,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_signer_config(
    required: bool,
    cli_backend: Option<&str>,
    file_backend: Option<SignerBackend>,
    cli_path: Option<&PathBuf>,
    file_path: Option<&PathBuf>,
    file_pkcs11: Option<&arkavo_ca::Pkcs11Config>,
    file_envelope: Option<&KmsEnvelopeConfig>,
    file_aws_kms: Option<&AwsKmsConfig>,
    cli_passphrase_file: Option<&PathBuf>,
    cli_kek_file: Option<&PathBuf>,
) -> Result<Option<SignerConfig>, StartupError> {
    if cli_passphrase_file.is_some() && cli_kek_file.is_some() {
        return Err(StartupError::Message(
            "cannot pass both passphrase-file and kek-file for the same signer",
        ));
    }
    let path = cli_path.or(file_path);
    let backend = match cli_backend {
        Some(raw) => Some(SignerBackend::parse(raw).ok_or(StartupError::Message(
            "signer backend must be software, pkcs11, kms-envelope, or aws-kms",
        ))?),
        None => file_backend,
    };
    let effective_backend = SignerBackend::resolve(
        backend,
        file_pkcs11.is_some(),
        file_envelope.is_some() || cli_passphrase_file.is_some() || cli_kek_file.is_some(),
        file_aws_kms.is_some(),
    )
    .map_err(StartupError::Message)?;

    match effective_backend {
        SignerBackend::Software => {
            let Some(key_path) = path else {
                return if required {
                    Err(StartupError::Message(
                        "software signer backend requires key path",
                    ))
                } else {
                    Ok(None)
                };
            };
            Ok(Some(SignerConfig::Software {
                path: key_path.clone(),
            }))
        }
        SignerBackend::Pkcs11 => {
            let cfg = file_pkcs11.cloned().ok_or(StartupError::Message(
                "pkcs11 signer backend requires [ca_cosigner_pkcs11]/[bundle_signer_pkcs11] table in config",
            ))?;
            Ok(Some(SignerConfig::Pkcs11(cfg)))
        }
        SignerBackend::KmsEnvelope => {
            let mut cfg = match file_envelope {
                Some(existing) => existing.clone(),
                None => KmsEnvelopeConfig {
                    envelope_path: path.cloned().ok_or(StartupError::Message(
                        "kms-envelope backend requires envelope_path or key path",
                    ))?,
                    passphrase_file: None,
                    kek_file: None,
                    kms_command: None,
                    kms_args: Vec::new(),
                    kms_base64_output: false,
                },
            };
            if let Some(p) = cli_path {
                cfg.envelope_path = p.clone();
            }
            if let Some(pass) = cli_passphrase_file {
                cfg.passphrase_file = Some(pass.clone());
                cfg.kek_file = None;
                cfg.kms_command = None;
            }
            if let Some(kek) = cli_kek_file {
                cfg.kek_file = Some(kek.clone());
                cfg.passphrase_file = None;
                cfg.kms_command = None;
            }
            Ok(Some(SignerConfig::KmsEnvelope(cfg)))
        }
        SignerBackend::AwsKms => {
            if path.is_some() {
                return Err(StartupError::Message(
                    "aws-kms signer backend conflicts with software key path",
                ));
            }
            let cfg = file_aws_kms.cloned().ok_or(StartupError::Message(
                "aws-kms signer backend requires [ca_cosigner_aws_kms]/[bundle_signer_aws_kms] table in config",
            ))?;
            Ok(Some(SignerConfig::AwsKms(cfg)))
        }
    }
}

fn parse_dcv_methods(raw: Option<&[String]>) -> Result<Vec<ValidationMethod>, StartupError> {
    let Some(list) = raw else {
        return Ok(ValidationMethod::ALL.to_vec());
    };
    if list.is_empty() {
        return Err(StartupError::Message("allow-dcv-method must not be empty"));
    }
    let mut parsed = Vec::with_capacity(list.len());
    for item in list {
        let method = ValidationMethod::parse(item).ok_or(StartupError::Message(
            "allow-dcv-method must be one of http-01, dns-01, tls-alpn-01",
        ))?;
        if !parsed.contains(&method) {
            parsed.push(method);
        }
    }
    Ok(parsed)
}

fn parse_profiles(raw: Option<&[String]>) -> Result<Vec<Profile>, StartupError> {
    let Some(list) = raw else {
        return Ok(vec![Profile::MtcTlsServer]);
    };
    if list.is_empty() {
        return Err(StartupError::Message(
            "RA client profiles must not be empty",
        ));
    }
    let mut parsed = Vec::with_capacity(list.len());
    for item in list {
        let profile = match item.as_str() {
            "mtc-tls-server" => Profile::MtcTlsServer,
            _ => return Err(StartupError::Message("unsupported RA client profile")),
        };
        if !parsed.contains(&profile) {
            parsed.push(profile);
        }
    }
    Ok(parsed)
}

fn resolve_ra_clients(
    cli_spkis: &[PathBuf],
    file_single_spki: Option<&PathBuf>,
    file_clients: Option<&[RaClientFileConfig]>,
    default_suffixes_raw: &[String],
    default_private_namespace: bool,
    default_dcv: &[ValidationMethod],
    caa_enabled: bool,
) -> Result<Vec<ResolvedRaClientSpec>, StartupError> {
    if file_single_spki.is_some() && file_clients.is_some() {
        return Err(StartupError::Message(
            "config cannot specify both ra_client_spki and [[ra_clients]]",
        ));
    }
    if !cli_spkis.is_empty() && file_clients.is_some() {
        return Err(StartupError::Message(
            "cannot pass --ra-client-spki alongside [[ra_clients]] in config",
        ));
    }

    let mut out = Vec::new();

    if !cli_spkis.is_empty() {
        let suffixes = validate_suffixes(default_suffixes_raw, default_private_namespace)?;
        for spki_path in cli_spkis {
            out.push(ResolvedRaClientSpec {
                kid: None,
                spki_path: spki_path.clone(),
                profiles: vec![Profile::MtcTlsServer],
                namespace_suffixes: suffixes.clone(),
                allowed_validation_methods: default_dcv.to_vec(),
                private_namespace: default_private_namespace,
            });
        }
    } else if let Some(clients) = file_clients {
        for client in clients {
            let private_namespace = client.private_namespace;
            let raw_suffixes = client
                .namespace_suffixes
                .as_deref()
                .unwrap_or(default_suffixes_raw);
            let suffixes = validate_suffixes(raw_suffixes, private_namespace)?;
            let methods = match &client.allowed_validation_methods {
                Some(raw) => parse_dcv_methods(Some(raw))?,
                None => default_dcv.to_vec(),
            };
            let profiles = parse_profiles(client.profiles.as_deref())?;
            out.push(ResolvedRaClientSpec {
                kid: client.kid.clone(),
                spki_path: client.spki.clone(),
                profiles,
                namespace_suffixes: suffixes,
                allowed_validation_methods: methods,
                private_namespace,
            });
        }
    } else if let Some(spki_path) = file_single_spki {
        let suffixes = validate_suffixes(default_suffixes_raw, default_private_namespace)?;
        out.push(ResolvedRaClientSpec {
            kid: None,
            spki_path: spki_path.clone(),
            profiles: vec![Profile::MtcTlsServer],
            namespace_suffixes: suffixes,
            allowed_validation_methods: default_dcv.to_vec(),
            private_namespace: default_private_namespace,
        });
    }

    if out.is_empty() {
        return Err(StartupError::Message(
            "at least one ra-client-spki or [[ra_clients]] entry is required",
        ));
    }

    for client in &out {
        let needs_caa = client
            .namespace_suffixes
            .iter()
            .any(|suffix| !namespace_bypasses_caa(suffix, client.private_namespace));
        if needs_caa && !caa_enabled {
            return Err(StartupError::Message(
                "a ra-namespace-suffix outside .test requires caa-issuer-domain",
            ));
        }
    }

    Ok(out)
}

fn validate_suffixes(
    raw_list: &[String],
    allow_private: bool,
) -> Result<Vec<String>, StartupError> {
    if raw_list.is_empty() {
        return Err(StartupError::Message(
            "namespace suffix list must not be empty",
        ));
    }
    let mut out = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let normalized = validate_namespace_suffix_with_private(raw, allow_private)
            .map_err(StartupError::Message)?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<(), StartupError> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .try_init();
    let args = Args::parse();
    let file_cfg = match &args.config {
        Some(path) => CaFileConfig::load(path)?,
        None => CaFileConfig::default(),
    };
    let cfg = resolve_config(&args, &file_cfg)?;
    // `load` judges the file by its own contents; the namespace can also come from
    // the command line.
    if cfg.issues_outside_test
        && let Some(path) = &args.config
        && let Err(err) = check_hardened_file(path, false)
    {
        tracing::error!(path = %path.display(), error = %err.message(), "config_file.rejected");
        return Err(StartupError::Message(
            "outside .test, the CA user must not be able to change the config file or its directory",
        ));
    }
    if cfg.issues_outside_test {
        for (setting, path) in cfg.trust_files() {
            if let Err(err) = check_hardened_file(path, false) {
                tracing::error!(setting, path = %path.display(), error = %err.message(), "trust_file.rejected");
                return Err(StartupError::Message(
                    "outside .test, the CA user must not be able to change the RA client keys, the mirror key, or the root certificates the CA trusts, or any directory above them",
                ));
            }
        }
    }

    let caa = match cfg.caa {
        Some((issuer_domain, servers)) => {
            let resolver = if servers.is_empty() {
                DnsCaaResolver::from_system_resolv_conf()
            } else {
                DnsCaaResolver::new(servers)
            }
            .map_err(|_| StartupError::Message("no DNS resolver for CAA lookups"))?;
            tracing::info!(issuer_domain = %issuer_domain, "caa.enabled");
            Some(CaaConfig {
                issuer_domain,
                resolver: Arc::new(resolver) as Arc<dyn CaaResolver>,
            })
        }
        None => None,
    };

    let mirror_target = match (cfg.mirror_url, cfg.mirror_root) {
        (Some(url), Some(root)) => {
            let pem = std::fs::read_to_string(&root)?;
            let mirror_root_certs = pqtls::certs_from_pem(&pem)?;
            let _ = pqtls::root_store(&mirror_root_certs)?;
            let _ = arkavo_ca::mirror::validate_mirror_url(&url, Some(&pem))?;
            Some((url, pem, mirror_root_certs))
        }
        _ => None,
    };

    let mirror_monitor_config = match (cfg.mirror_monitor_url, cfg.mirror_monitor_root) {
        (Some(url), Some(root)) => {
            let pem = std::fs::read_to_string(&root)?;
            let monitor_root_certs = pqtls::certs_from_pem(&pem)?;
            let _ = pqtls::root_store(&monitor_root_certs)?;
            let monitor_client = MirrorClient::new(&url, Some(&pem))?;
            Some((monitor_client, monitor_root_certs))
        }
        _ => None,
    };

    let trust_publish_config = match (cfg.trust_publish_url, cfg.trust_publish_root) {
        (Some(url), Some(root)) => {
            let pem = std::fs::read_to_string(&root)?;
            let publish_root_certs = pqtls::certs_from_pem(&pem)?;
            let _ = pqtls::root_store(&publish_root_certs)?;
            let publish_client = MirrorClient::new(&url, Some(&pem))?;
            Some((publish_client, publish_root_certs))
        }
        _ => None,
    };

    let hwm_store: Option<Arc<dyn HighWaterMarkStore>> = if let Some(path) = cfg.hwm_file {
        let store = FileHighWaterMarkStore::new(&path)?;
        store.ensure_outside_dir(&cfg.log_dir)?;
        if store.is_same_filesystem(&cfg.log_dir)? {
            if cfg.issues_outside_test {
                return Err(StartupError::Message(
                    "hwm-file must reside on a separate filesystem/volume from log-dir outside .test",
                ));
            }
            tracing::warn!(
                hwm_file = %path.display(),
                log_dir = %cfg.log_dir.display(),
                "hwm-file shares a filesystem with log-dir; place hwm-file on an independent volume in production"
            );
        }
        Some(Arc::new(store) as Arc<dyn HighWaterMarkStore>)
    } else if let Some(cmd_cfg) = cfg.hwm_command {
        let store = CommandHighWaterMarkStore::new(&cmd_cfg)?;
        Some(Arc::new(store) as Arc<dyn HighWaterMarkStore>)
    } else if let Some(dynamo_cfg) = cfg.hwm_dynamodb {
        let store = tokio::task::spawn_blocking(move || DynamoDbHwmStore::new(&dynamo_cfg))
            .await
            .map_err(|_| StartupError::Message("DynamoDB HWM startup task panicked"))??;
        Some(Arc::new(store) as Arc<dyn HighWaterMarkStore>)
    } else {
        None
    };

    let ca_signer_cfg = cfg.ca_signer;
    let bundle_signer_cfg = cfg.bundle_signer;
    let (signer, bundle_signer) = tokio::task::spawn_blocking(move || {
        let signer = open_signer(SignerRole::CaCosigner, &ca_signer_cfg)?;
        let bundle_signer = match &bundle_signer_cfg {
            Some(signer_cfg) => Some(open_signer(SignerRole::LogOperator, signer_cfg)?),
            None => None,
        };
        Ok::<_, arkavo_ca::SignerError>((signer, bundle_signer))
    })
    .await
    .map_err(|_| StartupError::Message("signer startup task panicked"))??;
    let mirror = load_public_key(&cfg.mirror_spki, MlDsaLevel::L44)?;

    if cfg.recover_tail_from_mirror {
        let Some((monitor_client, _)) = &mirror_monitor_config else {
            return Err(StartupError::Message(
                "--recover-tail-from-mirror requires --mirror-monitor-url",
            ));
        };
        let Some(hwm) = hwm_store else {
            return Err(StartupError::Message(
                "--recover-tail-from-mirror requires --hwm-file or [hwm_command]",
            ));
        };
        let issuer = arkavo_ca::mirror::recover_tail_from_mirror(
            &cfg.log_dir,
            signer.as_ref(),
            &cfg.sqlite,
            cfg.identity.clone(),
            hwm,
            monitor_client,
            &mirror,
        )
        .await?;
        issuer.checkpoint_wal()?;
        tracing::info!(
            log_size = issuer.log().size(),
            checkpoint_size = issuer.log().checkpoint_size(),
            "ca.dr.tail_recovered"
        );
        return Ok(());
    }

    let mirror_checkpoint = match &mirror_monitor_config {
        Some((monitor_client, _)) => {
            match monitor_client
                .fetch_checkpoint(&cfg.identity, signer.public_key(), &mirror)
                .await?
            {
                Some(verified) => {
                    tracing::info!(
                        mirror_checkpoint_size = verified.size,
                        "ca.startup.mirror_checkpoint_verified"
                    );
                    Some(MirrorStartupCheck::Verified(verified))
                }
                None => Some(MirrorStartupCheck::NoCheckpointPublished),
            }
        }
        None => None,
    };

    let mut client_registrations = Vec::with_capacity(cfg.ra_clients.len());
    let mut client_spkis: Vec<(String, Vec<u8>)> = Vec::with_capacity(cfg.ra_clients.len());
    for spec in cfg.ra_clients {
        let public_key = load_public_key(&spec.spki_path, MlDsaLevel::L87)?;
        let label = format!(
            "ra-client:{}",
            spec.kid.as_deref().unwrap_or(&public_key.key_id())
        );
        client_spkis.push((label, public_key.spki_der()));
        client_registrations.push(RaClientRegistration {
            kid: spec.kid,
            public_key,
            profiles: Some(spec.profiles),
            namespace_suffixes: Some(spec.namespace_suffixes),
            allowed_validation_methods: Some(spec.allowed_validation_methods),
            private_namespace: spec.private_namespace,
        });
    }

    let restricted_chain = pqtls::load_certs(&cfg.restricted_cert)?;
    let public_chain = match &cfg.public_cert {
        Some(path) => Some(pqtls::load_certs(path)?),
        None => None,
    };
    let client_root_certs = pqtls::load_certs(&cfg.client_auth_root)?;
    let client_roots = pqtls::root_store(&client_root_certs)?;
    let restricted_leaf = certificate_spki(first_cert(&restricted_chain)?)?;
    let _ = MlDsaPublicKey::from_spki_der(&restricted_leaf)?;
    let public_leaf = match &public_chain {
        Some(chain) => {
            let leaf = certificate_spki(first_cert(chain)?)?;
            let _ = MlDsaPublicKey::from_spki_der(&leaf)?;
            Some(leaf)
        }
        None => None,
    };
    let client_root_spkis = chain_spkis(&client_root_certs)?;
    let mirror_root_spkis = match &mirror_target {
        Some((_, _, certs)) => chain_spkis(certs)?,
        None => Vec::new(),
    };
    let mirror_client_loaded = match (&cfg.mirror_client_cert, &cfg.mirror_client_key) {
        (Some(cert_path), Some(key_path)) => {
            let chain = pqtls::load_certs(cert_path)?;
            let leaf_cert = first_cert(&chain)?;
            validate_client_auth_leaf_cert(leaf_cert)?;
            let leaf_spki = certificate_spki(leaf_cert)?;
            let _ = MlDsaPublicKey::from_spki_der(&leaf_spki)?;
            verify_chain_not_signed_by_roots(
                &chain,
                &client_root_certs,
                "mirror-client-cert must be issued by a dedicated mirror client-auth root, not client-auth-root",
            )?;
            if let Some((_, _, mirror_root_certs)) = &mirror_target {
                verify_chain_not_signed_by_roots(
                    &chain,
                    mirror_root_certs,
                    "mirror-client-cert must be issued by a dedicated mirror client-auth root, not mirror-root",
                )?;
            }
            let extra_spkis = chain_spkis(&chain[1..])?;
            let key = pqtls::load_private_key(key_path)?;
            let PrivateKeyDer::Pkcs8(ref pkcs8) = key else {
                return Err(StartupError::Message(
                    "mirror-client-key must be a PKCS#8 ML-DSA private key",
                ));
            };
            let parsed_key = MlDsaKey::from_pkcs8_der_any(pkcs8.secret_pkcs8_der())?;
            if parsed_key.public_key().spki_der() != leaf_spki {
                return Err(StartupError::Message(
                    "mirror-client-key does not match mirror-client-cert",
                ));
            }
            Some((chain, key, leaf_spki, extra_spkis))
        }
        _ => None,
    };
    let cosigner_spki = signer.public_key().spki_der();
    let mirror_spki = mirror.spki_der();
    let bundle_signer_spki = bundle_signer.as_ref().map(|s| s.public_key().spki_der());
    let mut distinct: Vec<(&str, &[u8])> = vec![
        ("ca-cosigner", cosigner_spki.as_slice()),
        ("mirror", mirror_spki.as_slice()),
        ("restricted-leaf", restricted_leaf.as_slice()),
    ];
    if let Some(leaf) = &public_leaf {
        distinct.push(("public-leaf", leaf.as_slice()));
    }
    for (label, spki) in &client_spkis {
        distinct.push((label.as_str(), spki.as_slice()));
    }
    if let Some(spki) = &bundle_signer_spki {
        distinct.push(("bundle-signer", spki.as_slice()));
    }
    for spki in &client_root_spkis {
        distinct.push(("client-auth-root", spki.as_slice()));
    }
    for spki in &mirror_root_spkis {
        distinct.push(("mirror-root", spki.as_slice()));
    }
    if let Some((_, _, leaf_spki, extra_spkis)) = &mirror_client_loaded {
        distinct.push(("mirror-client-leaf", leaf_spki.as_slice()));
        for spki in extra_spkis {
            distinct.push(("mirror-client-chain", spki.as_slice()));
        }
    }
    require_distinct_spkis(distinct)?;

    let mut blocked_spkis = vec![restricted_leaf];
    if let Some(leaf) = public_leaf {
        blocked_spkis.push(leaf);
    }
    blocked_spkis.extend(client_root_spkis);
    blocked_spkis.extend(mirror_root_spkis);
    let mirror_client_auth = match mirror_client_loaded {
        Some((chain, key, leaf_spki, extra_spkis)) => {
            blocked_spkis.push(leaf_spki);
            blocked_spkis.extend(extra_spkis);
            Some((chain, key))
        }
        None => None,
    };
    let mirror_client = match mirror_target {
        Some((url, root_pem, _)) => Some(MirrorClient::with_client_auth(
            &url,
            Some(&root_pem),
            mirror_client_auth,
        )?),
        None => None,
    };
    if let Some(ref client) = mirror_client
        && !client.is_loopback()
        && !client.has_client_auth()
    {
        tracing::warn!(
            mirror_url = %client.base_url(),
            "mirror submission targets a non-loopback host without --mirror-client-cert/--mirror-client-key mTLS"
        );
    }
    let restricted_key = pqtls::load_private_key(&cfg.restricted_key)?;
    let restricted_tls =
        pqtls::server_config(restricted_chain, restricted_key, Some(client_roots))?;
    let public_tls = match (public_chain, &cfg.public_key) {
        (Some(chain), Some(key_path)) => {
            let public_key = pqtls::load_private_key(key_path)?;
            Some(Arc::new(pqtls::server_config(chain, public_key, None)?))
        }
        _ => None,
    };

    if cfg.issues_outside_test && hwm_store.is_none() {
        tracing::warn!(
            "UNSAFE: --allow-missing-hwm-in-production is set and no external high-water mark is configured; a log directory restored from an older copy will not be detected at startup"
        );
    }
    if cfg.allow_hwm_bootstrap {
        tracing::warn!(
            "--allow-hwm-bootstrap is enabled; use ONLY for one-time migration onto a brand-new external HWM store and remove it before steady-state operation"
        );
    }

    let state = CaHttp::open(CaHttpConfig {
        log_dir: cfg.log_dir,
        database: cfg.sqlite,
        identity: cfg.identity.clone(),
        allow_documentation_pen: cfg.allow_documentation_pen,
        allow_software_signer_in_production: cfg.allow_software_signer_in_production,
        allow_missing_hwm_in_production: cfg.allow_missing_hwm_in_production,
        signer,
        mirror,
        clients: client_registrations,
        public_origin: cfg.public_origin,
        bundle_signer,
        log_prefix_url: cfg.log_prefix,
        ca_validity: cfg.ca_validity,
        blocked_spkis,
        max_active_landmarks: Some(cfg.max_active_landmarks),
        caa,
        max_mirror_lag: cfg.max_mirror_lag,
        hwm_store,
        allow_hwm_bootstrap: cfg.allow_hwm_bootstrap,
        mirror_checkpoint,
    })?;

    // No bundle once the CA anchor has expired. Keep serving stored
    // issuances, but export and publish nothing.
    let initial_version = match state.trust_artifact_version().await {
        Ok(version) => Some(version),
        Err(err) => {
            tracing::warn!(error = %err, "trust.bundle.unavailable");
            None
        }
    };
    let initial_trust_exported = match (&cfg.trust_export_dir, initial_version) {
        (Some(export_dir), Some(version)) => {
            let _ = state.export_trust_artifacts(export_dir)?;
            tracing::info!(dir = %export_dir.display(), "trust.artifacts.exported");
            Some(version)
        }
        _ => None,
    };
    let (trust_publish_client, initial_trust_pushed) = match (trust_publish_config, initial_version)
    {
        (Some((client, _)), Some(version)) => {
            match state.publish_trust_artifacts_with_client(&client).await {
                Ok(()) => {
                    tracing::info!(url = %client.base_url(), "trust.artifacts.published");
                    (Some(client), Some(version))
                }
                Err(err) => {
                    tracing::warn!(
                        url = %client.base_url(),
                        error = %err,
                        "initial trust artifact publish failed; will retry in background"
                    );
                    (Some(client), None)
                }
            }
        }
        (Some((client, _)), None) => (Some(client), None),
        (None, _) => (None, None),
    };

    tracing::info!(
        ca_id = %cfg.identity.ca_id_dotted(),
        mirror_id = %cfg.identity.mirror_id_dotted(),
        log_number = cfg.identity.log_number(),
        log_origin = %cfg.identity.log_origin(),
        restricted_listen = %cfg.restricted_listen,
        public_listen = ?cfg.public_listen,
        admin_listen = ?cfg.admin_listen,
        mirror_mtls = mirror_client.as_ref().is_some_and(MirrorClient::has_client_auth),
        "ca.started"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let drain_timeout = cfg.shutdown_timeout;
    let restricted_tls = Arc::new(restricted_tls);
    let landmark_interval =
        (cfg.landmark_interval_secs > 0).then(|| Duration::from_secs(cfg.landmark_interval_secs));
    let (mirror_thread, mirror_done_rx) = match mirror_client {
        Some(mirror_client) => {
            let publisher = state.clone();
            let mut mirror_shutdown = shutdown_rx.clone();
            let (mirror_done_tx, mirror_done_rx) = tokio::sync::oneshot::channel::<()>();
            let handle = std::thread::spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(err) => {
                        tracing::warn!("mirror runtime: {err}");
                        let _ = mirror_done_tx.send(());
                        return;
                    }
                };
                runtime.block_on(async move {
                    let mut last_landmark_check = tokio::time::Instant::now();
                    let mut last_published_landmark: Option<u64> = None;
                    loop {
                        if *mirror_shutdown.borrow() {
                            break;
                        }
                        tokio::select! {
                            biased;
                            () = wait_shutdown(&mut mirror_shutdown) => break,
                            res = publisher.publish_with_client(&mirror_client) => {
                                if let Err(err) = res {
                                    tracing::warn!("mirror publish failed: {err}");
                                }
                            }
                        }
                        if *mirror_shutdown.borrow() {
                            break;
                        }
                        if let Some(interval) = landmark_interval {
                            let due = if last_landmark_check.elapsed() >= LANDMARK_CHECK_EVERY {
                                last_landmark_check = tokio::time::Instant::now();
                                let now_secs = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map_or(0, |d| d.as_secs());
                                match publisher.latest_landmark_allocated_at().await {
                                    Some(at) => now_secs >= at.saturating_add(interval.as_secs()),
                                    None => true,
                                }
                            } else {
                                false
                            };
                            if due {
                                tokio::select! {
                                    biased;
                                    () = wait_shutdown(&mut mirror_shutdown) => break,
                                    res = publisher.allocate_landmark_now() => match res {
                                        Ok(Some(allocated)) => {
                                            tracing::info!(
                                                landmark = allocated.number,
                                                tree_size = allocated.tree_size,
                                                expiry = allocated.expiry,
                                                "landmark.allocated"
                                            );
                                        }
                                        Ok(None) => {}
                                        Err(err) => {
                                            tracing::warn!("landmark allocation failed: {err}");
                                        }
                                    }
                                }
                            }
                            if publisher.has_log_operator() {
                                let latest = publisher.latest_landmark_number().await;
                                if last_published_landmark != Some(latest) {
                                    tokio::select! {
                                        biased;
                                        () = wait_shutdown(&mut mirror_shutdown) => break,
                                        res = publisher.publish_landmarks_with_client(&mirror_client) => match res {
                                            Ok(published) => {
                                                last_published_landmark = Some(published);
                                                tracing::info!(
                                                    latest_landmark = published,
                                                    "landmarks.published"
                                                );
                                            }
                                            Err(err) => {
                                                tracing::warn!("mirror landmark publish failed: {err}");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        tokio::select! {
                            biased;
                            () = wait_shutdown(&mut mirror_shutdown) => break,
                            () = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }
                    }
                    tracing::info!("mirror.stopped");
                });
                let _ = mirror_done_tx.send(());
            });
            (Some(handle), Some(mirror_done_rx))
        }
        None => (None, None),
    };

    // Renewal must also reach export-only deployments, idle logs and deployments
    // without a mirror. Track each destination independently so failures retry.
    let trust_handle = if cfg.trust_export_dir.is_some() || trust_publish_client.is_some() {
        let publisher = state.clone();
        let mut shutdown = shutdown_rx.clone();
        let mut exported = initial_trust_exported;
        let mut pushed = initial_trust_pushed;
        let mut bundle_failing = initial_version.is_none();
        Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = wait_shutdown(&mut shutdown) => break,
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                let version = match publisher.trust_artifact_version().await {
                    Ok(version) => {
                        bundle_failing = false;
                        version
                    }
                    Err(err) => {
                        // Warn on the transition, not every five seconds.
                        if !bundle_failing {
                            tracing::warn!("trust bundle refresh failed: {err}");
                            bundle_failing = true;
                        }
                        continue;
                    }
                };
                if let Some(dir) = &cfg.trust_export_dir
                    && exported != Some(version)
                {
                    let dir = dir.clone();
                    let state = publisher.clone();
                    match tokio::task::spawn_blocking(move || state.export_trust_artifacts(&dir))
                        .await
                    {
                        Ok(Ok(_)) => exported = Some(version),
                        Ok(Err(err)) => tracing::warn!("trust artifact export failed: {err}"),
                        Err(err) => tracing::warn!("trust export task failed: {err}"),
                    }
                }
                if let Some(client) = &trust_publish_client
                    && pushed != Some(version)
                {
                    match publisher.publish_trust_artifacts_with_client(client).await {
                        Ok(()) => {
                            pushed = Some(version);
                            tracing::info!(sequence = version.0, latest_landmark = version.1,
                                url = %client.base_url(), "trust.artifacts.published");
                        }
                        Err(err) => tracing::warn!("trust artifact publish failed: {err}"),
                    }
                }
            }
        }))
    } else {
        None
    };

    // Isolate the unauthenticated public listener onto its own bounded Tokio
    // runtime when enabled. Operators running with `--disable-public-listen`
    // avoid binding any unauthenticated listener inside CA Core entirely.
    let (public_thread, mut public_rx) = match (cfg.public_listen, public_tls) {
        (Some(public_listen), Some(public_tls)) => {
            if !public_listen.ip().is_loopback() {
                tracing::warn!(
                    public_listen = %public_listen,
                    "public listener is bound to a non-loopback address inside CA Core; prefer --disable-public-listen with --trust-export-dir or --trust-publish-url for zero internet ingress"
                );
            }
            let (public_tx, public_rx) = tokio::sync::oneshot::channel::<std::io::Result<()>>();
            let public_state = state.clone();
            let mut public_shutdown = shutdown_rx.clone();
            let handle = std::thread::spawn(move || {
                let result = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .and_then(|runtime| {
                        runtime.block_on(async move {
                            let listener = tokio::net::TcpListener::bind(public_listen).await?;
                            serve_tls_with_limits(
                                listener,
                                public_tls,
                                public_router(public_state),
                                ConnectionLimits::PUBLIC,
                                drain_timeout,
                                wait_shutdown(&mut public_shutdown),
                            )
                            .await
                        })
                    });
                let _ = public_tx.send(result);
            });
            (Some(handle), Some(public_rx))
        }
        _ => (None, None),
    };

    let mut admin_handle = match cfg.admin_listen {
        Some(addr) => {
            if !addr.ip().is_loopback() {
                tracing::warn!(
                    admin_listen = %addr,
                    "admin listener is bound to a non-loopback address; /healthz, /readyz, and /metrics are unauthenticated plain HTTP"
                );
            }
            let admin_state = state.clone();
            let mut admin_shutdown = shutdown_rx.clone();
            let listener = tokio::net::TcpListener::bind(addr).await?;
            Some(tokio::spawn(async move {
                serve_http_until(
                    listener,
                    admin_router(admin_state),
                    MAX_ADMIN_CONNECTIONS,
                    drain_timeout,
                    wait_shutdown(&mut admin_shutdown),
                )
                .await
            }))
        }
        None => None,
    };

    let restricted_listener = tokio::net::TcpListener::bind(cfg.restricted_listen).await?;
    let restricted_state = state.clone();
    let mut restricted_shutdown = shutdown_rx.clone();
    let mut restricted = tokio::spawn(async move {
        serve_tls_until_with_drain(
            restricted_listener,
            restricted_tls,
            restricted_router(restricted_state),
            MAX_RESTRICTED_CONNECTIONS,
            drain_timeout,
            wait_shutdown(&mut restricted_shutdown),
        )
        .await
    });

    let mut fatal_error: Option<StartupError> = None;
    let mut restricted_done = false;
    let mut public_done = public_rx.is_none();
    let mut admin_done = admin_handle.is_none();

    tokio::select! {
        () = shutdown_signal() => {
            tracing::info!("ca.shutdown.signal");
        }
        result = &mut restricted => {
            restricted_done = true;
            match result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => fatal_error = Some(err.into()),
                Err(err) => fatal_error = Some(err.into()),
            }
        }
        result = async {
            match public_rx.as_mut() {
                Some(rx) => rx.await,
                None => std::future::pending().await,
            }
        } => {
            public_done = true;
            match result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => fatal_error = Some(err.into()),
                Err(_) => fatal_error = Some(StartupError::Message("public listener stopped")),
            }
        }
        result = async {
            match admin_handle.as_mut() {
                Some(handle) => handle.await,
                None => std::future::pending().await,
            }
        } => {
            admin_done = true;
            match result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => fatal_error = Some(err.into()),
                Err(err) => fatal_error = Some(err.into()),
            }
        }
    }

    // Signal all listeners and the mirror publisher to stop accepting new work and drain
    // concurrently against a single bounded deadline.
    let _ = shutdown_tx.send(true);
    if let Some(handle) = trust_handle {
        handle.abort();
    }
    let drain_deadline = tokio::time::Instant::now() + drain_timeout + Duration::from_millis(500);

    let restricted_drain = async {
        if !restricted_done
            && tokio::time::timeout_at(drain_deadline, &mut restricted)
                .await
                .is_err()
        {
            restricted.abort();
            tracing::warn!("restricted listener drain timed out");
        }
    };
    let admin_drain = async {
        if !admin_done
            && let Some(mut handle) = admin_handle
            && tokio::time::timeout_at(drain_deadline, &mut handle)
                .await
                .is_err()
        {
            handle.abort();
            tracing::warn!("admin listener drain timed out");
        }
    };
    let public_drain = async {
        if public_done {
            true
        } else if let Some(mut rx) = public_rx {
            tokio::time::timeout_at(drain_deadline, &mut rx)
                .await
                .is_ok()
        } else {
            true
        }
    };
    let mirror_drain = async {
        match mirror_done_rx {
            Some(rx) => tokio::time::timeout_at(drain_deadline, rx).await.is_ok(),
            None => true,
        }
    };

    let ((), (), public_stopped, mirror_stopped) =
        tokio::join!(restricted_drain, admin_drain, public_drain, mirror_drain);

    if public_stopped {
        if let Some(handle) = public_thread {
            let _ = handle.join();
        }
    } else {
        tracing::warn!("public listener drain timed out");
    }
    if mirror_stopped {
        if let Some(handle) = mirror_thread {
            let _ = handle.join();
        }
    } else {
        tracing::error!("mirror publisher drain timed out");
        if fatal_error.is_none() {
            fatal_error = Some(StartupError::Message(
                "graceful shutdown timed out waiting for mirror publisher",
            ));
        }
    }

    if mirror_stopped {
        match tokio::time::timeout(drain_timeout, state.shutdown()).await {
            Ok(Ok(())) => {
                tracing::info!("ca.shutdown.complete");
            }
            Ok(Err(err)) => {
                tracing::error!(error = %err, "ca.shutdown.wal_checkpoint_failed");
                if fatal_error.is_none() {
                    fatal_error = Some(err.into());
                }
            }
            Err(_) => {
                tracing::error!("ca.shutdown.wal_checkpoint_timed_out");
                if fatal_error.is_none() {
                    fatal_error = Some(StartupError::Message(
                        "graceful shutdown timed out waiting for SQLite WAL checkpoint",
                    ));
                }
            }
        }
    }

    match fatal_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

async fn wait_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|&stopped| stopped).await;
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        let mut sigint = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(_) => {
                let _ = sigterm.recv().await;
                return;
            }
        };
        tokio::select! {
            _ = sigterm.recv() => {}
            _ = sigint.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn load_public_key(
    path: &std::path::Path,
    level: MlDsaLevel,
) -> Result<MlDsaPublicKey, StartupError> {
    let text = std::fs::read_to_string(path)?;
    let der = pem_decode(&text, "PUBLIC KEY")?;
    let key = MlDsaPublicKey::from_spki_der(&der)?;
    if key.level() != level {
        return Err(StartupError::Message("public key parameter set"));
    }
    Ok(key)
}

fn first_cert<'a>(
    chain: &'a [CertificateDer<'static>],
) -> Result<&'a CertificateDer<'static>, StartupError> {
    chain
        .first()
        .ok_or(StartupError::Message("certificate chain"))
}

fn certificate_spki(cert: &CertificateDer<'_>) -> Result<Vec<u8>, StartupError> {
    let parsed = x509_cert::Certificate::from_der(cert.as_ref())?;
    Ok(parsed
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?)
}

fn chain_spkis(chain: &[CertificateDer<'static>]) -> Result<Vec<Vec<u8>>, StartupError> {
    chain.iter().map(certificate_spki).collect()
}

fn validate_client_auth_leaf_cert(cert: &CertificateDer<'_>) -> Result<(), StartupError> {
    let parsed = x509_cert::Certificate::from_der(cert.as_ref())?;
    let bc_oid = der::asn1::ObjectIdentifier::new_unwrap("2.5.29.19");
    let eku_oid = der::asn1::ObjectIdentifier::new_unwrap("2.5.29.37");
    let client_auth_oid = der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");
    for ext in parsed.tbs_certificate().extensions().into_iter().flatten() {
        if ext.extn_id == bc_oid {
            let bc = x509_cert::ext::pkix::BasicConstraints::from_der(ext.extn_value.as_bytes())?;
            if bc.ca {
                return Err(StartupError::Message(
                    "mirror-client-cert leaf must not be a CA certificate",
                ));
            }
        }
        if ext.extn_id == eku_oid {
            let eku = x509_cert::ext::pkix::ExtendedKeyUsage::from_der(ext.extn_value.as_bytes())?;
            if !eku.0.contains(&client_auth_oid) {
                return Err(StartupError::Message(
                    "mirror-client-cert ExtendedKeyUsage must include clientAuth",
                ));
            }
        }
    }
    Ok(())
}

fn verify_chain_not_signed_by_roots(
    chain: &[CertificateDer<'_>],
    roots: &[CertificateDer<'_>],
    err_msg: &'static str,
) -> Result<(), StartupError> {
    let mut root_keys = Vec::with_capacity(roots.len());
    for root in roots {
        let spki = certificate_spki(root)?;
        if let Ok(pub_key) = MlDsaPublicKey::from_spki_der(&spki) {
            root_keys.push(pub_key);
        }
    }
    for cert in chain {
        let parsed = x509_cert::Certificate::from_der(cert.as_ref())?;
        let tbs = parsed.tbs_certificate().to_der()?;
        let sig = parsed.signature().raw_bytes();
        for root_key in &root_keys {
            if root_key.verify(&tbs, sig).is_ok() {
                return Err(StartupError::Message(err_msg));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{Args, CaFileConfig, resolve_config};
    use clap::Parser;

    fn parse(extra: &[&str]) -> Args {
        let mut argv = vec![
            "arkavo-ca",
            "--log-dir",
            "l",
            "--sqlite",
            "s",
            "--ca-cosigner",
            "c",
            "--mirror-spki",
            "m",
            "--ra-client-spki",
            "r",
            "--restricted-cert",
            "rc",
            "--restricted-key",
            "rk",
            "--public-cert",
            "pc",
            "--public-key",
            "pk",
            "--client-auth-root",
            "car",
        ];
        argv.extend_from_slice(extra);
        Args::try_parse_from(argv).expect("args")
    }

    #[test]
    fn default_policy_flags_are_test_only() {
        let cfg = resolve_config(&parse(&[]), &CaFileConfig::default()).expect("config");
        assert_eq!(cfg.ra_clients.len(), 1);
        assert_eq!(cfg.ra_clients[0].namespace_suffixes, vec![".test"]);
        assert!(!cfg.ra_clients[0].private_namespace);
        assert!(cfg.caa.is_none());
        assert_eq!(cfg.identity.ca_id_dotted(), "32473.1001");
        assert_eq!(cfg.identity.mirror_id_dotted(), "32473.1002");
        assert_eq!(cfg.identity.log_number(), 1);
    }

    #[test]
    fn real_domain_suffix_requires_caa_issuer_and_non_doc_pen_or_opt_in() {
        // Missing CAA issuer fails.
        assert!(
            resolve_config(
                &parse(&[
                    "--ca-trust-anchor-id",
                    "54321.1001",
                    "--mirror-trust-anchor-id",
                    "54321.1002",
                    "--ra-namespace-suffix",
                    ".arkavo.net",
                ]),
                &CaFileConfig::default()
            )
            .is_err()
        );
        // Documentation PEN 32473 outside .test without --allow-documentation-pen fails.
        assert!(
            resolve_config(
                &parse(&[
                    "--ra-namespace-suffix",
                    ".arkavo.net",
                    "--caa-issuer-domain",
                    "ca.arkavo.net",
                ]),
                &CaFileConfig::default()
            )
            .is_err()
        );
        // With non-32473 PEN and CAA issuer, missing --log-prefix fails closed.
        assert!(
            resolve_config(
                &parse(&[
                    "--ca-trust-anchor-id",
                    "54321.1001",
                    "--mirror-trust-anchor-id",
                    "54321.1002",
                    "--ra-namespace-suffix",
                    "arkavo.net",
                    "--caa-issuer-domain",
                    "ca.arkavo.net",
                ]),
                &CaFileConfig::default(),
            )
            .is_err()
        );
        // Software signer outside .test without --allow-software-signer-in-production fails closed (#25).
        assert!(
            resolve_config(
                &parse(&[
                    "--ca-trust-anchor-id",
                    "54321.1001",
                    "--mirror-trust-anchor-id",
                    "54321.1002",
                    "--log-number",
                    "2",
                    "--log-prefix",
                    "https://ca.arkavo.net/mtc/ca/54321.1001",
                    "--ra-namespace-suffix",
                    "arkavo.net",
                    "--caa-issuer-domain",
                    "ca.arkavo.net",
                ]),
                &CaFileConfig::default(),
            )
            .is_err()
        );
        // Outside .test, a missing external high-water mark fails closed.
        let outside_test = [
            "--ca-trust-anchor-id",
            "54321.1001",
            "--mirror-trust-anchor-id",
            "54321.1002",
            "--log-prefix",
            "https://ca.arkavo.net/mtc/ca/54321.1001",
            "--allow-software-signer-in-production",
            "--ra-namespace-suffix",
            "arkavo.net",
            "--caa-issuer-domain",
            "ca.arkavo.net",
        ];
        let error = resolve_config(&parse(&outside_test), &CaFileConfig::default())
            .err()
            .expect("a missing high-water mark must be refused");
        assert!(error.to_string().contains("high-water mark"), "{error}");
        let error = resolve_config(
            &parse(
                &[
                    &outside_test[..],
                    &["--allow-missing-hwm-in-production=false"],
                ]
                .concat(),
            ),
            &CaFileConfig::from_toml_str("allow_missing_hwm_in_production = true").expect("toml"),
        )
        .err()
        .expect("the command line overrides the file");
        assert!(error.to_string().contains("high-water mark"), "{error}");
        // With non-32473 PEN, explicit --log-prefix, CAA issuer, and software-signer opt-in, succeeds.
        let cfg = resolve_config(
            &parse(&[
                "--ca-trust-anchor-id",
                "54321.1001",
                "--mirror-trust-anchor-id",
                "54321.1002",
                "--log-number",
                "2",
                "--log-prefix",
                "https://ca.arkavo.net/mtc/ca/54321.1001",
                "--allow-software-signer-in-production",
                "--allow-missing-hwm-in-production",
                "--ra-namespace-suffix",
                "arkavo.net",
                "--caa-issuer-domain",
                "ca.arkavo.net",
                "--caa-dns-server",
                "127.0.0.1",
                "--caa-dns-server",
                "[::1]:5353",
            ]),
            &CaFileConfig::default(),
        )
        .expect("config");
        assert_eq!(cfg.identity.ca_id_dotted(), "54321.1001");
        assert_eq!(cfg.identity.log_number(), 2);
        assert_eq!(cfg.ra_clients[0].namespace_suffixes, vec![".arkavo.net"]);
        let (issuer, servers) = cfg.caa.expect("caa");
        assert_eq!(issuer, "ca.arkavo.net");
        assert_eq!(
            servers.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["127.0.0.1:53", "[::1]:5353"]
        );
        // With explicit --allow-documentation-pen, --allow-software-signer-in-production, and --log-prefix, 32473 outside .test succeeds.
        assert!(
            resolve_config(
                &parse(&[
                    "--allow-documentation-pen",
                    "--allow-software-signer-in-production",
                    "--allow-missing-hwm-in-production",
                    "--log-prefix",
                    "https://ca.arkavo.net/mtc/ca/32473.1001",
                    "--ra-namespace-suffix",
                    ".arkavo.net",
                    "--caa-issuer-domain",
                    "ca.arkavo.net",
                ]),
                &CaFileConfig::default()
            )
            .is_ok()
        );
        // `.test` suffixes need no CAA issuer or non-32473 PEN.
        let cfg = resolve_config(
            &parse(&["--ra-namespace-suffix", ".lab.test"]),
            &CaFileConfig::default(),
        )
        .expect("flags");
        assert_eq!(cfg.ra_clients[0].namespace_suffixes, vec![".lab.test"]);
    }

    #[test]
    fn private_enterprise_namespace_requires_opt_in_and_keeps_public_caa() {
        // Without --allow-private-namespace, .corp.internal is rejected.
        assert!(
            resolve_config(
                &parse(&[
                    "--ca-trust-anchor-id",
                    "54321.1001",
                    "--mirror-trust-anchor-id",
                    "54321.1002",
                    "--ra-namespace-suffix",
                    ".corp.internal",
                ]),
                &CaFileConfig::default()
            )
            .is_err()
        );
        // With --allow-private-namespace, --allow-software-signer-in-production, and --log-prefix, .corp.internal succeeds without CAA.
        let cfg = resolve_config(
            &parse(&[
                "--ca-trust-anchor-id",
                "54321.1001",
                "--mirror-trust-anchor-id",
                "54321.1002",
                "--log-prefix",
                "https://ca.corp.internal/mtc/ca/54321.1001",
                "--allow-private-namespace",
                "--allow-software-signer-in-production",
                "--allow-missing-hwm-in-production",
                "--ra-namespace-suffix",
                ".corp.internal",
            ]),
            &CaFileConfig::default(),
        )
        .expect("private namespace");
        assert!(cfg.ra_clients[0].private_namespace);
        assert_eq!(cfg.ra_clients[0].namespace_suffixes, vec![".corp.internal"]);
        assert!(cfg.caa.is_none());

        // Adding a public suffix alongside .corp.internal STILL requires CAA!
        assert!(
            resolve_config(
                &parse(&[
                    "--ca-trust-anchor-id",
                    "54321.1001",
                    "--mirror-trust-anchor-id",
                    "54321.1002",
                    "--allow-private-namespace",
                    "--ra-namespace-suffix",
                    ".corp.internal",
                    "--ra-namespace-suffix",
                    ".arkavo.net",
                ]),
                &CaFileConfig::default()
            )
            .is_err()
        );
    }

    #[test]
    fn toml_config_merges_with_cli_overrides() {
        let toml_cfg = CaFileConfig::from_toml_str(
            r#"
log_dir = "/var/lib/ca/log"
sqlite = "/var/lib/ca/db.sqlite"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
log_number = 1
log_prefix = "https://ca.example.net/mtc/ca/54321.1001"
ca_cosigner = "/etc/ca/cosigner.pem"
mirror_spki = "/etc/ca/mirror.spki.pem"
restricted_cert = "/etc/ca/restricted.pem"
restricted_key = "/etc/ca/restricted.key"
public_cert = "/etc/ca/public.pem"
public_key = "/etc/ca/public.key"
client_auth_root = "/etc/ca/client-root.pem"
admin_listen = "127.0.0.1:9100"
shutdown_timeout_secs = 10

[[ra_clients]]
kid = "ra-1"
spki = "/etc/ca/ra1.spki.pem"
namespace_suffixes = [".test"]
"#,
        )
        .expect("toml");
        let args = Args::try_parse_from([
            "arkavo-ca",
            "--log-number",
            "4",
            "--shutdown-timeout-secs",
            "25",
        ])
        .expect("cli");
        let resolved = resolve_config(&args, &toml_cfg).expect("resolved");
        assert_eq!(resolved.identity.ca_id_dotted(), "54321.1001");
        assert_eq!(resolved.identity.log_number(), 4);
        assert_eq!(resolved.shutdown_timeout.as_secs(), 25);
        assert_eq!(
            resolved.admin_listen.map(|a| a.to_string()).as_deref(),
            Some("127.0.0.1:9100")
        );
        assert_eq!(resolved.ra_clients.len(), 1);
        assert_eq!(resolved.ra_clients[0].kid.as_deref(), Some("ra-1"));
    }

    #[test]
    fn cli_boolean_false_overrides_toml_true_and_conflicts_fail_closed() {
        let base_toml = r#"
log_dir = "/var/lib/ca/log"
sqlite = "/var/lib/ca/db.sqlite"
ca_cosigner = "/etc/ca/cosigner.pem"
mirror_spki = "/etc/ca/mirror.spki.pem"
restricted_cert = "/etc/ca/restricted.pem"
restricted_key = "/etc/ca/restricted.key"
public_cert = "/etc/ca/public.pem"
public_key = "/etc/ca/public.key"
client_auth_root = "/etc/ca/client-root.pem"
log_prefix = "https://ca.arkavo.net/mtc/ca/32473.1001"
allow_documentation_pen = true
allow_software_signer_in_production = true
allow_missing_hwm_in_production = true
caa_issuer_domain = "ca.arkavo.net"

[[ra_clients]]
kid = "ra-1"
spki = "/etc/ca/ra1.spki.pem"
namespace_suffixes = [".arkavo.net"]
"#;
        let toml_cfg = CaFileConfig::from_toml_str(base_toml).expect("toml");
        // Succeeds with TOML allow_documentation_pen = true.
        let ok_args = Args::try_parse_from(["arkavo-ca"]).expect("args");
        assert!(resolve_config(&ok_args, &toml_cfg).is_ok());

        // CLI --allow-documentation-pen=false overrides TOML true and fails closed!
        let override_args =
            Args::try_parse_from(["arkavo-ca", "--allow-documentation-pen=false"]).expect("args");
        assert!(resolve_config(&override_args, &toml_cfg).is_err());

        // CLI --ra-client-spki alongside TOML [[ra_clients]] fails closed instead of silently dropping.
        let cli_ra_conflict =
            Args::try_parse_from(["arkavo-ca", "--ra-client-spki", "/tmp/other.spki.pem"])
                .expect("args");
        assert!(resolve_config(&cli_ra_conflict, &toml_cfg).is_err());

        // TOML setting both ra_client_spki and [[ra_clients]] fails closed.
        let both_ra = format!("ra_client_spki = \"/tmp/single.spki.pem\"\n{base_toml}");
        let both_cfg = CaFileConfig::from_toml_str(&both_ra).expect("toml");
        assert!(resolve_config(&ok_args, &both_cfg).is_err());

        // CLI --ca-cosigner overrides [ca_cosigner_envelope].envelope_path.
        let env_toml = r#"
log_dir = "/var/lib/ca/log"
sqlite = "/var/lib/ca/db.sqlite"
mirror_spki = "/etc/ca/mirror.spki.pem"
ra_client_spki = "/etc/ca/ra1.spki.pem"
restricted_cert = "/etc/ca/restricted.pem"
restricted_key = "/etc/ca/restricted.key"
public_cert = "/etc/ca/public.pem"
public_key = "/etc/ca/public.key"
client_auth_root = "/etc/ca/client-root.pem"
ca_cosigner_backend = "kms-envelope"

[ca_cosigner_envelope]
envelope_path = "/etc/ca/original.sealed.json"
passphrase_file = "/run/secrets/pass"
"#;
        let env_cfg = CaFileConfig::from_toml_str(env_toml).expect("env toml");
        let override_env_args =
            Args::try_parse_from(["arkavo-ca", "--ca-cosigner", "/etc/ca/override.sealed.json"])
                .expect("args");
        let resolved_env = resolve_config(&override_env_args, &env_cfg).expect("resolved");
        assert!(matches!(
            resolved_env.ca_signer,
            super::SignerConfig::KmsEnvelope(ref c)
                if c.envelope_path == std::path::Path::new("/etc/ca/override.sealed.json")
        ));

        // Software backend with [ca_cosigner_envelope] fails closed.
        let sw_conflict_args =
            Args::try_parse_from(["arkavo-ca", "--ca-cosigner-backend", "software"]).expect("args");
        assert!(resolve_config(&sw_conflict_args, &env_cfg).is_err());
    }

    #[test]
    fn bad_policy_flags_are_refused() {
        for bad in [
            &["--ra-namespace-suffix", ""][..],
            &[
                "--ca-trust-anchor-id",
                "54321.1001",
                "--mirror-trust-anchor-id",
                "54321.1002",
                "--ra-namespace-suffix",
                ".net",
                "--caa-issuer-domain",
                "ca.arkavo.net",
            ],
            &[
                "--ca-trust-anchor-id",
                "54321.1001",
                "--mirror-trust-anchor-id",
                "54321.1002",
                "--ra-namespace-suffix",
                "*.arkavo.net",
                "--caa-issuer-domain",
                "ca.arkavo.net",
            ],
            &[
                "--ca-trust-anchor-id",
                "54321.1001",
                "--mirror-trust-anchor-id",
                "54321.1002",
                "--ra-namespace-suffix",
                ".ARKAVO.net",
                "--caa-issuer-domain",
                "ca.arkavo.net",
            ],
            &["--caa-issuer-domain", "*.arkavo.net"],
            &["--caa-issuer-domain", "net"],
            &["--caa-dns-server", "127.0.0.1"],
            &[
                "--caa-issuer-domain",
                "ca.arkavo.net",
                "--caa-dns-server",
                "resolver.lan",
            ],
            &[
                "--caa-issuer-domain",
                "ca.arkavo.net",
                "--caa-dns-server",
                "0.0.0.0",
            ],
            &[
                "--caa-issuer-domain",
                "ca.arkavo.net",
                "--caa-dns-server",
                "127.0.0.1:0",
            ],
            &[
                "--ca-trust-anchor-id",
                "54321.1001",
                "--mirror-trust-anchor-id",
                "54321.1001",
            ],
            &["--log-number", "0"],
            &["--log-number", "6"],
            &[
                "--disable-public-listen",
                "--public-listen",
                "127.0.0.1:8443",
            ],
            &["--hwm-file", "l/hwm.json"],
            &["--trust-publish-url", "https://trust.example.net"],
            &[
                "--mirror-monitor-url",
                "https://mirror.example.net/mtc/ca/32473.1001/1",
            ],
        ] {
            assert!(
                resolve_config(&parse(bad), &CaFileConfig::default()).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn disable_public_listen_does_not_require_public_tls_files() {
        let args = Args::try_parse_from([
            "arkavo-ca",
            "--log-dir",
            "l",
            "--sqlite",
            "s",
            "--ca-cosigner",
            "c",
            "--mirror-spki",
            "m",
            "--ra-client-spki",
            "r",
            "--restricted-cert",
            "rc",
            "--restricted-key",
            "rk",
            "--client-auth-root",
            "car",
            "--disable-public-listen",
            "--trust-export-dir",
            "export",
            "--hwm-file",
            "external-hwm.json",
        ])
        .expect("args");
        let cfg = resolve_config(&args, &CaFileConfig::default()).expect("config");
        assert!(cfg.public_listen.is_none());
        assert!(cfg.public_cert.is_none());
        assert!(cfg.public_key.is_none());
        assert_eq!(
            cfg.trust_export_dir.as_deref(),
            Some(std::path::Path::new("export"))
        );
        assert_eq!(
            cfg.hwm_file.as_deref(),
            Some(std::path::Path::new("external-hwm.json"))
        );
    }

    #[test]
    fn mirror_client_auth_requires_pairing_and_mirror_url() {
        for bad in [
            &[
                "--mirror-url",
                "https://127.0.0.1:8701",
                "--mirror-root",
                "mr",
                "--mirror-client-cert",
                "mcc",
            ][..],
            &[
                "--mirror-url",
                "https://127.0.0.1:8701",
                "--mirror-root",
                "mr",
                "--mirror-client-key",
                "mck",
            ][..],
            &["--mirror-client-cert", "mcc", "--mirror-client-key", "mck"][..],
        ] {
            assert!(
                resolve_config(&parse(bad), &CaFileConfig::default()).is_err(),
                "{bad:?}"
            );
        }

        let cfg = resolve_config(
            &parse(&[
                "--mirror-url",
                "https://127.0.0.1:8701",
                "--mirror-root",
                "mr",
                "--mirror-client-cert",
                "mcc",
                "--mirror-client-key",
                "mck",
            ]),
            &CaFileConfig::default(),
        )
        .expect("paired mirror client auth");
        assert_eq!(
            cfg.mirror_client_cert.as_deref(),
            Some(std::path::Path::new("mcc"))
        );
        assert_eq!(
            cfg.mirror_client_key.as_deref(),
            Some(std::path::Path::new("mck"))
        );
    }
}
