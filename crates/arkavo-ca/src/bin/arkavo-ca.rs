//! CA process. Restricted mTLS on `:8445`, public MTC trust on `:8443`.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arkavo_ca::caa::{CaaResolver, DnsCaaResolver};
use arkavo_ca::http::{
    CaHttp, CaHttpConfig, CaHttpError, CaaConfig, MAX_PUBLIC_CONNECTIONS,
    MAX_RESTRICTED_CONNECTIONS, serve_tls,
};
use arkavo_ca::mirror::{MirrorClient, MirrorError};
use arkavo_ca::policy::{namespace_is_test, validate_issuer_domain, validate_namespace_suffix};
use arkavo_ca::public_router;
use arkavo_ca::{
    Signer, SignerError, SignerRole, SoftwareSigner, ValidationMethod, require_distinct_spkis,
    restricted_router,
};
use arkavo_ca_api::keys::pem_decode;
use arkavo_ca_api::pqtls::{self, TlsError};
use arkavo_ca_api::{KeyError, MlDsaLevel, MlDsaPublicKey};
use clap::Parser;
use der::{Decode, Encode};
use rustls_pki_types::CertificateDer;

/// Rolling landmark window (7 days, CQRP §2.6.2).
const LANDMARK_WINDOW_SECS: u64 = 604_800;
/// How often the mirror loop checks whether a landmark is due.
const LANDMARK_CHECK_EVERY: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
enum StartupError {
    #[error(transparent)]
    Signer(#[from] SignerError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error(transparent)]
    Http(#[from] CaHttpError),
    #[error(transparent)]
    Mirror(#[from] MirrorError),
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
    /// Issuance log directory.
    #[arg(long)]
    log_dir: PathBuf,
    /// SQLite issuance index.
    #[arg(long)]
    sqlite: PathBuf,
    /// CA cosigner PEM (`PRIVATE KEY`, mode 0600, ML-DSA-44).
    #[arg(long)]
    ca_cosigner: PathBuf,
    /// Mirror cosigner SPKI PEM (`PUBLIC KEY`, ML-DSA-44).
    #[arg(long)]
    mirror_spki: PathBuf,
    /// RA client COSE public key PEM (`PUBLIC KEY`, ML-DSA-87).
    #[arg(long)]
    ra_client_spki: PathBuf,
    /// Optional trust-bundle and `/landmarks` distribution signer PEM (`PRIVATE KEY`, mode 0600, ML-DSA-87).
    #[arg(long, alias = "log-operator")]
    bundle_signer: Option<PathBuf>,
    /// Allowed DCV methods (`http-01`, `dns-01`, `tls-alpn-01`); defaults to all three.
    #[arg(long = "allow-dcv-method")]
    allow_dcv_method: Vec<String>,
    /// Landmark allocation cadence in seconds (`0` disables periodic allocation; default 3600 = 1h per CQRP §2.6.2).
    #[arg(long, default_value_t = 3600)]
    landmark_interval_secs: u64,
    /// Maximum active / rolling 7-day landmarks (`1..=220`, CQRP §2.6.2).
    #[arg(long, default_value_t = mtc::CQRP_MAX_ACTIVE_LANDMARKS)]
    max_active_landmarks: usize,
    /// Permit testbed cadences where `landmark_interval_secs * max_active_landmarks < 7 days`.
    #[arg(long, default_value_t = false)]
    allow_short_landmark_interval: bool,
    /// Optional HTTPS log prefix URL embedded in the CA certificate and trust bundle.
    #[arg(long)]
    log_prefix: Option<String>,
    /// Optional CA anchor notBefore Unix seconds (must be paired with `--ca-not-after`).
    #[arg(long)]
    ca_not_before: Option<u64>,
    /// Optional CA anchor notAfter Unix seconds (must be paired with `--ca-not-before`).
    #[arg(long)]
    ca_not_after: Option<u64>,
    /// Restricted mTLS listen address.
    #[arg(long, default_value = "127.0.0.1:8445")]
    restricted_listen: SocketAddr,
    /// Public listen address. Also the origin in trust URLs.
    #[arg(long, default_value = "127.0.0.1:8443")]
    public_listen: SocketAddr,
    /// Restricted listener certificate chain PEM.
    #[arg(long)]
    restricted_cert: PathBuf,
    /// Restricted listener private key PEM (mode 0600).
    #[arg(long)]
    restricted_key: PathBuf,
    /// Public listener certificate chain PEM.
    #[arg(long)]
    public_cert: PathBuf,
    /// Public listener private key PEM (mode 0600).
    #[arg(long)]
    public_key: PathBuf,
    /// Client-auth root PEM. The only trust anchor for restricted mTLS.
    #[arg(long)]
    client_auth_root: PathBuf,
    /// Activity submission base URL. With `--mirror-root`, publish about once a second.
    #[arg(long)]
    mirror_url: Option<String>,
    /// PEM trust anchor for an https `--mirror-url`.
    #[arg(long)]
    mirror_root: Option<PathBuf>,
    /// RA client namespace suffix; names must be strictly below it (default `.test`).
    /// A suffix outside `.test` needs at least two labels and `--caa-issuer-domain`.
    #[arg(long)]
    ra_namespace_suffix: Option<String>,
    /// Issuer domain this CA looks for in CAA `issue` properties (RFC 8659), such as
    /// `ca.arkavo.net`. Enables CAA checking for names outside `.test`.
    #[arg(long)]
    caa_issuer_domain: Option<String>,
    /// Recursive DNS resolver for CAA lookups (`IP` or `IP:PORT`, repeatable). Defaults to
    /// the `nameserver` lines of `/etc/resolv.conf`. Use a DNSSEC-validating resolver.
    #[arg(long = "caa-dns-server")]
    caa_dns_server: Vec<String>,
}

/// Namespace and CAA settings checked before any file is read.
#[derive(Debug, PartialEq, Eq)]
struct PolicyFlags {
    namespace_suffix: Option<String>,
    caa: Option<(String, Vec<SocketAddr>)>,
}

fn policy_flags(args: &Args) -> Result<PolicyFlags, StartupError> {
    let namespace_suffix = match &args.ra_namespace_suffix {
        Some(raw) => Some(validate_namespace_suffix(raw).map_err(StartupError::Message)?),
        None => None,
    };
    let mut servers = Vec::with_capacity(args.caa_dns_server.len());
    for raw in &args.caa_dns_server {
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
    let caa = match &args.caa_issuer_domain {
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
    if caa.is_none()
        && namespace_suffix
            .as_deref()
            .is_some_and(|suffix| !namespace_is_test(suffix))
    {
        return Err(StartupError::Message(
            "a ra-namespace-suffix outside .test requires caa-issuer-domain",
        ));
    }
    Ok(PolicyFlags {
        namespace_suffix,
        caa,
    })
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
    let policy = policy_flags(&args)?;
    let caa = match policy.caa {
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
    if args.mirror_url.is_some() != args.mirror_root.is_some() {
        return Err(StartupError::Message("mirror url and mirror root"));
    }
    if args.ca_not_before.is_some() != args.ca_not_after.is_some() {
        return Err(StartupError::Message("ca validity requires both bounds"));
    }
    if args.max_active_landmarks == 0 || args.max_active_landmarks > mtc::CQRP_MAX_ACTIVE_LANDMARKS
    {
        return Err(StartupError::Message(
            "max-active-landmarks must be within 1..=220",
        ));
    }
    // A cadence faster than 7 days / max-active fills the rolling 7-day cap within
    // the week and then stalls allocation until older landmarks age out.
    if args.landmark_interval_secs > 0
        && !args.allow_short_landmark_interval
        && args
            .landmark_interval_secs
            .saturating_mul(args.max_active_landmarks as u64)
            < LANDMARK_WINDOW_SECS
    {
        return Err(StartupError::Message(
            "landmark-interval-secs x max-active-landmarks must cover 7 days (604800s)",
        ));
    }
    let allowed_validation_methods = if args.allow_dcv_method.is_empty() {
        None
    } else {
        let mut parsed = Vec::with_capacity(args.allow_dcv_method.len());
        for raw in &args.allow_dcv_method {
            let method = ValidationMethod::parse(raw).ok_or(StartupError::Message(
                "allow-dcv-method must be one of http-01, dns-01, tls-alpn-01",
            ))?;
            if !parsed.contains(&method) {
                parsed.push(method);
            }
        }
        Some(parsed)
    };
    let ca_validity = args.ca_not_before.zip(args.ca_not_after);
    let mirror_config = match (args.mirror_url, args.mirror_root) {
        (Some(url), Some(root)) => {
            let pem = std::fs::read_to_string(&root)?;
            let mirror_root_certs = pqtls::certs_from_pem(&pem)?;
            let _ = pqtls::root_store(&mirror_root_certs)?;
            // Shared URL validator & reusable PQ-TLS client validated at startup.
            let mirror_client = MirrorClient::new(&url, Some(&pem))?;
            Some((mirror_client, mirror_root_certs))
        }
        _ => None,
    };
    let signer = Arc::new(SoftwareSigner::open(
        SignerRole::CaCosigner,
        &args.ca_cosigner,
    )?);
    let bundle_signer = match &args.bundle_signer {
        Some(path) => Some(Arc::new(SoftwareSigner::open(
            SignerRole::LogOperator,
            path,
        )?)),
        None => None,
    };
    let mirror = load_public_key(&args.mirror_spki, MlDsaLevel::L44)?;
    let client_key = load_public_key(&args.ra_client_spki, MlDsaLevel::L87)?;
    let restricted_chain = pqtls::load_certs(&args.restricted_cert)?;
    let public_chain = pqtls::load_certs(&args.public_cert)?;
    let client_root_certs = pqtls::load_certs(&args.client_auth_root)?;
    let client_roots = pqtls::root_store(&client_root_certs)?;
    let restricted_leaf = certificate_spki(first_cert(&restricted_chain)?)?;
    let public_leaf = certificate_spki(first_cert(&public_chain)?)?;
    let _ = MlDsaPublicKey::from_spki_der(&restricted_leaf)?;
    let _ = MlDsaPublicKey::from_spki_der(&public_leaf)?;
    let client_root_spkis = chain_spkis(&client_root_certs)?;
    let mirror_root_spkis = match &mirror_config {
        Some((_, certs)) => chain_spkis(certs)?,
        None => Vec::new(),
    };
    let cosigner_spki = signer.public_key().spki_der();
    let mirror_spki = mirror.spki_der();
    let client_spki = client_key.spki_der();
    let bundle_signer_spki = bundle_signer.as_ref().map(|s| s.public_key().spki_der());
    let mut distinct: Vec<(&str, &[u8])> = vec![
        ("ca-cosigner", cosigner_spki.as_slice()),
        ("mirror", mirror_spki.as_slice()),
        ("restricted-leaf", restricted_leaf.as_slice()),
        ("public-leaf", public_leaf.as_slice()),
        ("ra-client", client_spki.as_slice()),
    ];
    if let Some(spki) = &bundle_signer_spki {
        distinct.push(("bundle-signer", spki.as_slice()));
    }
    for spki in &client_root_spkis {
        distinct.push(("client-auth-root", spki.as_slice()));
    }
    for spki in &mirror_root_spkis {
        distinct.push(("mirror-root", spki.as_slice()));
    }
    require_distinct_spkis(distinct)?;
    let mut blocked_spkis = vec![restricted_leaf, public_leaf];
    blocked_spkis.extend(client_root_spkis);
    blocked_spkis.extend(mirror_root_spkis);
    let restricted_key = pqtls::load_private_key(&args.restricted_key)?;
    let public_key = pqtls::load_private_key(&args.public_key)?;
    let restricted_tls =
        pqtls::server_config(restricted_chain, restricted_key, Some(client_roots))?;
    let public_tls = pqtls::server_config(public_chain, public_key, None)?;
    let state = CaHttp::open(CaHttpConfig {
        log_dir: args.log_dir,
        database: args.sqlite,
        signer,
        mirror,
        client_key,
        public_origin: format!("https://{}", args.public_listen),
        bundle_signer: bundle_signer.map(|s| s as Arc<dyn Signer>),
        log_prefix_url: args.log_prefix,
        ca_validity,
        blocked_spkis,
        allowed_validation_methods,
        max_active_landmarks: Some(args.max_active_landmarks),
        namespace_suffix: policy.namespace_suffix,
        caa,
    })?;
    let restricted_tls = Arc::new(restricted_tls);
    let public_tls = Arc::new(public_tls);
    let landmark_interval =
        (args.landmark_interval_secs > 0).then(|| Duration::from_secs(args.landmark_interval_secs));
    let mirror_thread = mirror_config.map(|(mirror_client, _)| {
        let publisher = state.clone();
        std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(err) => {
                    tracing::warn!("mirror runtime: {err}");
                    return;
                }
            };
            runtime.block_on(async move {
                let mut last_landmark_check = tokio::time::Instant::now();
                let mut last_published_landmark: Option<u64> = None;
                loop {
                    if let Err(err) = publisher.publish_with_client(&mirror_client).await {
                        tracing::warn!("mirror publish failed: {err}");
                    }
                    if let Some(interval) = landmark_interval {
                        // Time the cadence from the last persisted landmark, not from
                        // process start, so restarts do not postpone allocation. Check at
                        // most every few seconds to keep lock traffic low.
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
                            match publisher.allocate_landmark_now().await {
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
                        if publisher.has_log_operator() {
                            let latest = publisher.latest_landmark_number().await;
                            if last_published_landmark != Some(latest) {
                                match publisher
                                    .publish_landmarks_with_client(&mirror_client)
                                    .await
                                {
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
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
        })
    });
    // Isolate the unauthenticated public listener onto its own bounded Tokio
    // runtime so a connection flood on :8443 cannot starve restricted issuance.
    let (public_tx, public_rx) = tokio::sync::oneshot::channel::<std::io::Result<()>>();
    let public_listen = args.public_listen;
    let public_state = state.clone();
    let public_thread = std::thread::spawn(move || {
        let result = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .and_then(|runtime| {
                runtime.block_on(async move {
                    let listener = tokio::net::TcpListener::bind(public_listen).await?;
                    serve_tls(
                        listener,
                        public_tls,
                        public_router(public_state),
                        MAX_PUBLIC_CONNECTIONS,
                    )
                    .await
                })
            });
        let _ = public_tx.send(result);
    });
    let restricted = tokio::spawn(async move {
        let listener = tokio::net::TcpListener::bind(args.restricted_listen).await?;
        serve_tls(
            listener,
            restricted_tls,
            restricted_router(state),
            MAX_RESTRICTED_CONNECTIONS,
        )
        .await
    });
    tokio::select! {
        result = restricted => result??,
        result = public_rx => match result {
            Ok(inner) => inner?,
            Err(_) => return Err(StartupError::Message("public listener stopped")),
        },
    }
    drop(public_thread);
    drop(mirror_thread);
    Ok(())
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{Args, PolicyFlags, policy_flags};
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
        assert_eq!(
            policy_flags(&parse(&[])).expect("flags"),
            PolicyFlags {
                namespace_suffix: None,
                caa: None,
            }
        );
    }

    #[test]
    fn real_domain_suffix_requires_caa_issuer() {
        assert!(policy_flags(&parse(&["--ra-namespace-suffix", ".arkavo.net"])).is_err());
        let flags = policy_flags(&parse(&[
            "--ra-namespace-suffix",
            "arkavo.net",
            "--caa-issuer-domain",
            "ca.arkavo.net",
            "--caa-dns-server",
            "127.0.0.1",
            "--caa-dns-server",
            "[::1]:5353",
        ]))
        .expect("flags");
        assert_eq!(flags.namespace_suffix.as_deref(), Some(".arkavo.net"));
        let (issuer, servers) = flags.caa.expect("caa");
        assert_eq!(issuer, "ca.arkavo.net");
        assert_eq!(
            servers.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["127.0.0.1:53", "[::1]:5353"]
        );
        // `.test` suffixes need no CAA issuer.
        let flags = policy_flags(&parse(&["--ra-namespace-suffix", ".lab.test"])).expect("flags");
        assert_eq!(flags.namespace_suffix.as_deref(), Some(".lab.test"));
    }

    #[test]
    fn bad_policy_flags_are_refused() {
        for bad in [
            &["--ra-namespace-suffix", ""][..],
            &[
                "--ra-namespace-suffix",
                ".net",
                "--caa-issuer-domain",
                "ca.arkavo.net",
            ],
            &[
                "--ra-namespace-suffix",
                "*.arkavo.net",
                "--caa-issuer-domain",
                "ca.arkavo.net",
            ],
            &[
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
        ] {
            assert!(policy_flags(&parse(bad)).is_err(), "{bad:?}");
        }
    }
}
