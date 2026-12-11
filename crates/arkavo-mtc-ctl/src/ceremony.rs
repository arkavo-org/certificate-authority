//! AWS KMS ML-DSA key ceremony (`arkavo-mtc-ctl ceremony`).
//!
//! Validates pre-ceremony identity parameters *inside the binary* (not merely in
//! CloudFormation or Helm), fetches public keys from AWS KMS (`GetPublicKey`),
//! enforces exact ML-DSA parameter sets and pairwise SPKI distinctness,
//! executes a live `EXTERNAL_MU` signing + local verification self-test by
//! default (`verify_sign = true`), and atomically writes SPKI PEMs plus
//! `ceremony-pins.json` containing the exact `pinned_spki_sha256` values
//! required by `arkavo-ca` and `activity-mtcd`.
//!
//! Security note: when using a custom `--kms-ca-bundle`, cross-check the emitted
//! `pinned_spki_sha256` values out-of-band (e.g., `aws kms get-public-key` from
//! a separate trusted workstation) before committing them to production configs.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arkavo_aws::{KmsClient, default_credential_provider, ml_dsa_external_mu, sha256_hex};
use arkavo_ca::{CaIdentity, kms_key_spec_for_level, require_distinct_spkis};
use arkavo_ca_api::keys::pem_encode;
use arkavo_ca_api::{MlDsaLevel, MlDsaPublicKey};
use serde::Serialize;

use crate::CtlError;

/// Inputs for [`aws_kms_ceremony`].
#[derive(Clone, Debug)]
pub struct AwsKmsCeremonyArgs {
    /// Customer-owned public mirror FQDN baked into `--log-prefix` (never `*.elb.amazonaws.com`).
    pub public_mirror_fqdn: String,
    /// CA Trust Anchor ID (`RELATIVE-OID`, e.g., `55555.1001`).
    pub ca_trust_anchor_id: String,
    /// Mirror Trust Anchor ID (`RELATIVE-OID`, e.g., `55555.1002`).
    pub mirror_trust_anchor_id: String,
    /// Issuance log number (`1..=5`).
    pub log_number: u16,
    /// Explicit opt-in permitting documentation PEN `32473.*` and RFC 2606/6761
    /// documentation/test FQDNs for eval/dev tests only.
    pub allow_documentation_pen: bool,
    /// AWS region (e.g., `"us-east-1"`).
    pub aws_region: String,
    /// AWS KMS Key ARN/ID for `ca-cosigner` (`ML_DSA_44`, required).
    pub ca_cosigner_kms_key: String,
    /// Optional AWS KMS Key ARN/ID for `log-operator` (`ML_DSA_87`).
    pub log_operator_kms_key: Option<String>,
    /// Optional AWS KMS Key ARN/ID for `mirror-cosigner` (`ML_DSA_44`).
    pub mirror_cosigner_kms_key: Option<String>,
    /// Optional explicit HTTPS KMS endpoint URL (e.g., Interface VPC Endpoint).
    pub kms_endpoint_url: Option<String>,
    /// Optional custom PEM CA bundle overriding embedded Amazon Trust Services roots.
    pub kms_ca_bundle: Option<PathBuf>,
    /// Optional timeout in seconds (default `15`).
    pub timeout_secs: Option<u64>,
    /// Allow static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` env vars when Pod Identity is absent.
    pub allow_static_env_credentials: bool,
    /// When `true` (default in CLI), signs a domain-separated self-test message via
    /// `EXTERNAL_MU` and verifies each returned signature locally via `aws-lc-rs`.
    pub verify_sign: bool,
    /// Output directory where SPKI PEMs, raw pubkeys, and `ceremony-pins.json` are written.
    pub out_dir: PathBuf,
    /// Permit overwriting existing ceremony output files.
    pub force: bool,
}

/// Verified KMS role pin written into `ceremony-pins.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CeremonyRolePin {
    /// Role name (`ca-cosigner`, `log-operator`, `mirror-cosigner`).
    pub role: String,
    /// Resolved AWS KMS Key ARN returned by `GetPublicKey`.
    pub kms_key_arn: String,
    /// ML-DSA parameter set (`ML-DSA-44` or `ML-DSA-87`).
    pub algorithm: String,
    /// Short public key ID (first 16 bytes of SHA-256(SPKI DER), hex).
    pub key_id: String,
    /// Full 64-char lowercase hex SHA-256 of RFC 9881 SPKI DER (pin for `pinned_spki_sha256`).
    pub pinned_spki_sha256: String,
    /// Path to written SPKI PEM (`PUBLIC KEY`).
    pub spki_pem_path: String,
    /// Optional path to raw FIPS 204 public key bytes (`ca-cosigner` / `mirror-cosigner`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_public_path: Option<String>,
    /// Whether a live `EXTERNAL_MU` signing + local verification self-test passed.
    pub sign_self_test_verified: bool,
}

/// Complete ceremony summary emitted as JSON and persisted to `ceremony-pins.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CeremonyOutput {
    /// Validated customer-owned public mirror FQDN.
    pub public_mirror_fqdn: String,
    /// Canonical dotted CA Trust Anchor ID.
    pub ca_trust_anchor_id: String,
    /// Canonical dotted Mirror Trust Anchor ID.
    pub mirror_trust_anchor_id: String,
    /// Issuance log number (`1..=5`).
    pub log_number: u16,
    /// Derived issuance log origin (`oid/1.3.6.1.4.1.<ca_id>.0.<log_number>`).
    pub log_origin: String,
    /// Derived HTTPS `--log-prefix` URL permanently bound into CA cert & trust bundle.
    pub log_prefix: String,
    /// AWS region.
    pub aws_region: String,
    /// Verified KMS role pins.
    pub roles: Vec<CeremonyRolePin>,
    /// Path to persisted `ceremony-pins.json`.
    pub pins_file: String,
}

/// Validates `public_mirror_fqdn` strictly before key ceremony.
///
/// Rejects:
/// - Ephemeral cloud/LB domains (exact or subdomain match): `elb.amazonaws.com`,
///   `amazonaws.com`, `amazonaws.com.cn`, `cloudfront.net`, `on.aws`,
///   `awsglobalaccelerator.com`, `cloudapp.azure.com`, `googleusercontent.com`,
///   `localhost`, `local`.
/// - RFC 2606 / RFC 6761 documentation & special-use domains (`example.com`,
///   `example.net`, `example.org`, `example`, `test`, `invalid`, `internal`,
///   `home.arpa`, `arpa`) unless `allow_documentation_domains` is `true`.
/// - IP literals, all-numeric top-level labels (e.g., `127.1`, `1.2.3`),
///   multiple trailing dots (`host..`), uppercase letters, schemes, ports,
///   paths, wildcards, and single-label names.
///
/// # Errors
///
/// Fails closed if `raw` is not a valid customer-owned public FQDN.
pub fn validate_public_mirror_fqdn(
    raw: &str,
    allow_documentation_domains: bool,
) -> Result<String, CtlError> {
    let trimmed = raw.trim();
    // Strip at most ONE trailing DNS root dot so `host..` is rejected.
    let fqdn = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if fqdn.is_empty() || fqdn.len() > 253 {
        return Err(CtlError::Validation(
            "public_mirror_fqdn must be 1..=253 ASCII characters".to_owned(),
        ));
    }
    if fqdn.contains("://")
        || fqdn.contains('/')
        || fqdn.contains(':')
        || fqdn.contains('*')
        || fqdn.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Err(CtlError::Validation(
            "public_mirror_fqdn must be a lowercase bare DNS hostname (no scheme, port, path, or wildcard)"
                .to_owned(),
        ));
    }
    if fqdn.parse::<IpAddr>().is_ok() {
        return Err(CtlError::Validation(
            "public_mirror_fqdn must be a DNS hostname, not an IP address".to_owned(),
        ));
    }
    let labels: Vec<&str> = fqdn.split('.').collect();
    if labels.len() < 2 {
        return Err(CtlError::Validation(
            "public_mirror_fqdn must have at least two DNS labels".to_owned(),
        ));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CtlError::Validation(format!(
                "public_mirror_fqdn contains invalid DNS label '{label}'"
            )));
        }
    }
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(CtlError::Validation(
            "public_mirror_fqdn top-level label must not be all-numeric".to_owned(),
        ));
    }

    const FORBIDDEN_DOMAINS: [&str; 10] = [
        "elb.amazonaws.com",
        "amazonaws.com",
        "amazonaws.com.cn",
        "cloudfront.net",
        "on.aws",
        "awsglobalaccelerator.com",
        "cloudapp.azure.com",
        "googleusercontent.com",
        "localhost",
        "local",
    ];
    for domain in FORBIDDEN_DOMAINS {
        if domain_matches(fqdn, domain) {
            return Err(CtlError::Validation(format!(
                "public_mirror_fqdn '{fqdn}' must be a customer-owned domain, not '{domain}'"
            )));
        }
    }

    if !allow_documentation_domains {
        const DOC_AND_SPECIAL_DOMAINS: [&str; 9] = [
            "example.com",
            "example.net",
            "example.org",
            "example",
            "test",
            "invalid",
            "internal",
            "home.arpa",
            "arpa",
        ];
        for domain in DOC_AND_SPECIAL_DOMAINS {
            if domain_matches(fqdn, domain) {
                return Err(CtlError::Validation(format!(
                    "public_mirror_fqdn '{fqdn}' uses reserved/documentation domain '{domain}' (pass --allow-documentation-pen for eval/dev only)"
                )));
            }
        }
    }

    Ok(fqdn.to_owned())
}

fn domain_matches(fqdn: &str, domain: &str) -> bool {
    fqdn == domain
        || fqdn
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Runs the AWS KMS key ceremony using EKS Pod Identity (or opt-in static env credentials).
///
/// # Errors
///
/// Fails closed on invalid FQDN, invalid Trust Anchor IDs, documentation PEN
/// without opt-in, KMS errors, wrong ML-DSA parameter sets, duplicate SPKIs,
/// or failed local self-test verification.
pub fn aws_kms_ceremony(args: &AwsKmsCeremonyArgs) -> Result<CeremonyOutput, CtlError> {
    if args.allow_static_env_credentials {
        eprintln!(
            "warning: ceremony running with --allow-static-env-credentials; prefer EKS Pod Identity or short-lived SSO credentials"
        );
    }
    let creds = default_credential_provider(args.allow_static_env_credentials)
        .map_err(|err| CtlError::Validation(err.to_string()))?;
    aws_kms_ceremony_with_clients(args, |key_id| {
        let timeout = match args.timeout_secs {
            Some(0) => {
                return Err(CtlError::Validation(
                    "timeout_secs must be at least 1".to_owned(),
                ));
            }
            Some(secs) => Some(Duration::from_secs(secs)),
            None => None,
        };
        KmsClient::new(
            &args.aws_region,
            key_id,
            args.kms_endpoint_url.as_deref(),
            args.kms_ca_bundle.as_deref(),
            timeout,
            Arc::clone(&creds),
        )
        .map_err(|err| CtlError::Validation(err.to_string()))
    })
}

/// Core ceremony implementation parameterized over a [`KmsClient`] factory so
/// tests can exercise the complete ceremony without live AWS network calls.
///
/// # Errors
///
/// See [`aws_kms_ceremony`].
pub fn aws_kms_ceremony_with_clients<F>(
    args: &AwsKmsCeremonyArgs,
    mut make_client: F,
) -> Result<CeremonyOutput, CtlError>
where
    F: FnMut(&str) -> Result<KmsClient, CtlError>,
{
    let fqdn = validate_public_mirror_fqdn(&args.public_mirror_fqdn, args.allow_documentation_pen)?;
    let identity = CaIdentity::new(
        &args.ca_trust_anchor_id,
        &args.mirror_trust_anchor_id,
        args.log_number,
    )
    .map_err(|err| CtlError::Validation(err.to_string()))?;
    identity
        .validate_pen_policy(true, args.allow_documentation_pen)
        .map_err(|err| CtlError::Validation(err.to_string()))?;

    let log_prefix = format!(
        "https://{fqdn}/mtc/ca/{}/{}",
        identity.ca_id_dotted(),
        identity.log_number()
    );

    let mut role_specs: Vec<(&str, MlDsaLevel, &str, bool)> = vec![(
        "ca-cosigner",
        MlDsaLevel::L44,
        args.ca_cosigner_kms_key.as_str(),
        true,
    )];
    if let Some(ref key) = args.log_operator_kms_key {
        role_specs.push(("log-operator", MlDsaLevel::L87, key.as_str(), false));
    }
    if let Some(ref key) = args.mirror_cosigner_kms_key {
        role_specs.push(("mirror-cosigner", MlDsaLevel::L44, key.as_str(), true));
    }

    fs::create_dir_all(&args.out_dir)?;

    struct FetchedRole {
        role: String,
        kms_key_arn: String,
        pubkey: MlDsaPublicKey,
        spki_der: Vec<u8>,
        pinned_spki_sha256: String,
        write_raw: bool,
        sign_verified: bool,
    }

    let mut fetched: Vec<FetchedRole> = Vec::with_capacity(role_specs.len());
    for (role_name, expected_level, key_id, write_raw) in role_specs {
        let client = make_client(key_id)?;
        let info = client
            .get_public_key()
            .map_err(|err| CtlError::Validation(format!("{role_name} GetPublicKey: {err}")))?;
        let expected_spec = kms_key_spec_for_level(expected_level);
        if info.key_spec != expected_spec {
            return Err(CtlError::Validation(format!(
                "{role_name} KMS KeySpec must be {expected_spec}, got '{}'",
                info.key_spec
            )));
        }
        let pubkey = MlDsaPublicKey::from_spki_der(&info.spki_der)?;
        if pubkey.level() != expected_level {
            return Err(CtlError::Validation(format!(
                "{role_name} SPKI level {} does not match required {}",
                pubkey.level(),
                expected_level
            )));
        }

        let mut sign_verified = false;
        if args.verify_sign {
            let selftest_msg = format!(
                "arkavo-mtc-ceremony-selftest-v1:{role_name}:{}:{fqdn}",
                identity.log_origin()
            );
            let mu = ml_dsa_external_mu(pubkey.raw(), b"", selftest_msg.as_bytes())
                .map_err(|err| CtlError::Validation(err.to_string()))?;
            let sig = client.sign_external_mu(&mu).map_err(|err| {
                CtlError::Validation(format!("{role_name} Sign self-test: {err}"))
            })?;
            pubkey.verify(selftest_msg.as_bytes(), &sig).map_err(|_| {
                CtlError::Validation(format!(
                    "{role_name} KMS EXTERNAL_MU self-test signature failed local verification"
                ))
            })?;
            sign_verified = true;
        }

        let pinned_spki_sha256 = sha256_hex(&info.spki_der);
        fetched.push(FetchedRole {
            role: role_name.to_owned(),
            kms_key_arn: info.key_id,
            pubkey,
            spki_der: info.spki_der,
            pinned_spki_sha256,
            write_raw,
            sign_verified,
        });
    }

    require_distinct_spkis(
        fetched
            .iter()
            .map(|r| (r.role.as_str(), r.spki_der.as_slice())),
    )?;

    // Pre-build all planned output files and validate no pre-existing destinations
    // collide before writing anything (prevents partial directory state on error).
    let mut planned_files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut roles = Vec::with_capacity(fetched.len());
    for item in fetched {
        let spki_path = args.out_dir.join(format!("{}.pub.pem", item.role));
        let pem = pem_encode("PUBLIC KEY", &item.spki_der);
        planned_files.push((spki_path.clone(), pem.into_bytes()));

        let raw_public_path = if item.write_raw {
            let raw_path = args.out_dir.join(format!("{}.pub.raw", item.role));
            planned_files.push((raw_path.clone(), item.pubkey.raw().to_vec()));
            Some(raw_path.display().to_string())
        } else {
            None
        };

        roles.push(CeremonyRolePin {
            role: item.role,
            kms_key_arn: item.kms_key_arn,
            algorithm: item.pubkey.level().name().to_owned(),
            key_id: item.pubkey.key_id(),
            pinned_spki_sha256: item.pinned_spki_sha256,
            spki_pem_path: spki_path.display().to_string(),
            raw_public_path,
            sign_self_test_verified: item.sign_verified,
        });
    }

    let pins_path = args.out_dir.join("ceremony-pins.json");
    let output = CeremonyOutput {
        public_mirror_fqdn: fqdn,
        ca_trust_anchor_id: identity.ca_id_dotted().to_owned(),
        mirror_trust_anchor_id: identity.mirror_id_dotted().to_owned(),
        log_number: identity.log_number(),
        log_origin: identity.log_origin().to_owned(),
        log_prefix,
        aws_region: args.aws_region.clone(),
        roles,
        pins_file: pins_path.display().to_string(),
    };
    let json = serde_json::to_string_pretty(&output)
        .map_err(|_| CtlError::Validation("failed to serialize ceremony-pins.json".to_owned()))?;
    planned_files.push((pins_path, json.into_bytes()));

    for (dst, _) in &planned_files {
        check_destination_writable(dst, args.force)?;
    }

    // Write every file via temp file + sync + atomic rename, then fsync `out_dir`.
    let pid = std::process::id();
    let mut staged_temps: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(planned_files.len());
    for (idx, (dst, bytes)) in planned_files.into_iter().enumerate() {
        let tmp_name = format!(
            ".{}.tmp.{pid}.{idx}",
            dst.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("ceremony")
        );
        let tmp_path = args.out_dir.join(tmp_name);
        if let Err(err) = write_new_file(&tmp_path, &bytes) {
            for (t, _) in &staged_temps {
                let _ = fs::remove_file(t);
            }
            return Err(err);
        }
        staged_temps.push((tmp_path, dst));
    }

    for (tmp_path, dst) in staged_temps {
        if let Err(err) = fs::rename(&tmp_path, &dst) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CtlError::Io(err));
        }
    }
    File::open(&args.out_dir)?.sync_all()?;
    Ok(output)
}

fn check_destination_writable(path: &Path, force: bool) -> Result<(), CtlError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CtlError::Validation(format!(
                    "ceremony refused symlink destination {}",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(CtlError::Validation(format!(
                    "ceremony refused non-regular destination {}",
                    path.display()
                )));
            }
            if !force {
                return Err(CtlError::Exists(path.display().to_string()));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CtlError::Io(err)),
    }
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), CtlError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use arkavo_aws::{AwsError, AwsHttpResponse, AwsJsonTransport};
    use arkavo_ca_api::MlDsaKey;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    struct CeremonyMockKms {
        arn: String,
        key: MlDsaKey,
        expected_msg: String,
    }

    impl AwsJsonTransport for CeremonyMockKms {
        fn post_json(
            &self,
            _service: &str,
            target: &str,
            _content_type: &str,
            body: &[u8],
        ) -> Result<AwsHttpResponse, AwsError> {
            let req: serde_json::Value = serde_json::from_slice(body).expect("json");
            match target {
                "TrentService.GetPublicKey" => Ok(AwsHttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&serde_json::json!({
                        "KeyId": self.arn,
                        "PublicKey": STANDARD.encode(self.key.public_key().spki_der()),
                        "KeySpec": kms_key_spec_for_level(self.key.level()),
                        "KeyUsage": "SIGN_VERIFY",
                        "SigningAlgorithms": ["ML_DSA_SHAKE_256"]
                    }))
                    .expect("resp"),
                }),
                "TrentService.Sign" => {
                    let mu_got = STANDARD
                        .decode(req["Message"].as_str().expect("Message"))
                        .expect("b64");
                    let mu_exp = ml_dsa_external_mu(
                        self.key.public_key().raw(),
                        b"",
                        self.expected_msg.as_bytes(),
                    )
                    .expect("mu");
                    assert_eq!(mu_got.as_slice(), mu_exp.as_slice());
                    let sig = self.key.sign(self.expected_msg.as_bytes()).expect("sign");
                    Ok(AwsHttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&serde_json::json!({
                            "KeyId": self.arn,
                            "Signature": STANDARD.encode(sig),
                            "SigningAlgorithm": "ML_DSA_SHAKE_256"
                        }))
                        .expect("resp"),
                    })
                }
                other => Err(AwsError::Protocol(format!("unexpected target {other}"))),
            }
        }
    }

    #[test]
    fn fqdn_validator_rejects_cloud_doc_numeric_and_accepts_customer_domain() {
        assert_eq!(
            validate_public_mirror_fqdn("mirror.pki.acme.net", false).expect("valid"),
            "mirror.pki.acme.net"
        );
        assert_eq!(
            validate_public_mirror_fqdn("mirror.pki.acme.net.", false).expect("single dot"),
            "mirror.pki.acme.net"
        );
        // Documentation domains allowed only with allow_documentation_domains=true
        assert!(validate_public_mirror_fqdn("mirror.pki.example.com", false).is_err());
        assert_eq!(
            validate_public_mirror_fqdn("mirror.pki.example.com", true).expect("doc opt-in"),
            "mirror.pki.example.com"
        );

        for bad in [
            "a12345.us-east-1.elb.amazonaws.com",
            "amazonaws.com",
            "foo.amazonaws.com",
            "foo.amazonaws.com.cn",
            "d1234.cloudfront.net",
            "abc.lambda-url.us-east-1.on.aws",
            "a123.awsglobalaccelerator.com",
            "mirror.pki.acme.net..",
            "127.1",
            "0x7f.1",
            "1.2.3",
            "https://mirror.pki.acme.net",
            "mirror.pki.acme.net:443",
            "*.pki.acme.net",
            "192.0.2.1",
            "MIRROR.acme.net",
            "localhost",
            "ca.local",
            "ca.internal",
            "ca.test",
            "ca.invalid",
            "ca.home.arpa",
        ] {
            assert!(
                validate_public_mirror_fqdn(bad, false).is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn ceremony_validates_keys_writes_pins_and_verifies_sign_selftest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca_key = MlDsaKey::generate(MlDsaLevel::L44).expect("ca");
        let op_key = MlDsaKey::generate(MlDsaLevel::L87).expect("op");
        let mir_key = MlDsaKey::generate(MlDsaLevel::L44).expect("mir");

        let ca_pin = sha256_hex(&ca_key.public_key().spki_der());
        let op_pin = sha256_hex(&op_key.public_key().spki_der());
        let mir_pin = sha256_hex(&mir_key.public_key().spki_der());

        let args = AwsKmsCeremonyArgs {
            public_mirror_fqdn: "mirror.pki.acme.net".to_owned(),
            ca_trust_anchor_id: "55555.1001".to_owned(),
            mirror_trust_anchor_id: "55555.1002".to_owned(),
            log_number: 1,
            allow_documentation_pen: false,
            aws_region: "us-east-1".to_owned(),
            ca_cosigner_kms_key: "arn:aws:kms:us-east-1:111122223333:key/ca".to_owned(),
            log_operator_kms_key: Some("arn:aws:kms:us-east-1:111122223333:key/op".to_owned()),
            mirror_cosigner_kms_key: Some("arn:aws:kms:us-east-1:111122223333:key/mir".to_owned()),
            kms_endpoint_url: None,
            kms_ca_bundle: None,
            timeout_secs: None,
            allow_static_env_credentials: false,
            verify_sign: true,
            out_dir: dir.path().to_path_buf(),
            force: false,
        };

        let ca_mock = Arc::new(CeremonyMockKms {
            arn: args.ca_cosigner_kms_key.clone(),
            key: ca_key,
            expected_msg:
                "arkavo-mtc-ceremony-selftest-v1:ca-cosigner:oid/1.3.6.1.4.1.55555.1001.0.1:mirror.pki.acme.net"
                    .to_owned(),
        });
        let op_mock = Arc::new(CeremonyMockKms {
            arn: args.log_operator_kms_key.clone().expect("op"),
            key: op_key,
            expected_msg:
                "arkavo-mtc-ceremony-selftest-v1:log-operator:oid/1.3.6.1.4.1.55555.1001.0.1:mirror.pki.acme.net"
                    .to_owned(),
        });
        let mir_mock = Arc::new(CeremonyMockKms {
            arn: args.mirror_cosigner_kms_key.clone().expect("mir"),
            key: mir_key,
            expected_msg:
                "arkavo-mtc-ceremony-selftest-v1:mirror-cosigner:oid/1.3.6.1.4.1.55555.1001.0.1:mirror.pki.acme.net"
                    .to_owned(),
        });

        let out = aws_kms_ceremony_with_clients(&args, |key_id| {
            let transport: Arc<dyn AwsJsonTransport> = if key_id.ends_with("/ca") {
                ca_mock.clone()
            } else if key_id.ends_with("/op") {
                op_mock.clone()
            } else {
                mir_mock.clone()
            };
            KmsClient::with_transport(key_id, transport)
                .map_err(|e| CtlError::Validation(e.to_string()))
        })
        .expect("ceremony");

        assert_eq!(
            out.log_prefix,
            "https://mirror.pki.acme.net/mtc/ca/55555.1001/1"
        );
        assert_eq!(out.roles.len(), 3);
        assert_eq!(out.roles[0].pinned_spki_sha256, ca_pin);
        assert_eq!(out.roles[1].pinned_spki_sha256, op_pin);
        assert_eq!(out.roles[2].pinned_spki_sha256, mir_pin);
        assert!(out.roles.iter().all(|r| r.sign_self_test_verified));
        assert!(dir.path().join("ceremony-pins.json").exists());
        assert!(dir.path().join("ca-cosigner.pub.pem").exists());
        assert!(dir.path().join("ca-cosigner.pub.raw").exists());
        assert!(dir.path().join("log-operator.pub.pem").exists());
        assert!(dir.path().join("mirror-cosigner.pub.pem").exists());
    }

    #[test]
    fn ceremony_refuses_shared_kms_key_between_ca_and_mirror() {
        let dir = tempfile::tempdir().expect("tempdir");
        let shared = Arc::new(CeremonyMockKms {
            arn: "arn:aws:kms:us-east-1:111122223333:key/shared".to_owned(),
            key: MlDsaKey::generate(MlDsaLevel::L44).expect("shared"),
            expected_msg: String::new(),
        });
        let args = AwsKmsCeremonyArgs {
            public_mirror_fqdn: "mirror.pki.acme.net".to_owned(),
            ca_trust_anchor_id: "55555.1001".to_owned(),
            mirror_trust_anchor_id: "55555.1002".to_owned(),
            log_number: 1,
            allow_documentation_pen: false,
            aws_region: "us-east-1".to_owned(),
            ca_cosigner_kms_key: shared.arn.clone(),
            log_operator_kms_key: None,
            mirror_cosigner_kms_key: Some(shared.arn.clone()),
            kms_endpoint_url: None,
            kms_ca_bundle: None,
            timeout_secs: None,
            allow_static_env_credentials: false,
            verify_sign: false,
            out_dir: dir.path().to_path_buf(),
            force: false,
        };
        let err = aws_kms_ceremony_with_clients(&args, |key_id| {
            KmsClient::with_transport(key_id, shared.clone())
                .map_err(|e| CtlError::Validation(e.to_string()))
        })
        .expect_err("shared key must be refused");
        assert!(matches!(err, CtlError::Signer(_)));
    }
}
