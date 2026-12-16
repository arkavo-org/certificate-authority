//! `arkavo-mtc-ctl`: production & Marketplace first-boot bootstrap and key-ceremony CLI.

use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use arkavo_ca::SignerRole;
use arkavo_mtc_ctl::{
    AwsKmsCeremonyArgs, CtlError, KeygenRole, KmsWrapCommandConfig, ServiceCertRole,
    VerifyWiringArgs, aws_kms_ceremony, init_internal_pki, issue_service_cert, keygen,
    seal_key_with_kms, stage_keys, stage_keys_from_env_json, verify_wiring,
};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "arkavo-mtc-ctl",
    about = "Bootstrap and key-ceremony CLI for Arkavo MTC PKI (arkavo-ca, arkavo-ra, activity-mtcd)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a role-bound ML-DSA private key (mode 0600, O_NOFOLLOW) and matching SPKI PEM.
    Keygen {
        /// Cryptographic role: ca-cosigner | log-operator | mirror-cosigner | ra-cose.
        #[arg(long)]
        role: String,
        /// Output path for PKCS#8 PEM private key (mode 0600).
        #[arg(long)]
        private_out: PathBuf,
        /// Output path for SPKI PEM public key.
        #[arg(long)]
        public_out: PathBuf,
        /// Optional output path for raw public key bytes (e.g., activity-mtcd --ca-public).
        #[arg(long)]
        raw_public_out: Option<PathBuf>,
        /// Optional output path for raw 32-byte seed (mode 0600; mirror-cosigner only).
        #[arg(long)]
        seed_out: Option<PathBuf>,
        /// Permit overwriting existing output files.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Generate two distinct ML-DSA-87 internal TLS roots: server-root and client-auth-root.
    InitInternalPki {
        /// Directory where server-root.{pem,key} and client-auth-root.{pem,key} are written.
        #[arg(long)]
        out_dir: PathBuf,
        /// Root CA validity period in days (default 3650).
        #[arg(long, default_value_t = 3650)]
        validity_days: u32,
        /// Common Name for the server-auth internal root CA.
        #[arg(long, default_value = "arkavo-mtc-internal-server-root")]
        server_cn: String,
        /// Common Name for the client-auth internal root CA.
        #[arg(long, default_value = "arkavo-mtc-internal-client-auth-root")]
        client_cn: String,
        /// Permit overwriting existing root files.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Issue a short-lived ML-DSA-65 TLS server or client leaf certificate with strict EKU.
    IssueServiceCert {
        /// Internal root CA certificate PEM path.
        #[arg(long)]
        ca_cert: PathBuf,
        /// Internal root CA private key PEM path (mode 0600).
        #[arg(long)]
        ca_key: PathBuf,
        /// Leaf certificate role: server (serverAuth only) | client (clientAuth only).
        #[arg(long)]
        role: String,
        /// Subject Common Name.
        #[arg(long)]
        cn: String,
        /// DNS SubjectAltName (repeatable).
        #[arg(long = "san-dns")]
        san_dns: Vec<String>,
        /// IP SubjectAltName (repeatable).
        #[arg(long = "san-ip")]
        san_ip: Vec<IpAddr>,
        /// Output path for leaf certificate PEM.
        #[arg(long)]
        cert_out: PathBuf,
        /// Output path for leaf private key PEM (mode 0600).
        #[arg(long)]
        key_out: PathBuf,
        /// Certificate lifetime in hours (default 168 = 7 days).
        #[arg(long, default_value_t = 168)]
        validity_hours: u32,
        /// Permit overwriting existing cert/key files (for automated rotation).
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Seal a 0600 PKCS#8 ML-DSA private key into a 0600 kms-envelope JSON file.
    SealKey {
        /// Signer role: ca-cosigner | log-operator.
        #[arg(long)]
        role: String,
        /// Input 0600 PKCS#8 PEM private key path.
        #[arg(long)]
        key_in: PathBuf,
        /// Output 0600 sealed envelope JSON path.
        #[arg(long)]
        envelope_out: PathBuf,
        /// Optional 0600 passphrase file (PBKDF2-HMAC-SHA256 + AES-256-GCM).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Optional 0600 32-byte raw or base64 local KEK file (AES-256-GCM DEK wrap).
        #[arg(long)]
        kek_file: Option<PathBuf>,
        /// Optional absolute path to external KMS wrap helper binary (receives 32-byte DEK on stdin).
        #[arg(long)]
        kms_wrap_command: Option<PathBuf>,
        /// Arguments passed to `--kms-wrap-command` (repeatable).
        #[arg(long = "kms-wrap-arg")]
        kms_wrap_arg: Vec<String>,
        /// Whether `--kms-wrap-command` writes standard base64 wrapped DEK to stdout.
        #[arg(long, default_value_t = false)]
        kms_base64_output: bool,
        /// KMS key identifier (required with --kek-file or --kms-wrap-command).
        #[arg(long)]
        kms_key_id: Option<String>,
        /// Permit overwriting an existing envelope file.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Offline preflight verification of pairwise SPKI distinctness, ML-DSA levels, and 0600 permissions.
    VerifyWiring {
        /// Optional arkavo-ca TOML configuration file to verify.
        #[arg(long)]
        ca_config: Option<PathBuf>,
        /// CA cosigner private key PEM (0600, ML-DSA-44).
        #[arg(long)]
        ca_cosigner: Option<PathBuf>,
        /// CA cosigner SPKI PEM (ML-DSA-44).
        #[arg(long)]
        ca_cosigner_spki: Option<PathBuf>,
        /// Log operator private key PEM (0600, ML-DSA-87).
        #[arg(long)]
        log_operator: Option<PathBuf>,
        /// Log operator SPKI PEM (ML-DSA-87).
        #[arg(long)]
        log_operator_spki: Option<PathBuf>,
        /// Mirror cosigner SPKI PEM (ML-DSA-44).
        #[arg(long)]
        mirror_spki: Option<PathBuf>,
        /// Mirror cosigner private key PEM (0600, ML-DSA-44).
        #[arg(long)]
        mirror_cosigner: Option<PathBuf>,
        /// Registered RA COSE client SPKI PEM (ML-DSA-87, repeatable).
        #[arg(long = "ra-client-spki")]
        ra_client_spki: Vec<PathBuf>,
        /// Internal server-auth root CA certificate PEM (ML-DSA-87).
        #[arg(long)]
        server_root: Option<PathBuf>,
        /// Internal client-auth root CA certificate PEM (ML-DSA-87).
        #[arg(long)]
        client_auth_root: Option<PathBuf>,
        /// Dedicated CA-to-mirror client-auth root CA certificate PEM (ML-DSA-87).
        #[arg(long)]
        mirror_client_auth_root: Option<PathBuf>,
        /// Service TLS leaf certificate PEM (repeatable).
        #[arg(long = "service-cert")]
        service_cert: Vec<PathBuf>,
        /// Service TLS private key PEM (0600, repeatable).
        #[arg(long = "service-key")]
        service_key: Vec<PathBuf>,
        /// Namespace suffix passed to arkavo-ca as --ra-namespace-suffix (repeatable). One
        /// outside .test applies the CA's checks on the files it trusts.
        #[arg(long = "ra-namespace-suffix")]
        ra_namespace_suffix: Vec<String>,
    },
    /// Copy mounted Secret files or ECS Secrets Manager JSON bundles into exact 0600 non-symlink files.
    StageKeys {
        /// Source directory containing mounted Kubernetes Secret files (mutually exclusive with `--from-env-json`).
        #[arg(
            long,
            conflicts_with = "from_env_json",
            required_unless_present = "from_env_json"
        )]
        src: Option<PathBuf>,
        /// Environment variable containing a JSON secret bundle (ECS Fargate Secrets Manager mode).
        #[arg(long, conflicts_with = "src", required_unless_present = "src")]
        from_env_json: Option<String>,
        /// Destination directory for staged key files (tmpfs emptyDir on K8s or ephemeral volume on Fargate).
        #[arg(long)]
        dst: PathBuf,
        /// Optional destination directory for staged config files (`config` section of `--from-env-json`).
        #[arg(long, requires = "from_env_json")]
        config_dst: Option<PathBuf>,
        /// Require `--dst` (and `--config-dst`) to reside on a Linux `tmpfs`/`ramfs` mount (`/proc/self/mountinfo`).
        #[arg(long, default_value_t = false)]
        require_tmpfs: bool,
        /// Permit replacing existing regular destination files (still refuses symlinks).
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Run an AWS KMS ML-DSA key ceremony, validating FQDN/Trust Anchor IDs and writing SPKI pins.
    Ceremony {
        /// Customer-owned public mirror FQDN baked into `--log-prefix` (never `*.elb.amazonaws.com`).
        #[arg(long)]
        public_mirror_fqdn: String,
        /// CA Trust Anchor ID (`RELATIVE-OID`, e.g., `55555.1001`).
        #[arg(long)]
        ca_trust_anchor_id: String,
        /// Mirror Trust Anchor ID (`RELATIVE-OID`, e.g., `55555.1002`).
        #[arg(long)]
        mirror_trust_anchor_id: String,
        /// Issuance log number (`1..=5`, default `1`).
        #[arg(long, default_value_t = 1)]
        log_number: u16,
        /// Explicit opt-in permitting documentation PEN `32473.*` for eval/dev only.
        #[arg(long, default_value_t = false)]
        allow_documentation_pen: bool,
        /// AWS region (e.g., `us-east-1`).
        #[arg(long)]
        aws_region: String,
        /// AWS KMS Key ARN/ID for `ca-cosigner` (`ML_DSA_44`).
        #[arg(long)]
        ca_cosigner_kms_key: String,
        /// Optional AWS KMS Key ARN/ID for `log-operator` (`ML_DSA_87`).
        #[arg(long)]
        log_operator_kms_key: Option<String>,
        /// Optional AWS KMS Key ARN/ID for `mirror-cosigner` (`ML_DSA_44`).
        #[arg(long)]
        mirror_cosigner_kms_key: Option<String>,
        /// Optional explicit HTTPS KMS endpoint URL (e.g., Interface VPC Endpoint).
        #[arg(long)]
        kms_endpoint_url: Option<String>,
        /// Optional custom PEM CA bundle overriding embedded Amazon Trust Services roots.
        #[arg(long)]
        kms_ca_bundle: Option<PathBuf>,
        /// Optional KMS timeout in seconds (default `15`).
        #[arg(long)]
        timeout_secs: Option<u64>,
        /// Allow static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` env vars when Pod Identity is absent.
        #[arg(long, default_value_t = false)]
        allow_static_env_credentials: bool,
        /// Skip the live `EXTERNAL_MU` signing + local verification self-test (NOT recommended).
        #[arg(long, default_value_t = false)]
        skip_verify_sign: bool,
        /// Output directory for SPKI PEMs, raw pubkeys, and `ceremony-pins.json`.
        #[arg(long)]
        out_dir: PathBuf,
        /// Permit overwriting existing ceremony output files.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<String, CtlError> {
    match cli.command {
        Command::Keygen {
            role,
            private_out,
            public_out,
            raw_public_out,
            seed_out,
            force,
        } => {
            let parsed_role = KeygenRole::parse(&role).ok_or_else(|| {
                CtlError::Validation(
                    "role must be one of ca-cosigner, log-operator, mirror-cosigner, ra-cose"
                        .to_owned(),
                )
            })?;
            let out = keygen(
                parsed_role,
                &private_out,
                &public_out,
                raw_public_out.as_deref(),
                seed_out.as_deref(),
                force,
            )?;
            to_json(&out)
        }
        Command::InitInternalPki {
            out_dir,
            validity_days,
            server_cn,
            client_cn,
            force,
        } => {
            let out = init_internal_pki(&out_dir, validity_days, &server_cn, &client_cn, force)?;
            to_json(&out)
        }
        Command::IssueServiceCert {
            ca_cert,
            ca_key,
            role,
            cn,
            san_dns,
            san_ip,
            cert_out,
            key_out,
            validity_hours,
            force,
        } => {
            let parsed_role = ServiceCertRole::parse(&role)
                .ok_or_else(|| CtlError::Validation("role must be server or client".to_owned()))?;
            let out = issue_service_cert(
                &ca_cert,
                &ca_key,
                parsed_role,
                &cn,
                &san_dns,
                &san_ip,
                &cert_out,
                &key_out,
                validity_hours,
                force,
            )?;
            to_json(&out)
        }
        Command::SealKey {
            role,
            key_in,
            envelope_out,
            passphrase_file,
            kek_file,
            kms_wrap_command,
            kms_wrap_arg,
            kms_base64_output,
            kms_key_id,
            force,
        } => {
            let signer_role = match role.as_str() {
                "ca-cosigner" => SignerRole::CaCosigner,
                "log-operator" => SignerRole::LogOperator,
                _ => {
                    return Err(CtlError::Validation(
                        "role must be ca-cosigner or log-operator".to_owned(),
                    ));
                }
            };
            let kms_wrap = kms_wrap_command
                .as_deref()
                .map(|program| KmsWrapCommandConfig {
                    program,
                    args: &kms_wrap_arg,
                    base64_output: kms_base64_output,
                });
            let key_id = seal_key_with_kms(
                signer_role,
                &key_in,
                &envelope_out,
                passphrase_file.as_deref(),
                kek_file.as_deref(),
                kms_wrap.as_ref(),
                kms_key_id.as_deref(),
                force,
            )?;
            to_json(&serde_json::json!({
                "role": signer_role.to_string(),
                "key_id": key_id,
                "envelope_out": envelope_out.display().to_string(),
            }))
        }
        Command::VerifyWiring {
            ca_config,
            ca_cosigner,
            ca_cosigner_spki,
            log_operator,
            log_operator_spki,
            mirror_spki,
            mirror_cosigner,
            ra_client_spki,
            server_root,
            client_auth_root,
            mirror_client_auth_root,
            service_cert,
            service_key,
            ra_namespace_suffix,
        } => {
            let report = verify_wiring(&VerifyWiringArgs {
                ca_config,
                ca_cosigner,
                ca_cosigner_spki,
                log_operator,
                log_operator_spki,
                mirror_spki,
                mirror_cosigner,
                ra_client_spkis: ra_client_spki,
                server_root,
                client_auth_root,
                mirror_client_auth_root,
                service_certs: service_cert,
                service_keys: service_key,
                ra_namespace_suffixes: ra_namespace_suffix,
            })?;
            to_json(&report)
        }
        Command::StageKeys {
            src,
            from_env_json,
            dst,
            config_dst,
            require_tmpfs,
            force,
        } => {
            let out = match (src, from_env_json) {
                (Some(src_dir), None) => stage_keys(&src_dir, &dst, require_tmpfs, force)?,
                (None, Some(env_var)) => stage_keys_from_env_json(
                    &env_var,
                    &dst,
                    config_dst.as_deref(),
                    require_tmpfs,
                    force,
                )?,
                _ => {
                    return Err(CtlError::Validation(
                        "stage-keys requires exactly one of --src or --from-env-json".to_owned(),
                    ));
                }
            };
            to_json(&out)
        }
        Command::Ceremony {
            public_mirror_fqdn,
            ca_trust_anchor_id,
            mirror_trust_anchor_id,
            log_number,
            allow_documentation_pen,
            aws_region,
            ca_cosigner_kms_key,
            log_operator_kms_key,
            mirror_cosigner_kms_key,
            kms_endpoint_url,
            kms_ca_bundle,
            timeout_secs,
            allow_static_env_credentials,
            skip_verify_sign,
            out_dir,
            force,
        } => {
            let out = aws_kms_ceremony(&AwsKmsCeremonyArgs {
                public_mirror_fqdn,
                ca_trust_anchor_id,
                mirror_trust_anchor_id,
                log_number,
                allow_documentation_pen,
                aws_region,
                ca_cosigner_kms_key,
                log_operator_kms_key,
                mirror_cosigner_kms_key,
                kms_endpoint_url,
                kms_ca_bundle,
                timeout_secs,
                allow_static_env_credentials,
                verify_sign: !skip_verify_sign,
                out_dir,
                force,
            })?;
            to_json(&out)
        }
    }
}

fn to_json(val: &impl serde::Serialize) -> Result<String, CtlError> {
    serde_json::to_string_pretty(val)
        .map_err(|_| CtlError::Validation("JSON output encoding failed".to_owned()))
}
