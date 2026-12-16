//! TOML configuration file schema (`--config <PATH>`) for `arkavo-ca`.
//!
//! All tables enforce `#[serde(deny_unknown_fields)]` so typos or obsolete keys
//! fail closed at startup. CLI flags override individual fields from the file.

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::fs_guard::{
    check_directories_above, check_open_file_metadata, check_parent_directory,
    is_file_on_readonly_mount,
};
use crate::hwm::HwmCommandConfig;
use crate::hwm_dynamodb::DynamoDbHwmConfig;
use crate::policy::{namespace_is_test, require_production_hwm};
use crate::signer::{AwsKmsConfig, KmsEnvelopeConfig, Pkcs11Config, SignerBackend};

/// Maximum TOML configuration file size accepted on startup.
const MAX_CONFIG_FILE_BYTES: usize = 256 * 1024;

/// Why a TOML configuration file could not be read or parsed.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Reading the configuration file failed.
    #[error("config file {path}: {source}")]
    Io {
        /// Path that failed to read.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// File exceeded [`MAX_CONFIG_FILE_BYTES`].
    #[error("config file exceeds maximum size")]
    TooLarge,
    /// Config file permissions or file type are unsafe (e.g., symlink or world-writable).
    #[error("unsafe config file permissions: {0}")]
    Permissions(&'static str),
    /// TOML syntax, type, or unknown-field error.
    #[error("invalid TOML configuration: {0}")]
    Toml(#[from] toml::de::Error),
}

/// One registered RA client entry (`[[ra_clients]]`) in TOML configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaClientFileConfig {
    /// Optional explicit COSE `kid`; defaults to SHA-256 SPKI key ID when omitted.
    #[serde(default)]
    pub kid: Option<String>,
    /// Path to the RA client's ML-DSA-87 SPKI PEM (`PUBLIC KEY`).
    pub spki: PathBuf,
    /// Allowed certificate profiles (e.g., `["mtc-tls-server"]`).
    #[serde(default)]
    pub profiles: Option<Vec<String>>,
    /// Allowed DNS namespace suffixes (e.g., `[".test"]`, `[".corp.internal"]`, `[".arkavo.net"]`).
    #[serde(default)]
    pub namespace_suffixes: Option<Vec<String>>,
    /// Allowed DCV methods (`http-01`, `dns-01`, `tls-alpn-01`).
    #[serde(default)]
    pub allowed_validation_methods: Option<Vec<String>>,
    /// Explicit opt-in allowing private enterprise suffixes (e.g., `.internal`, `.corp.internal`)
    /// without RFC 8659 public CAA lookups. Public suffixes still require fail-closed CAA.
    #[serde(default)]
    pub private_namespace: bool,
}

/// Top-level `arkavo-ca` TOML configuration file.
///
/// Every field is optional in the file so operators can combine a base TOML
/// file with CLI overrides; required runtime fields are validated after merging.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaFileConfig {
    /// Issuance log directory.
    #[serde(default)]
    pub log_dir: Option<PathBuf>,
    /// SQLite issuance index path (mode `0600`).
    #[serde(default)]
    pub sqlite: Option<PathBuf>,

    // --- Identity (#18) ---
    /// CA Trust Anchor ID (`RELATIVE-OID`, e.g. `54321.1001`).
    #[serde(default)]
    pub ca_trust_anchor_id: Option<String>,
    /// Mirror Trust Anchor ID (`RELATIVE-OID`, e.g. `54321.1002`).
    #[serde(default)]
    pub mirror_trust_anchor_id: Option<String>,
    /// Issuance log number (`1..=5`, default `1`).
    #[serde(default)]
    pub log_number: Option<u16>,
    /// Explicit opt-in required to run with documentation PEN `32473` outside `.test`.
    #[serde(default)]
    pub allow_documentation_pen: Option<bool>,
    /// Explicit opt-in required to run with `SignerBackend::Software` outside `.test`.
    #[serde(default)]
    pub allow_software_signer_in_production: Option<bool>,
    /// Unsafe opt-in to run outside `.test` without an external high-water mark.
    #[serde(default)]
    pub allow_missing_hwm_in_production: Option<bool>,
    /// HTTPS CA log prefix URL embedded in the CA certificate and trust bundle.
    #[serde(default)]
    pub log_prefix: Option<String>,
    /// Optional CA anchor `notBefore` Unix seconds (paired with `ca_not_after`).
    #[serde(default)]
    pub ca_not_before: Option<u64>,
    /// Optional CA anchor `notAfter` Unix seconds (paired with `ca_not_before`).
    #[serde(default)]
    pub ca_not_after: Option<u64>,

    // --- Signers (#21) ---
    /// CA cosigner backend (`software` | `pkcs11` | `kms-envelope` | `aws-kms`, default `software`).
    #[serde(default)]
    pub ca_cosigner_backend: Option<SignerBackend>,
    /// CA cosigner software PKCS#8 PEM path (mode `0600`, ML-DSA-44).
    #[serde(default)]
    pub ca_cosigner: Option<PathBuf>,
    /// CA cosigner PKCS#11 HSM configuration (when `ca_cosigner_backend = "pkcs11"`).
    #[serde(default)]
    pub ca_cosigner_pkcs11: Option<Pkcs11Config>,
    /// CA cosigner envelope-sealed key configuration (when `ca_cosigner_backend = "kms-envelope"`).
    #[serde(default)]
    pub ca_cosigner_envelope: Option<KmsEnvelopeConfig>,
    /// CA cosigner native AWS KMS ML-DSA-44 configuration (when `ca_cosigner_backend = "aws-kms"`).
    #[serde(default)]
    pub ca_cosigner_aws_kms: Option<AwsKmsConfig>,

    /// Optional log-operator / bundle signer backend (`software` | `pkcs11` | `kms-envelope` | `aws-kms`).
    #[serde(default, alias = "log_operator_backend")]
    pub bundle_signer_backend: Option<SignerBackend>,
    /// Optional log-operator / bundle signer software PKCS#8 PEM path (mode `0600`, ML-DSA-87).
    #[serde(default, alias = "log_operator")]
    pub bundle_signer: Option<PathBuf>,
    /// Optional log-operator PKCS#11 HSM configuration.
    #[serde(default, alias = "log_operator_pkcs11")]
    pub bundle_signer_pkcs11: Option<Pkcs11Config>,
    /// Optional log-operator envelope-sealed key configuration.
    #[serde(default, alias = "log_operator_envelope")]
    pub bundle_signer_envelope: Option<KmsEnvelopeConfig>,
    /// Optional log-operator native AWS KMS ML-DSA-87 configuration.
    #[serde(default, alias = "log_operator_aws_kms")]
    pub bundle_signer_aws_kms: Option<AwsKmsConfig>,

    /// Mirror cosigner SPKI PEM (`PUBLIC KEY`, ML-DSA-44).
    #[serde(default)]
    pub mirror_spki: Option<PathBuf>,

    // --- RA clients & namespaces (#20) ---
    /// Single-client shorthand RA COSE public key PEM (`PUBLIC KEY`, ML-DSA-87).
    #[serde(default)]
    pub ra_client_spki: Option<PathBuf>,
    /// Multi-RA client registrations (`[[ra_clients]]`).
    #[serde(default)]
    pub ra_clients: Option<Vec<RaClientFileConfig>>,
    /// Default single-client namespace suffix (default `.test`).
    #[serde(default)]
    pub ra_namespace_suffix: Option<String>,
    /// Explicit opt-in enabling private enterprise suffixes on CLI/default RA clients.
    #[serde(default)]
    pub allow_private_namespace: Option<bool>,
    /// Default allowed DCV methods (`http-01`, `dns-01`, `tls-alpn-01`).
    #[serde(default)]
    pub allow_dcv_method: Option<Vec<String>>,

    // --- Landmarks ---
    /// Periodic landmark allocation cadence in seconds (`0` disables automatic allocation).
    #[serde(default)]
    pub landmark_interval_secs: Option<u64>,
    /// Maximum active / rolling 7-day landmarks (`1..=220`).
    #[serde(default)]
    pub max_active_landmarks: Option<usize>,
    /// Permit testbed cadences where `landmark_interval_secs * max_active_landmarks < 7 days`.
    #[serde(default)]
    pub allow_short_landmark_interval: Option<bool>,

    // --- Listeners, TLS, Admin & Lifecycle (#19) ---
    /// Restricted mTLS API listen address (default `127.0.0.1:8445`).
    #[serde(default)]
    pub restricted_listen: Option<SocketAddr>,
    /// Public trust/landmarks listen address (default `127.0.0.1:8443`).
    #[serde(default)]
    pub public_listen: Option<SocketAddr>,
    /// Disable the in-process public trust/landmarks TLS listener completely so CA Core
    /// requires zero internet ingress (`public_cert` and `public_key` are not required).
    #[serde(default)]
    pub disable_public_listen: Option<bool>,
    /// Optional HTTPS public trust origin URL used in trust metadata when `disable_public_listen`
    /// is enabled (defaults to `log_prefix` when omitted).
    #[serde(default)]
    pub public_trust_origin: Option<String>,
    /// Optional directory where signed/public trust artifacts (`bundle.json`, `bundle.cose`,
    /// `mtc-ca.pem`, `landmarks`, `landmarks.cose`) are atomically exported on startup and
    /// landmark allocation for external CDN/object-storage/mirror pipelines.
    #[serde(default)]
    pub trust_export_dir: Option<PathBuf>,
    /// Optional HTTPS base URL to push signed/public trust artifacts out of CA Core over PQ-TLS
    /// (paired with `trust_publish_root`).
    #[serde(default)]
    pub trust_publish_url: Option<String>,
    /// PEM trust root for `trust_publish_url` (paired with `trust_publish_url`).
    #[serde(default)]
    pub trust_publish_root: Option<PathBuf>,
    /// Optional loopback/admin plain HTTP listen address exposing `/healthz`, `/readyz`, `/metrics`.
    #[serde(default)]
    pub admin_listen: Option<SocketAddr>,
    /// Restricted listener ML-DSA certificate chain PEM.
    #[serde(default)]
    pub restricted_cert: Option<PathBuf>,
    /// Restricted listener ML-DSA private key PEM (mode `0600`).
    #[serde(default)]
    pub restricted_key: Option<PathBuf>,
    /// Public listener ML-DSA certificate chain PEM.
    #[serde(default)]
    pub public_cert: Option<PathBuf>,
    /// Public listener ML-DSA private key PEM (mode `0600`).
    #[serde(default)]
    pub public_key: Option<PathBuf>,
    /// Dedicated client-auth trust root PEM for restricted mTLS.
    #[serde(default)]
    pub client_auth_root: Option<PathBuf>,
    /// Bounded graceful drain timeout on `SIGTERM`/`SIGINT` in seconds (default `15`).
    #[serde(default)]
    pub shutdown_timeout_secs: Option<u64>,
    /// Optional maximum mirror lag (`log_size - mirror_cosigned_size`) tolerated by `/readyz`.
    #[serde(default)]
    pub max_mirror_lag: Option<u64>,

    // --- Mirror & DR High-Water Mark (#24) ---
    /// HTTPS mirror submission base URL (paired with `mirror_root`).
    #[serde(default)]
    pub mirror_url: Option<String>,
    /// PEM trust root for `mirror_url` (paired with `mirror_url`).
    #[serde(default)]
    pub mirror_root: Option<PathBuf>,
    /// Optional ML-DSA client certificate chain PEM presented for PQ-mTLS to `mirror_url`
    /// (paired with `mirror_client_key`; must be issued by a dedicated mirror client-auth root,
    /// distinct from `client_auth_root` and `mirror_root`).
    #[serde(default)]
    pub mirror_client_cert: Option<PathBuf>,
    /// Optional ML-DSA client private key PEM (mode `0600`) paired with `mirror_client_cert`.
    #[serde(default)]
    pub mirror_client_key: Option<PathBuf>,
    /// Optional HTTPS mirror monitoring/public prefix URL (e.g., `https://mirror/mtc/ca/<id>/<log>`)
    /// checked on startup to detect disk rollback against `GET <url>/checkpoint`.
    #[serde(default)]
    pub mirror_monitor_url: Option<String>,
    /// Optional PEM trust root for `mirror_monitor_url` (falls back to `mirror_root` when omitted).
    #[serde(default)]
    pub mirror_monitor_root: Option<PathBuf>,
    /// Optional external file-backed fenced high-water mark path (must reside outside `log_dir`).
    #[serde(default)]
    pub hwm_file: Option<PathBuf>,
    /// Optional external CAS helper command for fenced high-water mark persistence
    /// (suitable for DynamoDB conditional writes, GCS generation preconditions, Azure Blob
    /// leases, or etcd transactions).
    #[serde(default)]
    pub hwm_command: Option<HwmCommandConfig>,
    /// Optional native Amazon DynamoDB fenced CAS high-water mark store (`[hwm_dynamodb]`).
    #[serde(default)]
    pub hwm_dynamodb: Option<DynamoDbHwmConfig>,

    // --- CAA ---
    /// Issuer domain accepted in RFC 8659 CAA `issue` properties.
    #[serde(default)]
    pub caa_issuer_domain: Option<String>,
    /// Recursive DNS resolvers (`IP` or `IP:PORT`) for CAA lookups.
    #[serde(default)]
    pub caa_dns_server: Option<Vec<String>>,
}

impl CaFileConfig {
    /// Parses a TOML string with strict unknown-field rejection.
    ///
    /// # Errors
    ///
    /// Fails if the TOML is invalid or contains any unknown key.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(text)?)
    }

    /// Reads and parses a TOML configuration file from disk.
    ///
    /// Opens with `O_NOFOLLOW` on Unix to avoid symlink TOCTOU, and refuses
    /// non-regular files as well as group- or world-writable config files.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be read, has unsafe permissions, exceeds
    /// [`MAX_CONFIG_FILE_BYTES`], or fails strict TOML deserialization.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::load_inner(path, false)
    }

    /// Reads and parses a TOML config file while permitting files owned by the
    /// current non-root user (still refusing `mode & 0o222 != 0` and symlinks).
    /// Intended strictly for non-root test harnesses.
    #[doc(hidden)]
    pub fn load_allowing_self_owned_for_tests(path: &Path) -> Result<Self, ConfigError> {
        Self::load_inner(path, true)
    }

    fn load_inner(path: &Path, allow_self_owned: bool) -> Result<Self, ConfigError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let meta = file.metadata().map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        check_open_file_metadata(&meta, false, false, true)
            .map_err(|err| ConfigError::Permissions(err.message()))?;
        if meta.len() > MAX_CONFIG_FILE_BYTES as u64 {
            return Err(ConfigError::TooLarge);
        }
        let mut bytes = Vec::with_capacity(
            usize::try_from(meta.len())
                .unwrap_or(MAX_CONFIG_FILE_BYTES)
                .min(MAX_CONFIG_FILE_BYTES),
        );
        file.take((MAX_CONFIG_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|source| ConfigError::Io {
                path: path.display().to_string(),
                source,
            })?;
        if bytes.len() > MAX_CONFIG_FILE_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let text = String::from_utf8(bytes).map_err(|_| ConfigError::Io {
            path: path.display().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "config is not UTF-8"),
        })?;
        let parsed = Self::from_toml_str(&text)?;
        // For every production setup (see `requires_hardened_config`), additionally refuse
        // config files and parent directories owned by or writable by the unprivileged CA
        // user so a compromised CA process cannot redirect HWM/KMS endpoints, rewrite helper
        // commands or modules, or add RA clients before restart. On a Linux kernel-enforced
        // read-only mount (`ro` in `/proc/self/mountinfo`, e.g. ECS Fargate `ReadOnly: true`
        // config volume staged by an initContainer), the kernel enforces EROFS on writes,
        // chmod, unlink, and rename even for the file owner.
        if parsed.requires_hardened_config() {
            let readonly_mount = is_file_on_readonly_mount(path, &meta);
            check_parent_directory(path, true, allow_self_owned || readonly_mount)
                .map_err(|err| ConfigError::Permissions(err.message()))?;
            check_open_file_metadata(&meta, false, !readonly_mount, allow_self_owned)
                .map_err(|err| ConfigError::Permissions(err.message()))?;
            if !allow_self_owned {
                check_directories_above(path)
                    .map_err(|err| ConfigError::Permissions(err.message()))?;
            }
        }
        Ok(parsed)
    }

    /// Applies [`require_production_hwm`] to this file alone, for offline checks.
    /// Command-line overrides are not visible here.
    ///
    /// # Errors
    /// Returns the error `arkavo-ca` would give at startup.
    pub fn require_production_hwm(&self) -> Result<(), &'static str> {
        let issues_outside_test = self
            .ra_clients
            .iter()
            .flatten()
            .filter_map(|client| client.namespace_suffixes.as_ref())
            .flatten()
            .chain(&self.ra_namespace_suffix)
            .any(|suffix| !namespace_is_test(suffix));
        require_production_hwm(
            issues_outside_test,
            self.hwm_file.is_some() || self.hwm_command.is_some() || self.hwm_dynamodb.is_some(),
            self.allow_missing_hwm_in_production.unwrap_or(false),
        )
    }

    /// Returns `true` if this configuration invokes any external helper command
    /// (`kms_command` or `hwm_command`).
    #[must_use]
    pub fn uses_external_commands(&self) -> bool {
        self.ca_cosigner_envelope
            .as_ref()
            .is_some_and(|env| env.kms_command.is_some())
            || self
                .bundle_signer_envelope
                .as_ref()
                .is_some_and(|env| env.kms_command.is_some())
            || self.hwm_command.is_some()
    }

    /// Returns `true` for every file that names a namespace outside `.test`, and for a
    /// `.test` file that runs a helper, loads a PKCS#11 module, or uses AWS. Changing one
    /// could redirect signing or rollback protection, run other code in or beside the CA,
    /// or add an RA client for a real namespace.
    #[must_use]
    pub fn requires_hardened_config(&self) -> bool {
        self.issues_outside_test()
            || self.uses_external_commands()
            || self.hwm_dynamodb.is_some()
            || self.ca_cosigner_aws_kms.is_some()
            || self.bundle_signer_aws_kms.is_some()
            || self.ca_cosigner_pkcs11.is_some()
            || self.bundle_signer_pkcs11.is_some()
    }

    /// Returns `true` if this file names a namespace outside `.test`.
    #[must_use]
    pub fn issues_outside_test(&self) -> bool {
        self.ra_clients
            .iter()
            .flatten()
            .flat_map(|client| client.namespace_suffixes.iter().flatten())
            .chain(&self.ra_namespace_suffix)
            .any(|suffix| !namespace_is_test(suffix))
    }

    /// Public keys and CA roots that decide whom the CA trusts, each with its setting.
    /// Outside `.test`, they need the same protection as this file: whoever replaces an
    /// RA client key can request certificates after the next restart.
    #[must_use]
    pub fn trust_files(&self) -> Vec<(&'static str, &Path)> {
        let ra_clients = self.ra_clients.iter().flatten().map(|ra| &ra.spki);
        ra_clients
            .map(|path| ("ra_clients.spki", path))
            .chain(
                [
                    ("ra_client_spki", &self.ra_client_spki),
                    ("client_auth_root", &self.client_auth_root),
                    ("mirror_spki", &self.mirror_spki),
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn file_outside_test_requires_a_high_water_mark() {
        let check = |toml: &str| {
            CaFileConfig::from_toml_str(toml)
                .expect("toml")
                .require_production_hwm()
        };
        let default_suffix = "ra_namespace_suffix = \".example.net\"\n";
        let client = "[[ra_clients]]\nspki = \"/ra.pem\"\nnamespace_suffixes = [\".lab.test\", \".example.net\"]\n";
        for outside in [default_suffix, client] {
            let error = check(outside).expect_err("missing mark");
            assert!(error.contains("high-water mark"), "{error}");
            check(&format!("hwm_file = \"/hwm/ca.json\"\n{outside}")).expect("file mark");
            check(&format!(
                "allow_missing_hwm_in_production = true\n{outside}"
            ))
            .expect("unsafe opt-in");
        }
        check("").expect("default .test namespace");
        check("ra_namespace_suffix = \".lab.test\"\n").expect(".test namespace");
    }

    #[test]
    fn parses_full_production_toml_config() {
        let toml = r#"
log_dir = "/var/lib/arkavo-ca/log"
sqlite = "/var/lib/arkavo-ca/index.sqlite"
ca_trust_anchor_id = "54321.1001"
mirror_trust_anchor_id = "54321.1002"
log_number = 2
ca_cosigner_backend = "kms-envelope"
mirror_spki = "/etc/arkavo-ca/mirror.spki.pem"
restricted_listen = "127.0.0.1:8445"
public_listen = "127.0.0.1:8443"
admin_listen = "127.0.0.1:9100"
restricted_cert = "/etc/arkavo-ca/restricted.pem"
restricted_key = "/etc/arkavo-ca/restricted.key"
public_cert = "/etc/arkavo-ca/public.pem"
public_key = "/etc/arkavo-ca/public.key"
client_auth_root = "/etc/arkavo-ca/client-root.pem"
shutdown_timeout_secs = 20
max_mirror_lag = 10

[ca_cosigner_envelope]
envelope_path = "/etc/arkavo-ca/cosigner.sealed.json"
passphrase_file = "/run/secrets/cosigner.pass"

[[ra_clients]]
kid = "ra-us-east"
spki = "/etc/arkavo-ca/ra-east.spki.pem"
namespace_suffixes = [".corp.internal"]
private_namespace = true
allowed_validation_methods = ["dns-01", "http-01"]

[[ra_clients]]
kid = "ra-eu-west"
spki = "/etc/arkavo-ca/ra-west.spki.pem"
namespace_suffixes = [".arkavo.net"]
"#;
        let cfg = CaFileConfig::from_toml_str(toml).expect("valid toml");
        assert_eq!(cfg.ca_trust_anchor_id.as_deref(), Some("54321.1001"));
        assert_eq!(cfg.log_number, Some(2));
        assert_eq!(cfg.ca_cosigner_backend, Some(SignerBackend::KmsEnvelope));
        assert_eq!(
            cfg.admin_listen.map(|a| a.to_string()).as_deref(),
            Some("127.0.0.1:9100")
        );
        assert_eq!(cfg.shutdown_timeout_secs, Some(20));
        assert_eq!(cfg.max_mirror_lag, Some(10));
        let clients = cfg.ra_clients.expect("ra_clients");
        assert_eq!(clients.len(), 2);
        assert_eq!(clients[0].kid.as_deref(), Some("ra-us-east"));
        assert!(clients[0].private_namespace);
        assert_eq!(clients[1].kid.as_deref(), Some("ra-eu-west"));
        assert!(!clients[1].private_namespace);
    }

    #[test]
    fn rejects_unknown_fields_strictly() {
        let bad = r#"
log_dir = "/tmp/log"
typo_field = true
"#;
        assert!(CaFileConfig::from_toml_str(bad).is_err());

        let bad_ra = r#"
[[ra_clients]]
spki = "/tmp/ra.spki.pem"
extra_unknown = 123
"#;
        assert!(CaFileConfig::from_toml_str(bad_ra).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_world_writable_and_group_writable_exec_configs() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().expect("tempdir");

        // 1. World-writable config refused.
        let world_cfg = dir.path().join("world.toml");
        std::fs::write(&world_cfg, "log_number = 1\n").expect("write");
        std::fs::set_permissions(&world_cfg, std::fs::Permissions::from_mode(0o666))
            .expect("chmod");
        assert!(matches!(
            CaFileConfig::load(&world_cfg),
            Err(ConfigError::Permissions(_))
        ));

        // 2. Symlink config refused (O_NOFOLLOW).
        let ok_cfg = dir.path().join("ok.toml");
        std::fs::write(&ok_cfg, "log_number = 1\n").expect("write");
        std::fs::set_permissions(&ok_cfg, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        assert!(CaFileConfig::load(&ok_cfg).is_ok());
        let link_cfg = dir.path().join("link.toml");
        symlink(&ok_cfg, &link_cfg).expect("symlink");
        assert!(CaFileConfig::load(&link_cfg).is_err());

        // 3. Config with kms_command: strict load refuses self-owned (even 0440) because
        //    the owner could chmod u+w or rename in its own dir; test-mode load refuses
        //    0660/0640 and accepts 0440.
        let exec_cfg = dir.path().join("exec.toml");
        std::fs::write(
            &exec_cfg,
            r#"
[ca_cosigner_envelope]
envelope_path = "/etc/ca/cosigner.sealed.json"
kms_command = "/usr/local/bin/kms-decrypt"
"#,
        )
        .expect("write");
        assert!(
            CaFileConfig::from_toml_str("log_number = 1\nhwm_file = \"/hwm/mark\"\n")
                .is_ok_and(|cfg| !cfg.requires_hardened_config()),
            "a .test CA with software keys may use a file its own user can change"
        );
        for bad_mode in [0o660, 0o640, 0o440] {
            std::fs::set_permissions(&exec_cfg, std::fs::Permissions::from_mode(bad_mode))
                .expect("chmod");
            assert!(
                matches!(
                    CaFileConfig::load(&exec_cfg),
                    Err(ConfigError::Permissions(_))
                ),
                "strict load must refuse self-owned exec config at mode {bad_mode:04o}"
            );
        }
        std::fs::set_permissions(&exec_cfg, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        assert!(matches!(
            CaFileConfig::load_allowing_self_owned_for_tests(&exec_cfg),
            Err(ConfigError::Permissions(_))
        ));
        std::fs::set_permissions(&exec_cfg, std::fs::Permissions::from_mode(0o440)).expect("chmod");
        assert!(CaFileConfig::load_allowing_self_owned_for_tests(&exec_cfg).is_ok());
    }

    #[test]
    fn every_production_setup_requires_a_hardened_file() {
        let pkcs11 = "module_path = \"/opt/pkcs11/lib.so\"\nkey_label = \"ca\"\n";
        let kms = format!(
            "region = \"us-east-1\"\nkey_id = \"key\"\npinned_spki_sha256 = \"{}\"\n",
            "a".repeat(64)
        );
        let client = |suffix: &str| {
            format!("[[ra_clients]]\nspki = \"/ra.pem\"\nnamespace_suffixes = [\"{suffix}\"]\n")
        };
        for (toml, required) in [
            (String::new(), false),
            ("ra_namespace_suffix = \".lab.test\"\n".to_owned(), false),
            (client(".lab.test"), false),
            (
                "ra_namespace_suffix = \".corp.internal\"\n".to_owned(),
                true,
            ),
            (client(".lab.test") + &client(".arkavo.net"), true),
            (format!("[ca_cosigner_pkcs11]\n{pkcs11}"), true),
            (format!("[bundle_signer_pkcs11]\n{pkcs11}"), true),
            (format!("[ca_cosigner_aws_kms]\n{kms}"), true),
            (format!("[bundle_signer_aws_kms]\n{kms}"), true),
        ] {
            let cfg = CaFileConfig::from_toml_str(&toml).expect("valid toml");
            assert_eq!(cfg.requires_hardened_config(), required, "{toml}");
        }
    }

    #[test]
    fn every_key_and_root_the_ca_trusts_is_listed() {
        let settings = [
            "ra_client_spki",
            "client_auth_root",
            "mirror_spki",
            "mirror_root",
            "mirror_monitor_root",
            "trust_publish_root",
        ];
        let toml: String = settings.map(|s| format!("{s} = \"/{s}\"\n")).concat();
        let client = |path: &str| {
            format!("[[ra_clients]]\nspki = \"{path}\"\nnamespace_suffixes = [\".lab.test\"]\n")
        };
        let cfg = CaFileConfig::from_toml_str(&(toml + &client("/east") + &client("/west")))
            .expect("valid toml");
        let mut expected = vec!["/east".to_owned(), "/west".to_owned()];
        expected.extend(settings.map(|s| format!("/{s}")));
        let listed: Vec<String> = cfg
            .trust_files()
            .iter()
            .map(|(_, path)| path.display().to_string())
            .collect();
        assert_eq!(listed, expected);
    }

    #[test]
    fn parses_aws_kms_and_dynamodb_hwm_tables_and_rejects_unknown_fields() {
        let pin_ca = "a".repeat(64);
        let pin_op = "b".repeat(64);
        let toml_text = format!(
            r#"
ca_trust_anchor_id = "55555.1001"
mirror_trust_anchor_id = "55555.1002"
ca_cosigner_backend = "aws-kms"
bundle_signer_backend = "aws-kms"

[ca_cosigner_aws_kms]
region = "us-east-1"
key_id = "arn:aws:kms:us-east-1:111122223333:key/ca"
pinned_spki_sha256 = "{pin_ca}"
endpoint_url = "https://vpce-1234.kms.us-east-1.vpce.amazonaws.com"

[bundle_signer_aws_kms]
region = "us-east-1"
key_id = "arn:aws:kms:us-east-1:111122223333:key/op"
pinned_spki_sha256 = "{pin_op}"

[hwm_dynamodb]
region = "us-east-1"
table_name = "mtc-ca-hwm"
endpoint_url = "https://vpce-5678.dynamodb.us-east-1.vpce.amazonaws.com"
timeout_secs = 10
"#
        );
        let cfg = CaFileConfig::from_toml_str(&toml_text).expect("parse aws toml");
        assert!(cfg.requires_hardened_config());
        assert_eq!(cfg.ca_cosigner_backend, Some(SignerBackend::AwsKms));
        assert_eq!(cfg.bundle_signer_backend, Some(SignerBackend::AwsKms));
        assert_eq!(
            cfg.hwm_dynamodb.as_ref().expect("hwm").table_name,
            "mtc-ca-hwm"
        );
        assert_eq!(
            cfg.hwm_dynamodb
                .as_ref()
                .expect("hwm")
                .endpoint_url
                .as_deref(),
            Some("https://vpce-5678.dynamodb.us-east-1.vpce.amazonaws.com")
        );

        let bad_toml = format!(
            r#"
[ca_cosigner_aws_kms]
region = "us-east-1"
key_id = "arn:aws:kms:us-east-1:111122223333:key/ca"
pinned_spki_sha256 = "{pin_ca}"
bogus_field = true
"#
        );
        assert!(CaFileConfig::from_toml_str(&bad_toml).is_err());
    }
}
