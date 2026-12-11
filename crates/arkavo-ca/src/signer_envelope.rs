//! Envelope-sealed ML-DSA signer backend (`kms-envelope`).
//!
//! **Security model:** `kms-envelope` implements **KMS-wrapped in-memory software
//! signing**, NOT remote HSM signing. It protects the PKCS#8 ML-DSA private key
//! at rest using AES-256-GCM with domain-separated AAD binding `(role, algorithm,
//! key_id)`. On startup, the Data Encryption Key (DEK) is derived from a `0600`
//! passphrase file via PBKDF2-HMAC-SHA256 or unwrapped via [`KeyUnwrapper`], and
//! the decrypted ML-DSA private key is held in CA process memory for local signing
//! (with transient PKCS#8 buffers wrapped in [`zeroize::Zeroizing`]). Deployments
//! requiring non-exportable hardware signing must use the `pkcs11` HSM backend.

use std::fmt;
use std::io::{Read as _, Write as _};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use arkavo_ca_api::keys::{read_private_file_bytes, write_private_file};
use arkavo_ca_api::{MlDsaKey, MlDsaLevel, MlDsaPublicKey};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::pbkdf2;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::fs_guard::{FileGuardPolicy, check_hardened_file_with_policy};
use crate::signer::{Signer, SignerBackend, SignerError, SignerRole};

/// Envelope schema version.
pub const SEALED_KEY_VERSION: u32 = 1;
/// Domain-separation prefix bound into AES-256-GCM AAD for PKCS#8 sealing.
pub const SEALED_KEY_AAD_PREFIX: &[u8] = b"arkavo-mtc-key-envelope-v1\0";
/// Domain-separation prefix bound into AES-256-GCM AAD for local KEK DEK wrapping.
const DEK_WRAP_AAD_PREFIX: &[u8] = b"arkavo-mtc-dek-wrap-v1\0";
/// Default PBKDF2-HMAC-SHA256 iteration count (OWASP 2023+ recommendation).
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
/// Minimum accepted PBKDF2-HMAC-SHA256 iteration count when unsealing.
pub const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
/// Maximum accepted PBKDF2-HMAC-SHA256 iteration count when unsealing (prevents startup DoS).
pub const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;
/// Default timeout for external KMS unwrap helper commands.
pub const DEFAULT_KMS_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 32;
const MAX_ENVELOPE_BYTES: usize = 64 * 1024;
const MAX_SECRET_FILE_BYTES: usize = 4096;
const MAX_KMS_STDOUT_BYTES: u64 = 1024;

/// On-disk JSON format of an envelope-sealed ML-DSA signing key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedKeyEnvelope {
    /// Format version (must be [`SEALED_KEY_VERSION`]).
    pub version: u32,
    /// Bound signer role (`"ca-cosigner"` or `"log-operator"`).
    pub role: String,
    /// ML-DSA parameter set name (`"ML-DSA-44"` or `"ML-DSA-87"`).
    pub algorithm: String,
    /// Expected `MlDsaPublicKey::key_id()` hex string.
    pub key_id: String,
    /// Expected DER SubjectPublicKeyInfo (base64).
    pub public_key_spki_b64: String,
    /// How the 256-bit DEK is protected.
    pub wrap: WrapMetadata,
    /// 96-bit AES-256-GCM nonce (base64).
    pub nonce_b64: String,
    /// AES-256-GCM ciphertext + 16-byte authentication tag over PKCS#8 DER (base64).
    pub ciphertext_b64: String,
}

/// Key-wrapping metadata inside [`SealedKeyEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WrapMetadata {
    /// Passphrase-derived AES-256 KEK using PBKDF2-HMAC-SHA256.
    PassphrasePbkdf2 {
        /// 32-byte random salt (base64).
        salt_b64: String,
        /// PBKDF2-HMAC-SHA256 iteration count (`>= MIN_PBKDF2_ITERATIONS`).
        iterations: u32,
    },
    /// External Cloud KMS / local KEK wrapped 32-byte DEK.
    KmsDek {
        /// Informational provider tag (e.g., `"aws-kms"`, `"gcp-kms"`, `"azure-kv"`, `"local-kek"`).
        provider: String,
        /// Provider key identifier / ARN / resource URI.
        kms_key_id: String,
        /// Opaque KMS ciphertext blob wrapping the 32-byte DEK (base64).
        wrapped_dek_b64: String,
    },
}

/// Pluggable KMS unwrapper returning a zeroized 32-byte Data Encryption Key.
pub trait KeyUnwrapper: Send + Sync {
    /// Unwraps `wrapped_dek` using the KMS key identified by `kms_key_id`.
    ///
    /// # Errors
    ///
    /// Fails closed if the KMS call fails or returns an invalid key length.
    fn unwrap_dek(
        &self,
        kms_key_id: &str,
        wrapped_dek: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SignerError>;
}

/// Local `0600` 32-byte KEK file unwrapper (AES-256-GCM wrapped DEK).
///
/// Useful for air-gapped appliances, KMS sidecars that materialize an ephemeral
/// KEK on tmpfs, and deterministic integration tests.
pub struct FileKekUnwrapper {
    kek_path: PathBuf,
}

impl fmt::Debug for FileKekUnwrapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKekUnwrapper")
            .field("kek_path", &self.kek_path)
            .finish()
    }
}

impl FileKekUnwrapper {
    /// Creates an unwrapper reading a `0600` non-symlink 32-byte KEK file.
    #[must_use]
    pub fn new(kek_path: PathBuf) -> Self {
        Self { kek_path }
    }
}

impl KeyUnwrapper for FileKekUnwrapper {
    fn unwrap_dek(
        &self,
        kms_key_id: &str,
        wrapped_dek: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SignerError> {
        let kek = read_kek_file(&self.kek_path)?;
        unwrap_dek_with_kek(&kek, kms_key_id, wrapped_dek)
    }
}

/// External command KMS unwrapper (e.g., an operator wrapper around `aws kms decrypt`,
/// `gcloud kms decrypt`, Azure Key Vault, or Vault Transit).
///
/// Security invariants:
/// - Requires an absolute executable path (never resolves relative names via `PATH`).
/// - Clears inherited environment (`env_clear`) so parent secrets (such as PKCS#11
///   `pin_env`) are never leaked to the helper; passes only `ARKAVO_KMS_KEY_ID`.
/// - Enforces a bounded execution timeout and strict stdout byte cap, zeroizing all
///   secret buffers on drop and never logging stdin, stdout, or stderr.
pub struct CommandKmsUnwrapper {
    program: PathBuf,
    args: Vec<String>,
    base64_output: bool,
    timeout: Duration,
    allow_self_owned: bool,
}

impl fmt::Debug for CommandKmsUnwrapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandKmsUnwrapper")
            .field("program", &self.program)
            .field("args_len", &self.args.len())
            .field("base64_output", &self.base64_output)
            .field("timeout_secs", &self.timeout.as_secs())
            .finish()
    }
}

impl CommandKmsUnwrapper {
    /// Creates an unwrapper that invokes absolute `program` with `args` and a 30s timeout.
    #[must_use]
    pub fn new(program: PathBuf, args: Vec<String>, base64_output: bool) -> Self {
        Self {
            program,
            args,
            base64_output,
            timeout: DEFAULT_KMS_COMMAND_TIMEOUT,
            allow_self_owned: false,
        }
    }

    /// Overrides the execution timeout for the external KMS helper command.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Permits helper binaries owned by the current non-root user (still
    /// enforcing `mode & 0o222 == 0`, `O_NOFOLLOW`, and parent directory
    /// non-group/world-writability). Intended strictly for non-root test harnesses.
    #[doc(hidden)]
    #[must_use]
    pub fn with_allow_self_owned_for_tests(mut self) -> Self {
        self.allow_self_owned = true;
        self
    }
}

impl KeyUnwrapper for CommandKmsUnwrapper {
    fn unwrap_dek(
        &self,
        kms_key_id: &str,
        wrapped_dek: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SignerError> {
        if !self.program.is_absolute() {
            return Err(SignerError::Backend(
                "KMS unwrap helper program must be an absolute path",
            ));
        }
        check_hardened_file_with_policy(
            &self.program,
            FileGuardPolicy {
                require_executable: true,
                allow_self_owned: self.allow_self_owned,
            },
        )
        .map_err(|err| SignerError::Backend(err.message()))?;
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .env_clear()
            .env("ARKAVO_KMS_KEY_ID", kms_key_id)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| SignerError::Backend("failed to launch KMS unwrap helper"))?;

        if let Some(mut stdin) = child.stdin.take() {
            let encoded = Zeroizing::new(STANDARD.encode(wrapped_dek));
            if stdin.write_all(encoded.as_bytes()).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SignerError::Backend("KMS unwrap helper stdin write failed"));
            }
        }
        let stdout_pipe = child
            .stdout
            .take()
            .ok_or(SignerError::Backend("KMS unwrap helper stdout unavailable"))?;
        let (stdout_tx, stdout_rx) =
            std::sync::mpsc::sync_channel::<Result<Zeroizing<Vec<u8>>, ()>>(1);
        std::thread::spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            let res = stdout_pipe
                .take(MAX_KMS_STDOUT_BYTES + 1)
                .read_to_end(&mut buf)
                .map(|_| buf)
                .map_err(|_| ());
            let _ = stdout_tx.send(res);
        });

        let deadline = Instant::now() + self.timeout;
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(SignerError::Backend("KMS unwrap helper timed out"));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SignerError::Backend("KMS unwrap helper wait failed"));
                }
            }
        };
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(50));
        let raw_stdout = match stdout_rx.recv_timeout(remaining) {
            Ok(Ok(buf)) => buf,
            Ok(Err(())) => {
                return Err(SignerError::Backend("KMS unwrap helper stdout read failed"));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Err(SignerError::Backend("KMS unwrap helper stdout timed out"));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(SignerError::Backend(
                    "KMS unwrap helper reader disconnected",
                ));
            }
        };
        if raw_stdout.len() as u64 > MAX_KMS_STDOUT_BYTES {
            return Err(SignerError::Backend(
                "KMS unwrap helper stdout exceeded cap",
            ));
        }
        if !exit_status.success() {
            return Err(SignerError::Backend("KMS unwrap helper exited non-zero"));
        }
        let decoded = if self.base64_output {
            let trimmed = std::str::from_utf8(&raw_stdout)
                .map_err(|_| SignerError::Backend("KMS helper output not UTF-8"))?
                .trim();
            Zeroizing::new(
                STANDARD
                    .decode(trimmed)
                    .map_err(|_| SignerError::Backend("KMS helper output not valid base64"))?,
            )
        } else {
            raw_stdout
        };
        if decoded.len() != KEY_LEN {
            return Err(SignerError::Backend(
                "KMS helper returned invalid DEK length",
            ));
        }
        let mut dek = Zeroizing::new([0u8; KEY_LEN]);
        dek.copy_from_slice(&decoded);
        Ok(dek)
    }
}

/// Envelope-sealed signer: decrypts a KMS-wrapped or passphrase-wrapped PKCS#8
/// ML-DSA key into zeroized memory on startup and enforces [`SignerRole`].
pub struct EnvelopeSealedSigner {
    role: SignerRole,
    key: MlDsaKey,
}

impl fmt::Debug for EnvelopeSealedSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeSealedSigner")
            .field("role", &self.role)
            .field("key_id", &self.key.public_key().key_id())
            .finish()
    }
}

impl EnvelopeSealedSigner {
    /// Opens an envelope-sealed key protected by a passphrase stored in a `0600`
    /// non-symlink file.
    ///
    /// # Errors
    ///
    /// Fails closed on bad permissions, corrupt envelope, wrong passphrase, or role mismatch.
    pub fn open_passphrase_file(
        role: SignerRole,
        envelope_path: &Path,
        passphrase_path: &Path,
    ) -> Result<Self, SignerError> {
        let envelope = read_envelope_file(envelope_path)?;
        let passphrase = read_secret_file(passphrase_path)?;
        let trimmed = trim_trailing_newlines(&passphrase);
        Self::from_envelope_with_passphrase(role, &envelope, trimmed)
    }

    /// Opens an envelope-sealed key protected by a KMS-wrapped DEK using `unwrapper`.
    ///
    /// # Errors
    ///
    /// Fails closed on bad permissions, corrupt envelope, KMS unwrap failure, or role mismatch.
    pub fn open_with_unwrapper(
        role: SignerRole,
        envelope_path: &Path,
        unwrapper: &dyn KeyUnwrapper,
    ) -> Result<Self, SignerError> {
        let envelope = read_envelope_file(envelope_path)?;
        Self::from_envelope_with_unwrapper(role, &envelope, unwrapper)
    }

    /// Unseals an in-memory passphrase-wrapped envelope.
    ///
    /// # Errors
    ///
    /// Fails closed on version/role/algorithm mismatch, weak iteration count, or bad MAC.
    pub fn from_envelope_with_passphrase(
        role: SignerRole,
        envelope: &SealedKeyEnvelope,
        passphrase: &[u8],
    ) -> Result<Self, SignerError> {
        if passphrase.is_empty() {
            return Err(SignerError::Backend(
                "envelope passphrase must not be empty",
            ));
        }
        let WrapMetadata::PassphrasePbkdf2 {
            salt_b64,
            iterations,
        } = &envelope.wrap
        else {
            return Err(SignerError::Backend("envelope is not passphrase-wrapped"));
        };
        if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(iterations) {
            return Err(SignerError::Backend(
                "PBKDF2 iteration count outside allowed policy bounds",
            ));
        }
        let salt = STANDARD
            .decode(salt_b64)
            .map_err(|_| SignerError::Backend("invalid envelope salt encoding"))?;
        if salt.len() < 16 {
            return Err(SignerError::Backend("envelope salt too short"));
        }
        let iter = NonZeroU32::new(*iterations)
            .ok_or(SignerError::Backend("invalid PBKDF2 iterations"))?;
        let mut dek = Zeroizing::new([0u8; KEY_LEN]);
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iter,
            &salt,
            passphrase,
            &mut *dek,
        );
        unseal_with_dek(role, envelope, &dek)
    }

    /// Unseals an in-memory KMS-wrapped envelope using `unwrapper`.
    ///
    /// # Errors
    ///
    /// Fails closed on version/role/algorithm mismatch, KMS error, or bad MAC.
    pub fn from_envelope_with_unwrapper(
        role: SignerRole,
        envelope: &SealedKeyEnvelope,
        unwrapper: &dyn KeyUnwrapper,
    ) -> Result<Self, SignerError> {
        let WrapMetadata::KmsDek {
            kms_key_id,
            wrapped_dek_b64,
            ..
        } = &envelope.wrap
        else {
            return Err(SignerError::Backend("envelope is not KMS-DEK wrapped"));
        };
        if kms_key_id.is_empty() {
            return Err(SignerError::Backend("envelope kms_key_id is empty"));
        }
        let wrapped_dek = STANDARD
            .decode(wrapped_dek_b64)
            .map_err(|_| SignerError::Backend("invalid wrapped DEK base64"))?;
        let dek = unwrapper.unwrap_dek(kms_key_id, &wrapped_dek)?;
        unseal_with_dek(role, envelope, &dek)
    }
}

impl Signer for EnvelopeSealedSigner {
    fn role(&self) -> SignerRole {
        self.role
    }

    fn backend(&self) -> SignerBackend {
        SignerBackend::KmsEnvelope
    }

    fn public_key(&self) -> &MlDsaPublicKey {
        self.key.public_key()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
        let sig = self.key.sign(msg)?;
        if sig.len() != self.role.level().signature_len() {
            return Err(SignerError::SignatureLength);
        }
        Ok(sig)
    }
}

/// Wraps a 32-byte DEK with a 32-byte KEK using AES-256-GCM (format: `nonce || ciphertext+tag`).
///
/// # Errors
///
/// Fails if random generation or AEAD encryption fails.
pub fn wrap_dek_with_kek(
    kek: &[u8; KEY_LEN],
    kms_key_id: &str,
    dek: &[u8; KEY_LEN],
) -> Result<Vec<u8>, SignerError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| SignerError::Backend("RNG failed"))?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, kek).map_err(|_| SignerError::Backend("KEK init failed"))?;
    let key = LessSafeKey::new(unbound);
    let aad_bytes = dek_wrap_aad(kms_key_id);
    let mut buf = Zeroizing::new(dek.to_vec());
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad_bytes.as_slice()),
        &mut *buf,
    )
    .map_err(|_| SignerError::Backend("DEK wrap failed"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + buf.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Unwraps a 32-byte DEK previously wrapped by [`wrap_dek_with_kek`].
///
/// # Errors
///
/// Fails closed on truncated input, wrong KEK, wrong `kms_key_id`, or tag failure.
pub fn unwrap_dek_with_kek(
    kek: &[u8; KEY_LEN],
    kms_key_id: &str,
    wrapped_dek: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, SignerError> {
    if wrapped_dek.len() <= NONCE_LEN {
        return Err(SignerError::Backend("wrapped DEK is too short"));
    }
    let (nonce_slice, ct) = wrapped_dek.split_at(NONCE_LEN);
    let nonce_bytes: [u8; NONCE_LEN] = nonce_slice
        .try_into()
        .map_err(|_| SignerError::Backend("wrapped DEK nonce length"))?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, kek).map_err(|_| SignerError::Backend("KEK init failed"))?;
    let key = LessSafeKey::new(unbound);
    let aad_bytes = dek_wrap_aad(kms_key_id);
    let mut buf = Zeroizing::new(ct.to_vec());
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad_bytes.as_slice()),
            &mut buf,
        )
        .map_err(|_| SignerError::Backend("DEK authentication failed"))?;
    if plain.len() != KEY_LEN {
        return Err(SignerError::Backend("unwrapped DEK length mismatch"));
    }
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    dek.copy_from_slice(plain);
    Ok(dek)
}

/// Seals `key` for `role` using PBKDF2-HMAC-SHA256 + AES-256-GCM.
///
/// # Errors
///
/// Fails if `key.level() != role.level()`, `passphrase` is empty, `iterations` is
/// below [`MIN_PBKDF2_ITERATIONS`], or encryption fails.
pub fn seal_key_with_passphrase(
    role: SignerRole,
    key: &MlDsaKey,
    passphrase: &[u8],
    iterations: u32,
) -> Result<SealedKeyEnvelope, SignerError> {
    require_key_role(role, key)?;
    if passphrase.is_empty() {
        return Err(SignerError::Backend("passphrase must not be empty"));
    }
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
        return Err(SignerError::Backend(
            "PBKDF2 iteration count outside allowed policy bounds",
        ));
    }
    let mut salt = [0u8; SALT_LEN];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| SignerError::Backend("RNG failed"))?;
    let iter =
        NonZeroU32::new(iterations).ok_or(SignerError::Backend("invalid PBKDF2 iterations"))?;
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        &salt,
        passphrase,
        &mut *dek,
    );
    let wrap = WrapMetadata::PassphrasePbkdf2 {
        salt_b64: STANDARD.encode(salt),
        iterations,
    };
    seal_key_inner(role, key, &dek, wrap)
}

/// Seals `key` for `role` with a caller-provided 32-byte DEK and KMS-wrapped DEK blob.
///
/// # Errors
///
/// Fails if `key.level() != role.level()` or encryption fails.
pub fn seal_key_with_kms_dek(
    role: SignerRole,
    key: &MlDsaKey,
    provider: impl Into<String>,
    kms_key_id: impl Into<String>,
    dek: &[u8; KEY_LEN],
    wrapped_dek: &[u8],
) -> Result<SealedKeyEnvelope, SignerError> {
    require_key_role(role, key)?;
    let kms_key_id = kms_key_id.into();
    if kms_key_id.is_empty() || wrapped_dek.is_empty() {
        return Err(SignerError::Backend("KMS key ID and wrapped DEK required"));
    }
    let wrap = WrapMetadata::KmsDek {
        provider: provider.into(),
        kms_key_id,
        wrapped_dek_b64: STANDARD.encode(wrapped_dek),
    };
    seal_key_inner(role, key, dek, wrap)
}

/// Writes a [`SealedKeyEnvelope`] to `path` with mode `0600` (refusing overwrite).
///
/// # Errors
///
/// Fails on serialization error, I/O error, or if `path` already exists.
pub fn write_envelope_file(path: &Path, envelope: &SealedKeyEnvelope) -> Result<(), SignerError> {
    let json = serde_json::to_vec_pretty(envelope)
        .map_err(|_| SignerError::Backend("envelope serialization failed"))?;
    write_private_file(path, &json)?;
    Ok(())
}

fn require_key_role(role: SignerRole, key: &MlDsaKey) -> Result<(), SignerError> {
    let expected = role.level();
    let actual = key.level();
    if actual != expected {
        return Err(SignerError::Level {
            role,
            expected,
            actual,
        });
    }
    Ok(())
}

fn seal_key_inner(
    role: SignerRole,
    key: &MlDsaKey,
    dek: &[u8; KEY_LEN],
    wrap: WrapMetadata,
) -> Result<SealedKeyEnvelope, SignerError> {
    let pkcs8 = key.to_pkcs8_der()?;
    let role_str = role.to_string();
    let alg_str = key.level().name().to_owned();
    let key_id = key.public_key().key_id();
    let spki_b64 = STANDARD.encode(key.public_key().spki_der());
    let aad_bytes = envelope_aad(&role_str, &alg_str, &key_id);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| SignerError::Backend("RNG failed"))?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, dek).map_err(|_| SignerError::Backend("DEK init failed"))?;
    let aead_key = LessSafeKey::new(unbound);
    let mut ct = Zeroizing::new(pkcs8.to_vec());
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad_bytes.as_slice()),
            &mut *ct,
        )
        .map_err(|_| SignerError::Backend("envelope encryption failed"))?;

    Ok(SealedKeyEnvelope {
        version: SEALED_KEY_VERSION,
        role: role_str,
        algorithm: alg_str,
        key_id,
        public_key_spki_b64: spki_b64,
        wrap,
        nonce_b64: STANDARD.encode(nonce_bytes),
        ciphertext_b64: STANDARD.encode(ct.as_slice()),
    })
}

fn unseal_with_dek(
    role: SignerRole,
    envelope: &SealedKeyEnvelope,
    dek: &[u8; KEY_LEN],
) -> Result<EnvelopeSealedSigner, SignerError> {
    if envelope.version != SEALED_KEY_VERSION {
        return Err(SignerError::Backend("unsupported envelope version"));
    }
    let expected_role = role.to_string();
    if envelope.role != expected_role {
        return Err(SignerError::Backend(
            "envelope role does not match signer role",
        ));
    }
    let expected_level = role.level();
    let actual_level = MlDsaLevel::from_name(&envelope.algorithm)
        .ok_or(SignerError::Backend("unknown envelope algorithm"))?;
    if actual_level != expected_level {
        return Err(SignerError::Level {
            role,
            expected: expected_level,
            actual: actual_level,
        });
    }
    let expected_spki = STANDARD
        .decode(&envelope.public_key_spki_b64)
        .map_err(|_| SignerError::Backend("invalid envelope SPKI base64"))?;
    let expected_pub = MlDsaPublicKey::from_spki_der(&expected_spki)?;
    if expected_pub.level() != expected_level || expected_pub.key_id() != envelope.key_id {
        return Err(SignerError::Backend(
            "envelope public key metadata mismatch",
        ));
    }

    let nonce_vec = STANDARD
        .decode(&envelope.nonce_b64)
        .map_err(|_| SignerError::Backend("invalid envelope nonce base64"))?;
    let nonce_bytes: [u8; NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| SignerError::Backend("invalid envelope nonce length"))?;
    let mut buf = Zeroizing::new(
        STANDARD
            .decode(&envelope.ciphertext_b64)
            .map_err(|_| SignerError::Backend("invalid envelope ciphertext base64"))?,
    );
    let aad_bytes = envelope_aad(&envelope.role, &envelope.algorithm, &envelope.key_id);
    let unbound =
        UnboundKey::new(&AES_256_GCM, dek).map_err(|_| SignerError::Backend("DEK init failed"))?;
    let aead_key = LessSafeKey::new(unbound);
    let plaintext = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad_bytes.as_slice()),
            &mut buf,
        )
        .map_err(|_| SignerError::Backend("envelope decryption failed"))?;
    let key = MlDsaKey::from_pkcs8_der(expected_level, plaintext)?;
    if key.public_key() != &expected_pub {
        return Err(SignerError::Backend(
            "decrypted key public key does not match envelope",
        ));
    }
    Ok(EnvelopeSealedSigner { role, key })
}

fn envelope_aad(role: &str, alg: &str, key_id: &str) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(SEALED_KEY_AAD_PREFIX.len() + role.len() + alg.len() + key_id.len() + 2);
    aad.extend_from_slice(SEALED_KEY_AAD_PREFIX);
    aad.extend_from_slice(role.as_bytes());
    aad.push(0);
    aad.extend_from_slice(alg.as_bytes());
    aad.push(0);
    aad.extend_from_slice(key_id.as_bytes());
    aad
}

fn dek_wrap_aad(kms_key_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DEK_WRAP_AAD_PREFIX.len() + kms_key_id.len());
    aad.extend_from_slice(DEK_WRAP_AAD_PREFIX);
    aad.extend_from_slice(kms_key_id.as_bytes());
    aad
}

fn read_envelope_file(path: &Path) -> Result<SealedKeyEnvelope, SignerError> {
    let bytes = read_private_file_bytes(path)?;
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(SignerError::Backend("envelope file too large"));
    }
    serde_json::from_slice(&bytes).map_err(|_| SignerError::Backend("invalid envelope JSON"))
}

fn read_secret_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, SignerError> {
    let bytes = read_private_file_bytes(path)?;
    if bytes.is_empty() || bytes.len() > MAX_SECRET_FILE_BYTES {
        return Err(SignerError::Backend("secret file empty or too large"));
    }
    Ok(bytes)
}

fn read_kek_file(path: &Path) -> Result<Zeroizing<[u8; KEY_LEN]>, SignerError> {
    let raw = read_secret_file(path)?;
    if raw.len() == KEY_LEN {
        let mut kek = Zeroizing::new([0u8; KEY_LEN]);
        kek.copy_from_slice(&raw);
        return Ok(kek);
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| SignerError::Backend("KEK file must be 32 raw bytes or base64"))?
        .trim();
    let decoded = Zeroizing::new(
        STANDARD
            .decode(text)
            .map_err(|_| SignerError::Backend("KEK file invalid base64"))?,
    );
    if decoded.len() != KEY_LEN {
        return Err(SignerError::Backend("KEK must decode to 32 bytes"));
    }
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    kek.copy_from_slice(&decoded);
    Ok(kek)
}

fn trim_trailing_newlines(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &bytes[..end]
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_iteration_bounds_are_enforced_on_seal_and_unseal() {
        let key = MlDsaKey::generate(MlDsaLevel::L44).expect("key");
        assert!(
            seal_key_with_passphrase(
                SignerRole::CaCosigner,
                &key,
                b"secret",
                MIN_PBKDF2_ITERATIONS - 1,
            )
            .is_err()
        );
        assert!(
            seal_key_with_passphrase(
                SignerRole::CaCosigner,
                &key,
                b"secret",
                MAX_PBKDF2_ITERATIONS + 1,
            )
            .is_err()
        );

        // Tampering an envelope to exceed MAX_PBKDF2_ITERATIONS fails closed before deriving.
        let mut env = seal_key_with_passphrase(
            SignerRole::CaCosigner,
            &key,
            b"secret",
            MIN_PBKDF2_ITERATIONS,
        )
        .expect("seal");
        if let WrapMetadata::PassphrasePbkdf2 {
            ref mut iterations, ..
        } = env.wrap
        {
            *iterations = MAX_PBKDF2_ITERATIONS + 1;
        }
        assert!(
            EnvelopeSealedSigner::from_envelope_with_passphrase(
                SignerRole::CaCosigner,
                &env,
                b"secret",
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn command_kms_unwrapper_enforces_abs_path_timeout_size_and_env_isolation() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Relative command path fails closed.
        let rel = CommandKmsUnwrapper::new(PathBuf::from("bin/kms"), Vec::new(), false);
        assert!(rel.unwrap_dek("k1", b"wrapped").is_err());

        // 2. Oversized stdout fails closed.
        let big_script = dir.path().join("big.sh");
        std::fs::write(
            &big_script,
            "#!/bin/sh\nPATH=/usr/bin:/bin\nhead -c 4096 /dev/zero | tr '\\0' 'A'\n",
        )
        .expect("write");
        std::fs::set_permissions(&big_script, std::fs::Permissions::from_mode(0o500))
            .expect("chmod");
        let big = CommandKmsUnwrapper::new(big_script, Vec::new(), false)
            .with_allow_self_owned_for_tests();
        assert!(big.unwrap_dek("k1", b"wrapped").is_err());

        // 3. Hung helper is killed on timeout rather than hanging forever.
        let hang_script = dir.path().join("hang.sh");
        std::fs::write(&hang_script, "#!/bin/sh\nPATH=/usr/bin:/bin\nsleep 30\n").expect("write");
        std::fs::set_permissions(&hang_script, std::fs::Permissions::from_mode(0o500))
            .expect("chmod");
        let hang = CommandKmsUnwrapper::new(hang_script, Vec::new(), false)
            .with_allow_self_owned_for_tests()
            .with_timeout(Duration::from_millis(200));
        let start = Instant::now();
        assert!(hang.unwrap_dek("k1", b"wrapped").is_err());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "timeout should kill hung KMS helper promptly"
        );

        // 3b. Parent exiting 0 while leaving a grandchild holding stdout open must ALSO time out.
        let orphan_script = dir.path().join("orphan.sh");
        std::fs::write(
            &orphan_script,
            "#!/bin/sh\nPATH=/usr/bin:/bin\n(sleep 30) &\nexit 0\n",
        )
        .expect("write");
        std::fs::set_permissions(&orphan_script, std::fs::Permissions::from_mode(0o500))
            .expect("chmod");
        let orphan = CommandKmsUnwrapper::new(orphan_script, Vec::new(), false)
            .with_allow_self_owned_for_tests()
            .with_timeout(Duration::from_millis(200));
        let start = Instant::now();
        assert!(orphan.unwrap_dek("k1", b"wrapped").is_err());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "grandchild holding stdout pipe must not bypass timeout"
        );

        // 4. Child environment is cleared: only ARKAVO_KMS_KEY_ID is passed, not PATH/HOME/etc.
        // Also verifies strict default rejects self-owned scripts (even 0500), and test-mode
        // rejects writable (0700/0775/0777), non-exec (0400), and symlink helpers (#25).
        let env_script = dir.path().join("env-check.sh");
        let dek = [0x5Au8; 32];
        let dek_b64 = STANDARD.encode(dek);
        std::fs::write(
            &env_script,
            format!(
                "#!/bin/sh\nif [ -n \"$HOME\" ]; then exit 42; fi\nif [ \"$ARKAVO_KMS_KEY_ID\" != \"kms-test-key\" ]; then exit 43; fi\nprintf '%s' '{dek_b64}'\n"
            ),
        )
        .expect("write");
        for bad_mode in [0o700, 0o775, 0o777, 0o400] {
            std::fs::set_permissions(&env_script, std::fs::Permissions::from_mode(bad_mode))
                .expect("chmod");
            let bad = CommandKmsUnwrapper::new(env_script.clone(), Vec::new(), true)
                .with_allow_self_owned_for_tests();
            assert!(
                bad.unwrap_dek("kms-test-key", b"wrapped").is_err(),
                "helper mode {bad_mode:04o} must be rejected"
            );
        }
        std::fs::set_permissions(&env_script, std::fs::Permissions::from_mode(0o500))
            .expect("chmod");
        // Strict default MUST reject self-owned script even at 0500 (owner can chmod u+w).
        assert!(
            CommandKmsUnwrapper::new(env_script.clone(), Vec::new(), true)
                .unwrap_dek("kms-test-key", b"wrapped")
                .is_err(),
            "strict default must reject self-owned KMS helper even at 0500"
        );
        // A real root-owned system binary (canonicalized in case the distro symlinks
        // `/bin/echo` to `coreutils` or merges `/bin -> usr/bin`) passes strict file guard.
        if let Ok(real_bin) = std::fs::canonicalize("/bin/echo") {
            let res = crate::fs_guard::check_hardened_file(&real_bin, true);
            assert!(
                res.is_ok(),
                "root-owned {} should satisfy strict production file guard, got: {res:?}",
                real_bin.display()
            );
        }
        let link_script = dir.path().join("env-link.sh");
        std::os::unix::fs::symlink(&env_script, &link_script).expect("symlink");
        assert!(
            CommandKmsUnwrapper::new(link_script, Vec::new(), true)
                .with_allow_self_owned_for_tests()
                .unwrap_dek("kms-test-key", b"wrapped")
                .is_err(),
            "symlink helper must be rejected"
        );
        let env_unwrapper = CommandKmsUnwrapper::new(env_script, Vec::new(), true)
            .with_allow_self_owned_for_tests();
        let unwrapped = env_unwrapper
            .unwrap_dek("kms-test-key", b"wrapped")
            .expect("env-cleared non-writable helper succeeds");
        assert_eq!(*unwrapped, dek);
    }
}
