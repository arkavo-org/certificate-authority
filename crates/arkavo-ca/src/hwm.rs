//! External fenced high-water mark store for CA equivocation prevention.
//!
//! Block-storage snapshots (EBS, Azure Managed Disk, GCP PD, SAN) are
//! asynchronous relative to the last CA-signed checkpoint. Restoring a snapshot
//! whose local log size is shorter than the last CA-signed checkpoint would
//! allow the CA to emit a second, conflicting Merkle root at an already-signed
//! tree size—an unrecoverable PKI compromise.
//!
//! [`HighWaterMarkStore`] provides a pluggable fenced compare-and-set (CAS)
//! barrier stored *outside* the CA's block-storage volume:
//! - On startup, [`HighWaterMarkStore::acquire_fence`] atomically advances the
//!   fencing token (fencing out any prior writer) and returns the authoritative
//!   `(log_origin, log_number, size, root)` high-water mark.
//! - Before signing any checkpoint or subtree, the CA calls
//!   [`HighWaterMarkStore::advance`] under its fencing token; if CAS or fencing
//!   fails, the CA fails closed and refuses to sign.
//!
//! Built-in implementations:
//! - [`FileHighWaterMarkStore`]: external `0600` JSON file + exclusive advisory
//!   lock for dev/test and independent-mount setups.
//! - [`CommandHighWaterMarkStore`]: hardened external CAS helper binary adapter
//!   suitable for DynamoDB conditional writes, GCS object generation
//!   preconditions, Azure Blob leases, or etcd transactions.
//! - [`InMemoryHighWaterMarkStore`]: thread-safe in-memory CAS store for tests
//!   and custom embeddings.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::fs_guard::check_hardened_file;
use crate::tiles;

/// Default timeout for external HWM CAS helper commands.
pub const DEFAULT_HWM_COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HWM_FILE_BYTES: usize = 16 * 1024;
const MAX_HWM_STDOUT_BYTES: u64 = 16 * 1024;
const HWM_SCHEMA_VERSION: u32 = 1;

/// Why a high-water mark operation failed closed.
#[derive(Debug, thiserror::Error)]
pub enum HwmError {
    /// Another writer acquired a higher fencing token; this writer is fenced out.
    #[error("high-water mark fencing token superseded")]
    Fenced,
    /// Compare-and-set version/state mismatch.
    #[error("high-water mark compare-and-set conflict")]
    Conflict,
    /// Attempted rollback (smaller tree size or conflicting root at the same size).
    #[error("high-water mark rollback or equivocation detected")]
    Rollback,
    /// Stored state did not match the expected `(log_origin, log_number)` or schema.
    #[error("high-water mark identity or format mismatch: {0}")]
    InvalidState(&'static str),
    /// Underlying storage, lock, or external CAS backend failure.
    #[error("high-water mark backend error: {0}")]
    Backend(String),
}

/// Authoritative external high-water mark record for one issuance log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HighWaterMark {
    /// Checkpoint log origin (e.g. `oid/1.3.6.1.4.1.54321.1001.0.1`).
    pub log_origin: String,
    /// Issuance log number (`1..=5`).
    pub log_number: u16,
    /// Highest tree size ever authorized for CA checkpoint/subtree signing.
    pub size: u64,
    /// SHA-256 Merkle root hash at `size` (all zeroes when `size == 0`).
    pub root: [u8; 32],
    /// Monotonically increasing fencing epoch held by the active writer.
    pub fencing_token: u64,
    /// Monotonically increasing compare-and-set version.
    pub version: u64,
}

impl HighWaterMark {
    /// Initial empty high-water mark before any checkpoint has been signed.
    #[must_use]
    pub fn initial(log_origin: impl Into<String>, log_number: u16) -> Self {
        Self {
            log_origin: log_origin.into(),
            log_number,
            size: 0,
            root: [0u8; 32],
            fencing_token: 0,
            version: 0,
        }
    }
}

/// Pluggable external high-water mark store with fenced compare-and-set semantics.
///
/// Implementations must ensure that `acquire_fence` and `advance` execute
/// atomically (for example via DynamoDB conditional `PutItem`/`UpdateItem`,
/// GCS `ifGenerationMatch`, Azure Blob lease + `If-Match` ETag, or etcd
/// compare-and-swap transactions).
pub trait HighWaterMarkStore: Send + Sync {
    /// Reads the current high-water mark for `(log_origin, log_number)` without
    /// modifying the fencing token. Returns `Ok(None)` if no record exists yet.
    ///
    /// # Errors
    ///
    /// Fails closed if the backend cannot be reached or the stored record is corrupt.
    fn read(&self, log_origin: &str, log_number: u16) -> Result<Option<HighWaterMark>, HwmError>;

    /// Atomically increments the fencing token for `(log_origin, log_number)`
    /// (initializing a new record at `size = 0` when absent), permanently
    /// fencing out any older writer, and returns the resulting [`HighWaterMark`].
    ///
    /// # Errors
    ///
    /// Fails closed if the backend is unavailable, CAS retries fail, or the
    /// stored record is corrupt/mismatched.
    fn acquire_fence(&self, log_origin: &str, log_number: u16) -> Result<HighWaterMark, HwmError>;

    /// Atomically advances the high-water mark from `expected` to
    /// `(next_size, next_root)` under `expected.fencing_token`.
    ///
    /// Must fail closed with:
    /// - [`HwmError::Fenced`] if the stored `fencing_token != expected.fencing_token`,
    /// - [`HwmError::Conflict`] if `version`/`size`/`root` no longer matches `expected`,
    /// - [`HwmError::Rollback`] if `next_size < expected.size` or
    ///   (`next_size == expected.size && next_root != expected.root`).
    ///
    /// # Errors
    ///
    /// See conditions above, or [`HwmError::Backend`] on transport/storage failure.
    fn advance(
        &self,
        expected: &HighWaterMark,
        next_size: u64,
        next_root: [u8; 32],
    ) -> Result<HighWaterMark, HwmError>;
}

/// Serialized JSON wire/disk representation of [`HighWaterMark`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHwm {
    version_schema: u32,
    log_origin: String,
    log_number: u16,
    size: u64,
    root_b64: String,
    fencing_token: u64,
    version: u64,
}

impl WireHwm {
    fn from_hwm(hwm: &HighWaterMark) -> Self {
        Self {
            version_schema: HWM_SCHEMA_VERSION,
            log_origin: hwm.log_origin.clone(),
            log_number: hwm.log_number,
            size: hwm.size,
            root_b64: STANDARD.encode(hwm.root),
            fencing_token: hwm.fencing_token,
            version: hwm.version,
        }
    }

    fn into_hwm(self) -> Result<HighWaterMark, HwmError> {
        if self.version_schema != HWM_SCHEMA_VERSION {
            return Err(HwmError::InvalidState("unsupported HWM schema version"));
        }
        let decoded = STANDARD
            .decode(&self.root_b64)
            .map_err(|_| HwmError::InvalidState("invalid HWM root base64"))?;
        let root: [u8; 32] = decoded
            .try_into()
            .map_err(|_| HwmError::InvalidState("HWM root must be 32 bytes"))?;
        if self.size == 0 && root != [0u8; 32] {
            return Err(HwmError::InvalidState(
                "HWM at size 0 must have zeroed root",
            ));
        }
        Ok(HighWaterMark {
            log_origin: self.log_origin,
            log_number: self.log_number,
            size: self.size,
            root,
            fencing_token: self.fencing_token,
            version: self.version,
        })
    }
}

fn apply_cas_advance(
    current: &HighWaterMark,
    expected: &HighWaterMark,
    next_size: u64,
    next_root: [u8; 32],
) -> Result<HighWaterMark, HwmError> {
    if current.log_origin != expected.log_origin || current.log_number != expected.log_number {
        return Err(HwmError::InvalidState("HWM log identity mismatch"));
    }
    if current.fencing_token != expected.fencing_token {
        return Err(HwmError::Fenced);
    }
    if current.version != expected.version
        || current.size != expected.size
        || current.root != expected.root
    {
        return Err(HwmError::Conflict);
    }
    if next_size < current.size {
        return Err(HwmError::Rollback);
    }
    if next_size == current.size && next_root != current.root {
        return Err(HwmError::Rollback);
    }
    if next_size == 0 && next_root != [0u8; 32] {
        return Err(HwmError::InvalidState(
            "HWM at size 0 must have zeroed root",
        ));
    }
    let next_version = current
        .version
        .checked_add(1)
        .ok_or(HwmError::InvalidState("HWM version overflow"))?;
    Ok(HighWaterMark {
        log_origin: current.log_origin.clone(),
        log_number: current.log_number,
        size: next_size,
        root: next_root,
        fencing_token: current.fencing_token,
        version: next_version,
    })
}

fn apply_fence_acquire(
    current: Option<HighWaterMark>,
    log_origin: &str,
    log_number: u16,
) -> Result<HighWaterMark, HwmError> {
    let base = match current {
        Some(existing) => {
            if existing.log_origin != log_origin || existing.log_number != log_number {
                return Err(HwmError::InvalidState("HWM log identity mismatch"));
            }
            existing
        }
        None => HighWaterMark::initial(log_origin, log_number),
    };
    let next_fence = base
        .fencing_token
        .checked_add(1)
        .ok_or(HwmError::InvalidState("HWM fencing token overflow"))?;
    let next_version = base
        .version
        .checked_add(1)
        .ok_or(HwmError::InvalidState("HWM version overflow"))?;
    Ok(HighWaterMark {
        log_origin: base.log_origin,
        log_number: base.log_number,
        size: base.size,
        root: base.root,
        fencing_token: next_fence,
        version: next_version,
    })
}

/// Thread-safe in-memory fenced CAS store (for tests and mock cloud CAS).
#[derive(Debug, Default)]
pub struct InMemoryHighWaterMarkStore {
    entries: Mutex<HashMap<(String, u16), HighWaterMark>>,
}

impl InMemoryHighWaterMarkStore {
    /// Creates an empty in-memory high-water mark store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl HighWaterMarkStore for InMemoryHighWaterMarkStore {
    fn read(&self, log_origin: &str, log_number: u16) -> Result<Option<HighWaterMark>, HwmError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| HwmError::Backend("mutex poisoned".to_owned()))?;
        Ok(guard.get(&(log_origin.to_owned(), log_number)).cloned())
    }

    fn acquire_fence(&self, log_origin: &str, log_number: u16) -> Result<HighWaterMark, HwmError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| HwmError::Backend("mutex poisoned".to_owned()))?;
        let key = (log_origin.to_owned(), log_number);
        let updated = apply_fence_acquire(guard.get(&key).cloned(), log_origin, log_number)?;
        guard.insert(key, updated.clone());
        Ok(updated)
    }

    fn advance(
        &self,
        expected: &HighWaterMark,
        next_size: u64,
        next_root: [u8; 32],
    ) -> Result<HighWaterMark, HwmError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| HwmError::Backend("mutex poisoned".to_owned()))?;
        let key = (expected.log_origin.clone(), expected.log_number);
        let current = guard
            .get(&key)
            .ok_or(HwmError::InvalidState("HWM record missing during advance"))?;
        let updated = apply_cas_advance(current, expected, next_size, next_root)?;
        guard.insert(key, updated.clone());
        Ok(updated)
    }
}

/// Local/external-mount file-backed fenced CAS store for dev, test, and
/// independent-storage deployments.
///
/// Serializes updates with an in-process mutex plus a blocking advisory lock
/// on `<path>.lock`, reads with `O_NOFOLLOW`, and persists atomically via
/// temp+fsync+rename with mode `0600`.
pub struct FileHighWaterMarkStore {
    path: PathBuf,
    lock_path: PathBuf,
    in_proc: Mutex<()>,
}

impl fmt::Debug for FileHighWaterMarkStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileHighWaterMarkStore")
            .field("path", &self.path)
            .finish()
    }
}

impl FileHighWaterMarkStore {
    /// Creates a file-backed high-water mark store at `path`.
    ///
    /// # Errors
    ///
    /// Fails if `path` has no parent directory or cannot be absolutized.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, HwmError> {
        let raw = path.into();
        let abs = std::path::absolute(&raw).map_err(|err| HwmError::Backend(err.to_string()))?;
        if abs.parent().is_none() {
            return Err(HwmError::InvalidState("HWM file path must have a parent"));
        }
        let mut lock_name = abs.as_os_str().to_owned();
        lock_name.push(".lock");
        Ok(Self {
            path: abs,
            lock_path: PathBuf::from(lock_name),
            in_proc: Mutex::new(()),
        })
    }

    /// Ensures the HWM file is NOT placed inside `log_dir`, where a volume
    /// snapshot restore would roll back the HWM alongside the log.
    ///
    /// # Errors
    ///
    /// Returns [`HwmError::InvalidState`] if `self.path` resides inside `log_dir`.
    pub fn ensure_outside_dir(&self, log_dir: &Path) -> Result<(), HwmError> {
        let abs_dir =
            std::path::absolute(log_dir).map_err(|err| HwmError::Backend(err.to_string()))?;
        if self.path.starts_with(&abs_dir) {
            return Err(HwmError::InvalidState(
                "HWM file must be stored outside log_dir to survive snapshot rollback",
            ));
        }
        Ok(())
    }

    fn lock_file(&self) -> Result<File, HwmError> {
        if let Some(parent) = self.lock_path.parent() {
            tiles::create_dir_durably(parent).map_err(|err| HwmError::Backend(err.to_string()))?;
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(&self.lock_path)
            .map_err(|err| HwmError::Backend(err.to_string()))?;
        file.lock()
            .map_err(|err| HwmError::Backend(err.to_string()))?;
        Ok(file)
    }

    fn read_unlocked(&self) -> Result<Option<HighWaterMark>, HwmError> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match opts.open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(HwmError::Backend(err.to_string())),
        };
        let meta = file
            .metadata()
            .map_err(|err| HwmError::Backend(err.to_string()))?;
        if !meta.is_file() {
            return Err(HwmError::InvalidState("HWM path must be a regular file"));
        }
        if meta.len() > MAX_HWM_FILE_BYTES as u64 {
            return Err(HwmError::InvalidState("HWM file too large"));
        }
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)
            .map_err(|err| HwmError::Backend(err.to_string()))?;
        let wire: WireHwm =
            serde_json::from_slice(&buf).map_err(|_| HwmError::InvalidState("corrupt HWM JSON"))?;
        Ok(Some(wire.into_hwm()?))
    }

    fn write_unlocked(&self, hwm: &HighWaterMark) -> Result<(), HwmError> {
        let wire = WireHwm::from_hwm(hwm);
        let json =
            serde_json::to_vec_pretty(&wire).map_err(|err| HwmError::Backend(err.to_string()))?;
        tiles::write_durably(&self.path, &json)
            .map_err(|err| HwmError::Backend(err.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))
                .map_err(|err| HwmError::Backend(err.to_string()))?;
        }
        Ok(())
    }
}

impl HighWaterMarkStore for FileHighWaterMarkStore {
    fn read(&self, log_origin: &str, log_number: u16) -> Result<Option<HighWaterMark>, HwmError> {
        let _guard = self
            .in_proc
            .lock()
            .map_err(|_| HwmError::Backend("mutex poisoned".to_owned()))?;
        let _lock = self.lock_file()?;
        match self.read_unlocked()? {
            Some(hwm) => {
                if hwm.log_origin != log_origin || hwm.log_number != log_number {
                    return Err(HwmError::InvalidState("HWM log identity mismatch"));
                }
                Ok(Some(hwm))
            }
            None => Ok(None),
        }
    }

    fn acquire_fence(&self, log_origin: &str, log_number: u16) -> Result<HighWaterMark, HwmError> {
        let _guard = self
            .in_proc
            .lock()
            .map_err(|_| HwmError::Backend("mutex poisoned".to_owned()))?;
        let _lock = self.lock_file()?;
        let current = self.read_unlocked()?;
        let updated = apply_fence_acquire(current, log_origin, log_number)?;
        self.write_unlocked(&updated)?;
        Ok(updated)
    }

    fn advance(
        &self,
        expected: &HighWaterMark,
        next_size: u64,
        next_root: [u8; 32],
    ) -> Result<HighWaterMark, HwmError> {
        let _guard = self
            .in_proc
            .lock()
            .map_err(|_| HwmError::Backend("mutex poisoned".to_owned()))?;
        let _lock = self.lock_file()?;
        let current = self
            .read_unlocked()?
            .ok_or(HwmError::InvalidState("HWM record missing during advance"))?;
        let updated = apply_cas_advance(&current, expected, next_size, next_root)?;
        self.write_unlocked(&updated)?;
        Ok(updated)
    }
}

/// Configuration for [`CommandHighWaterMarkStore`] in TOML (`[hwm_command]`).
///
/// Allows plugging any external CAS backend (DynamoDB conditional write,
/// GCS object generation precondition, Azure Blob lease, or etcd transaction)
/// without adding cloud SDK dependencies to CA Core.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HwmCommandConfig {
    /// Absolute path to the non-writable helper binary.
    pub program: PathBuf,
    /// Optional fixed arguments passed to `program`.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional execution timeout in seconds (default `15`).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// External command adapter implementing [`HighWaterMarkStore`].
///
/// Protocol (JSON on stdin -> JSON on stdout, exit 0 on structured response):
/// - Request:
///   - `{"op":"read","log_origin":"...","log_number":1}`
///   - `{"op":"acquire_fence","log_origin":"...","log_number":1}`
///   - `{"op":"advance","expected":{...},"next_size":N,"next_root_b64":"..."}`
/// - Response:
///   - `{"status":"ok","hwm":{...}}` (or `"hwm":null` for `read` when absent)
///   - `{"status":"fenced"}` -> [`HwmError::Fenced`]
///   - `{"status":"conflict"}` -> [`HwmError::Conflict`]
///   - `{"status":"rollback"}` -> [`HwmError::Rollback`]
///   - `{"status":"error","message":"..."}` -> [`HwmError::Backend`]
pub struct CommandHighWaterMarkStore {
    program: PathBuf,
    args: Vec<String>,
    timeout: Duration,
}

impl fmt::Debug for CommandHighWaterMarkStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandHighWaterMarkStore")
            .field("program", &self.program)
            .field("args_len", &self.args.len())
            .field("timeout_secs", &self.timeout.as_secs())
            .finish()
    }
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum HwmCmdRequest<'a> {
    Read {
        log_origin: &'a str,
        log_number: u16,
    },
    AcquireFence {
        log_origin: &'a str,
        log_number: u16,
    },
    Advance {
        expected: WireHwm,
        next_size: u64,
        next_root_b64: String,
    },
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum HwmCmdResponse {
    Ok { hwm: Option<WireHwm> },
    Fenced,
    Conflict,
    Rollback,
    Error { message: String },
}

impl CommandHighWaterMarkStore {
    /// Creates an external CAS command store after validating the helper path
    /// and permissions (absolute path, `O_NOFOLLOW`, regular executable file,
    /// not writable by group/others or the current unprivileged user).
    ///
    /// # Errors
    ///
    /// Fails closed if `program` is relative, missing, a symlink, or writable.
    pub fn new(config: &HwmCommandConfig) -> Result<Self, HwmError> {
        if !config.program.is_absolute() {
            return Err(HwmError::Backend(
                "HWM helper program must be an absolute path".to_owned(),
            ));
        }
        let timeout = match config.timeout_secs {
            Some(0) => {
                return Err(HwmError::Backend(
                    "HWM helper timeout_secs must be at least 1".to_owned(),
                ));
            }
            Some(secs) => Duration::from_secs(secs),
            None => DEFAULT_HWM_COMMAND_TIMEOUT,
        };
        check_hardened_file(&config.program, true)
            .map_err(|err| HwmError::Backend(format!("HWM helper binary: {}", err.message())))?;
        Ok(Self {
            program: config.program.clone(),
            args: config.args.clone(),
            timeout,
        })
    }

    fn invoke(&self, req: &HwmCmdRequest<'_>) -> Result<HwmCmdResponse, HwmError> {
        check_hardened_file(&self.program, true)
            .map_err(|err| HwmError::Backend(format!("HWM helper binary: {}", err.message())))?;
        let payload = serde_json::to_vec(req).map_err(|err| HwmError::Backend(err.to_string()))?;
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| HwmError::Backend(format!("failed to launch HWM helper: {err}")))?;

        if let Some(mut stdin) = child.stdin.take()
            && stdin.write_all(&payload).is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(HwmError::Backend(
                "HWM helper stdin write failed".to_owned(),
            ));
        }

        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| HwmError::Backend("HWM helper stdout unavailable".to_owned()))?;
        let (stdout_tx, stdout_rx) = std::sync::mpsc::sync_channel::<Result<Vec<u8>, ()>>(1);
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let res = stdout_pipe
                .take(MAX_HWM_STDOUT_BYTES + 1)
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
                        return Err(HwmError::Backend("HWM helper timed out".to_owned()));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(HwmError::Backend("HWM helper wait failed".to_owned()));
                }
            }
        };
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(50));
        let raw_stdout = match stdout_rx.recv_timeout(remaining) {
            Ok(Ok(buf)) => buf,
            Ok(Err(())) => {
                return Err(HwmError::Backend(
                    "HWM helper stdout read failed".to_owned(),
                ));
            }
            Err(_) => {
                return Err(HwmError::Backend("HWM helper stdout timed out".to_owned()));
            }
        };
        if raw_stdout.len() as u64 > MAX_HWM_STDOUT_BYTES {
            return Err(HwmError::Backend(
                "HWM helper stdout exceeded cap".to_owned(),
            ));
        }
        if !exit_status.success() {
            return Err(HwmError::Backend("HWM helper exited non-zero".to_owned()));
        }
        serde_json::from_slice(&raw_stdout)
            .map_err(|_| HwmError::InvalidState("malformed HWM helper JSON response"))
    }
}

impl HighWaterMarkStore for CommandHighWaterMarkStore {
    fn read(&self, log_origin: &str, log_number: u16) -> Result<Option<HighWaterMark>, HwmError> {
        match self.invoke(&HwmCmdRequest::Read {
            log_origin,
            log_number,
        })? {
            HwmCmdResponse::Ok { hwm } => match hwm {
                Some(wire) => {
                    let parsed = wire.into_hwm()?;
                    if parsed.log_origin != log_origin || parsed.log_number != log_number {
                        return Err(HwmError::InvalidState("HWM log identity mismatch"));
                    }
                    Ok(Some(parsed))
                }
                None => Ok(None),
            },
            HwmCmdResponse::Fenced => Err(HwmError::Fenced),
            HwmCmdResponse::Conflict => Err(HwmError::Conflict),
            HwmCmdResponse::Rollback => Err(HwmError::Rollback),
            HwmCmdResponse::Error { message } => Err(HwmError::Backend(message)),
        }
    }

    fn acquire_fence(&self, log_origin: &str, log_number: u16) -> Result<HighWaterMark, HwmError> {
        match self.invoke(&HwmCmdRequest::AcquireFence {
            log_origin,
            log_number,
        })? {
            HwmCmdResponse::Ok { hwm: Some(wire) } => {
                let parsed = wire.into_hwm()?;
                if parsed.log_origin != log_origin || parsed.log_number != log_number {
                    return Err(HwmError::InvalidState("HWM log identity mismatch"));
                }
                if parsed.fencing_token == 0 {
                    return Err(HwmError::InvalidState(
                        "HWM acquire_fence returned zero fencing token",
                    ));
                }
                Ok(parsed)
            }
            HwmCmdResponse::Ok { hwm: None } => {
                Err(HwmError::InvalidState("HWM acquire_fence returned null"))
            }
            HwmCmdResponse::Fenced => Err(HwmError::Fenced),
            HwmCmdResponse::Conflict => Err(HwmError::Conflict),
            HwmCmdResponse::Rollback => Err(HwmError::Rollback),
            HwmCmdResponse::Error { message } => Err(HwmError::Backend(message)),
        }
    }

    fn advance(
        &self,
        expected: &HighWaterMark,
        next_size: u64,
        next_root: [u8; 32],
    ) -> Result<HighWaterMark, HwmError> {
        if next_size < expected.size || (next_size == expected.size && next_root != expected.root) {
            return Err(HwmError::Rollback);
        }
        match self.invoke(&HwmCmdRequest::Advance {
            expected: WireHwm::from_hwm(expected),
            next_size,
            next_root_b64: STANDARD.encode(next_root),
        })? {
            HwmCmdResponse::Ok { hwm: Some(wire) } => {
                let parsed = wire.into_hwm()?;
                if parsed.log_origin != expected.log_origin
                    || parsed.log_number != expected.log_number
                    || parsed.fencing_token != expected.fencing_token
                    || parsed.size != next_size
                    || parsed.root != next_root
                    || parsed.version <= expected.version
                {
                    return Err(HwmError::InvalidState(
                        "HWM advance response violated CAS invariants",
                    ));
                }
                Ok(parsed)
            }
            HwmCmdResponse::Ok { hwm: None } => {
                Err(HwmError::InvalidState("HWM advance returned null"))
            }
            HwmCmdResponse::Fenced => Err(HwmError::Fenced),
            HwmCmdResponse::Conflict => Err(HwmError::Conflict),
            HwmCmdResponse::Rollback => Err(HwmError::Rollback),
            HwmCmdResponse::Error { message } => Err(HwmError::Backend(message)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const ORIGIN: &str = "oid/1.3.6.1.4.1.54321.1001.0.1";

    #[test]
    fn file_hwm_fences_stale_writer_and_rejects_rollback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hwm_path = dir.path().join("external-hwm.json");
        let store = FileHighWaterMarkStore::new(&hwm_path).expect("store");
        assert!(store.read(ORIGIN, 1).expect("read empty").is_none());

        // Writer 1 acquires fence 1 and advances to size 5.
        let lease1 = store.acquire_fence(ORIGIN, 1).expect("fence 1");
        assert_eq!(lease1.fencing_token, 1);
        assert_eq!(lease1.size, 0);
        let root5 = [0x55u8; 32];
        let after5 = store.advance(&lease1, 5, root5).expect("advance 5");
        assert_eq!(after5.size, 5);
        assert_eq!(after5.root, root5);

        // Idempotent same (size, root) succeeds; conflicting root or smaller size fails closed.
        let same5 = store.advance(&after5, 5, root5).expect("same root ok");
        assert!(matches!(
            store.advance(&same5, 5, [0x66u8; 32]),
            Err(HwmError::Rollback)
        ));
        assert!(matches!(
            store.advance(&same5, 4, [0x44u8; 32]),
            Err(HwmError::Rollback)
        ));

        // Writer 2 acquires fence 2 -> Writer 1 is permanently fenced out!
        let lease2 = store.acquire_fence(ORIGIN, 1).expect("fence 2");
        assert_eq!(lease2.fencing_token, 2);
        assert_eq!(lease2.size, 5);
        assert_eq!(lease2.root, root5);

        assert!(matches!(
            store.advance(&same5, 6, [0x66u8; 32]),
            Err(HwmError::Fenced)
        ));

        // Writer 2 advances cleanly to size 6.
        let after6 = store.advance(&lease2, 6, [0x66u8; 32]).expect("advance 6");
        assert_eq!(after6.size, 6);
        assert_eq!(after6.fencing_token, 2);
    }

    #[test]
    fn file_hwm_rejects_placement_inside_log_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("log");
        let inside = FileHighWaterMarkStore::new(log_dir.join("hwm.json")).expect("store");
        assert!(inside.ensure_outside_dir(&log_dir).is_err());

        let outside = FileHighWaterMarkStore::new(dir.path().join("hwm.json")).expect("store");
        assert!(outside.ensure_outside_dir(&log_dir).is_ok());
    }
}
