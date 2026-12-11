//! Zero-shell secret staging (`arkavo-mtc-ctl stage-keys`) for Kubernetes and
//! Amazon ECS Fargate `initContainer`s.
//!
//! Supports two mutually exclusive sources:
//! 1. `--src <dir>`: Copies mounted Kubernetes Secret files (which use `..data`
//!    symlinks and `fsGroup`-widened permissions) into an in-memory `tmpfs`
//!    directory with exact `0600` regular-file permissions owned by the runtime UID.
//! 2. `--from-env-json <ENV_VAR>`: Materializes a JSON bundle injected via AWS
//!    Secrets Manager on ECS Fargate (UTF-8 strings or `{"base64": "..."}` raw
//!    binary entries such as `ticket.key`) into exact `0600`, `O_NOFOLLOW` files
//!    in `--dst` (and optional `--config-dst`).
//!
//! Security boundaries:
//! - Error messages redact any entry/variable name that is not already a short
//!   safe identifier/filename so accidentally swapped key/value PEM secrets can
//!   never be echoed to stderr or CloudWatch Logs.
//! - Owned Rust secret buffers (`Zeroizing<String>`, `ZeroizedString`,
//!   `Zeroizing<Vec<u8>>`) are zeroized on drop and deserialized via a custom
//!   `serde::de::Visitor` (no `#[serde(untagged)]` internal `Content` buffering).
//! - Under workspace `#![forbid(unsafe_code)]` (Edition 2024), the OS process
//!   `environ` block (`/proc/<pid>/environ`) cannot be scrubbed in-place (and
//!   POSIX `unsetenv` does not wipe Linux's initial `environ` page). This command
//!   spawns zero child processes and MUST run only as a short-lived initContainer
//!   in its own PID namespace so the process environment is destroyed before the
//!   long-running daemon starts.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::CtlError;

/// Maximum individual staged secret file size (1 MiB).
pub const MAX_STAGED_KEY_BYTES: u64 = 1024 * 1024;
/// Maximum raw JSON environment bundle size (4 MiB).
pub const MAX_ENV_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of secret/config files staged in a single invocation.
pub const MAX_STAGED_FILES: usize = 64;

/// Public JSON summary emitted by `stage-keys` (never includes secret bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StageKeysOutput {
    /// Destination directory where key files were staged.
    pub dst: String,
    /// Sorted list of staged key file names (basenames only).
    pub staged_files: Vec<String>,
    /// Number of key files staged.
    pub count: usize,
    /// Optional destination directory where config files were staged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_dst: Option<String>,
    /// Sorted list of staged config file names (basenames only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_config_files: Vec<String>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct ZeroizedString(String);

impl Drop for ZeroizedString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<'de> Deserialize<'de> for ZeroizedString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self)
    }
}

enum StagedFileValue {
    Utf8(ZeroizedString),
    Base64(Base64FileValue),
}

struct Base64FileValue {
    base64: ZeroizedString,
}

impl<'de> Deserialize<'de> for StagedFileValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StagedFileValueVisitor;

        impl<'de> Visitor<'de> for StagedFileValueVisitor {
            type Value = StagedFileValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a UTF-8 string or an object {\"base64\": \"...\"}")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StagedFileValue::Utf8(ZeroizedString(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StagedFileValue::Utf8(ZeroizedString(v)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut base64_val: Option<ZeroizedString> = None;
                while let Some(key) = map.next_key::<ZeroizedString>()? {
                    if key.0 == "base64" {
                        if base64_val.is_some() {
                            return Err(de::Error::duplicate_field("base64"));
                        }
                        base64_val = Some(map.next_value::<ZeroizedString>()?);
                    } else {
                        return Err(de::Error::custom(
                            "unexpected field in staged entry object (only 'base64' is allowed)",
                        ));
                    }
                }
                let base64 = base64_val.ok_or_else(|| de::Error::missing_field("base64"))?;
                Ok(StagedFileValue::Base64(Base64FileValue { base64 }))
            }
        }

        deserializer.deserialize_any(StagedFileValueVisitor)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SectionedSecretBundle {
    #[serde(default)]
    keys: BTreeMap<ZeroizedString, StagedFileValue>,
    #[serde(default)]
    config: BTreeMap<ZeroizedString, StagedFileValue>,
}

/// Copies regular/in-tree-symlinked secret files from `src` into `dst` as
/// exact `0600`, `O_NOFOLLOW` regular files, then `fsync`s every file and `dst`.
///
/// Security invariants:
/// - Skips Kubernetes projected-volume internal entries starting with `".."`.
/// - Resolves symlinks strictly within canonicalized `src` (refuses symlink escape).
/// - Refuses symlinks at `dst` itself or at any destination file path.
/// - Creates destination files with `O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0600`.
/// - Enforces bounded file count ([`MAX_STAGED_FILES`]) and file size ([`MAX_STAGED_KEY_BYTES`]).
/// - When `require_tmpfs` is `true`, verifies via `/proc/self/mountinfo` (Linux) that
///   `dst` resides on a `tmpfs` or `ramfs` mount.
///
/// # Errors
///
/// Fails closed on symlink escape, unexpected subdirectories, oversized files,
/// existing destination files (without `force`), missing tmpfs (when required),
/// or I/O errors.
pub fn stage_keys(
    src: &Path,
    dst: &Path,
    require_tmpfs: bool,
    force: bool,
) -> Result<StageKeysOutput, CtlError> {
    let src_canon = fs::canonicalize(src)?;
    if !fs::metadata(&src_canon)?.is_dir() {
        return Err(CtlError::Validation(
            "stage-keys --src must be an existing directory".to_owned(),
        ));
    }

    let dst_lmeta = fs::symlink_metadata(dst)?;
    if dst_lmeta.file_type().is_symlink() {
        return Err(CtlError::Validation(
            "stage-keys --dst must not be a symlink".to_owned(),
        ));
    }
    if !dst_lmeta.is_dir() {
        return Err(CtlError::Validation(
            "stage-keys --dst must be an existing directory".to_owned(),
        ));
    }
    let dst_canon = fs::canonicalize(dst)?;
    if src_canon == dst_canon {
        return Err(CtlError::Validation(
            "stage-keys --src and --dst must be distinct directories".to_owned(),
        ));
    }

    if require_tmpfs {
        verify_dst_is_tmpfs(&dst_canon)?;
    }

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in fs::read_dir(&src_canon)? {
        let entry = entry_res?;
        let raw_name = entry.file_name();
        let name = raw_name.to_str().ok_or_else(|| {
            CtlError::Validation("stage-keys encountered non-UTF-8 filename in --src".to_owned())
        })?;
        // Kubernetes Secret volumes expose internal `..data` symlink and
        // `..YYYY_MM_DD_...` timestamped directories alongside projected keys.
        if name.starts_with("..") {
            continue;
        }
        validate_basename(name)?;

        let label = safe_log_label(name);
        let resolved = fs::canonicalize(entry.path()).map_err(|_| {
            CtlError::Validation(format!("stage-keys could not resolve source entry {label}"))
        })?;
        if !resolved.starts_with(&src_canon) {
            return Err(CtlError::Validation(format!(
                "stage-keys refused symlink {label} escaping --src directory"
            )));
        }
        let meta = fs::metadata(&resolved)?;
        if !meta.is_file() {
            return Err(CtlError::Validation(format!(
                "stage-keys refused non-regular entry {label} in --src"
            )));
        }
        if meta.len() > MAX_STAGED_KEY_BYTES {
            return Err(CtlError::Validation(format!(
                "stage-keys refused oversized file {label} (exceeds {MAX_STAGED_KEY_BYTES} bytes)"
            )));
        }
        entries.push((name.to_owned(), resolved));
    }

    if entries.len() > MAX_STAGED_FILES {
        return Err(CtlError::Validation(format!(
            "stage-keys refused {} files (maximum {MAX_STAGED_FILES})",
            entries.len()
        )));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut staged_files = Vec::with_capacity(entries.len());
    for (name, resolved_src) in entries {
        let content = read_bounded_secret(&resolved_src, &name)?;
        let dst_path = dst_canon.join(&name);
        write_staged_file(&dst_path, &content, force)?;
        staged_files.push(name);
    }

    // Flush directory entries to storage / tmpfs cleanly.
    File::open(&dst_canon)?.sync_all()?;

    let count = staged_files.len();
    Ok(StageKeysOutput {
        dst: dst.display().to_string(),
        staged_files,
        count,
        config_dst: None,
        staged_config_files: Vec::new(),
    })
}

/// Reads a JSON secret bundle from environment variable `env_var` and stages
/// exact `0600`, `O_NOFOLLOW` regular files into `dst` (and optional `config_dst`).
///
/// Used by zero-shell ECS Fargate `stage-keys` initContainers where AWS Secrets
/// Manager injects a JSON bundle into an init-only environment variable.
/// Spawns zero child processes; must run only in a short-lived initContainer
/// with an isolated PID namespace because the OS `environ` page cannot be
/// scrubbed under `#![forbid(unsafe_code)]`.
///
/// # Errors
///
/// Fails closed if `env_var` is invalid/unset/non-UTF-8/oversized, JSON is
/// malformed or empty, any entry name or decoded size is invalid, destinations
/// are symlinks or equal, or file writing fails. Error messages redact unsafe
/// entry names so secret contents are never echoed.
pub fn stage_keys_from_env_json(
    env_var: &str,
    dst: &Path,
    config_dst: Option<&Path>,
    require_tmpfs: bool,
    force: bool,
) -> Result<StageKeysOutput, CtlError> {
    validate_env_var_name(env_var)?;
    let raw = match std::env::var(env_var) {
        Ok(val) => Zeroizing::new(val),
        Err(std::env::VarError::NotPresent) => {
            return Err(CtlError::Validation(format!(
                "stage-keys environment variable '{env_var}' is not set"
            )));
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(CtlError::Validation(format!(
                "stage-keys environment variable '{env_var}' contains non-UTF-8 data"
            )));
        }
    };
    stage_keys_from_json_str(&raw, dst, config_dst, require_tmpfs, force)
}

/// Materializes a JSON secret bundle `json_raw` into exact `0600`, `O_NOFOLLOW`
/// files in `dst` (and optional `config_dst`).
///
/// Bundle schema:
/// - When `config_dst` is `None`: flat JSON object `{ "<name>": "<utf8>" | {"base64": "<b64>"} }`.
/// - When `config_dst` is `Some(_)`: structured JSON object
///   `{ "keys": { ... }, "config": { ... } }` (`deny_unknown_fields`); entries in
///   `"keys"` are staged into `dst` and entries in `"config"` into `config_dst`.
///
/// # Errors
///
/// Fails closed on oversized/empty/malformed JSON, invalid entry names, invalid
/// base64, oversized files, destination symlinks, colliding destinations, missing
/// tmpfs (when required), or I/O errors.
pub fn stage_keys_from_json_str(
    json_raw: &str,
    dst: &Path,
    config_dst: Option<&Path>,
    require_tmpfs: bool,
    force: bool,
) -> Result<StageKeysOutput, CtlError> {
    if json_raw.len() > MAX_ENV_JSON_BYTES {
        return Err(CtlError::Validation(format!(
            "stage-keys JSON payload exceeds maximum size ({MAX_ENV_JSON_BYTES} bytes)"
        )));
    }

    let dst_canon = validate_dst_dir(dst, "--dst", require_tmpfs)?;
    let config_dst_canon = match config_dst {
        Some(cfg_dir) => {
            let canon = validate_dst_dir(cfg_dir, "--config-dst", require_tmpfs)?;
            if canon == dst_canon {
                return Err(CtlError::Validation(
                    "stage-keys --dst and --config-dst must be distinct directories".to_owned(),
                ));
            }
            Some(canon)
        }
        None => None,
    };

    let (raw_keys, raw_configs) = if config_dst_canon.is_some() {
        let bundle: SectionedSecretBundle = serde_json::from_str(json_raw).map_err(|err| {
            CtlError::Validation(format!(
                "stage-keys failed to parse sectioned JSON bundle at line {}, column {} (expected {{\"keys\": {{...}}, \"config\": {{...}}}})",
                err.line(),
                err.column()
            ))
        })?;
        if bundle.keys.is_empty() && bundle.config.is_empty() {
            return Err(CtlError::Validation(
                "stage-keys refused empty secret bundle (populate Secrets Manager bundle before starting service)".to_owned(),
            ));
        }
        (bundle.keys, bundle.config)
    } else {
        let map: BTreeMap<ZeroizedString, StagedFileValue> = serde_json::from_str(json_raw)
            .map_err(|err| {
                CtlError::Validation(format!(
                    "stage-keys failed to parse flat JSON bundle at line {}, column {}",
                    err.line(),
                    err.column()
                ))
            })?;
        if map.is_empty() {
            return Err(CtlError::Validation(
                "stage-keys refused empty secret bundle (populate Secrets Manager bundle before starting service)".to_owned(),
            ));
        }
        (map, BTreeMap::new())
    };

    let total_files = raw_keys.len().saturating_add(raw_configs.len());
    if total_files > MAX_STAGED_FILES {
        return Err(CtlError::Validation(format!(
            "stage-keys refused {total_files} files (maximum {MAX_STAGED_FILES})"
        )));
    }

    // Validate and decode EVERY entry before touching disk so failures are all-or-nothing.
    let decoded_keys = decode_staged_map(&raw_keys)?;
    let decoded_configs = decode_staged_map(&raw_configs)?;

    let mut staged_files = Vec::with_capacity(decoded_keys.len());
    for (name, content) in &decoded_keys {
        let dst_path = dst_canon.join(name);
        write_staged_file(&dst_path, content, force)?;
        staged_files.push(name.clone());
    }
    File::open(&dst_canon)?.sync_all()?;

    let mut staged_config_files = Vec::with_capacity(decoded_configs.len());
    if let Some(cfg_canon) = &config_dst_canon {
        for (name, content) in &decoded_configs {
            let dst_path = cfg_canon.join(name);
            write_staged_file(&dst_path, content, force)?;
            staged_config_files.push(name.clone());
        }
        File::open(cfg_canon)?.sync_all()?;
    }

    let count = staged_files.len();
    Ok(StageKeysOutput {
        dst: dst.display().to_string(),
        staged_files,
        count,
        config_dst: config_dst.map(|p| p.display().to_string()),
        staged_config_files,
    })
}

fn validate_dst_dir(dir: &Path, flag: &str, require_tmpfs: bool) -> Result<PathBuf, CtlError> {
    let lmeta = fs::symlink_metadata(dir)?;
    if lmeta.file_type().is_symlink() {
        return Err(CtlError::Validation(format!(
            "stage-keys {flag} must not be a symlink"
        )));
    }
    if !lmeta.is_dir() {
        return Err(CtlError::Validation(format!(
            "stage-keys {flag} must be an existing directory"
        )));
    }
    let canon = fs::canonicalize(dir)?;
    if require_tmpfs {
        verify_dst_is_tmpfs(&canon)?;
    }
    Ok(canon)
}

fn safe_log_label(name: &str) -> String {
    let bytes = name.as_bytes();
    let is_safe = !bytes.is_empty()
        && bytes.len() <= 48
        && !name.contains("..")
        && name.contains('.')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if is_safe {
        format!("'{name}'")
    } else {
        format!("<redacted entry (len={})>", name.len())
    }
}

fn validate_env_var_name(name: &str) -> Result<(), CtlError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(CtlError::Validation(
            "stage-keys --from-env-json variable name must be 1..=128 ASCII characters".to_owned(),
        ));
    }
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(CtlError::Validation(format!(
            "stage-keys --from-env-json invalid environment variable name (len={})",
            name.len()
        )));
    }
    Ok(())
}

type StagedEntry = (String, Zeroizing<Vec<u8>>);

fn decode_staged_map(
    entries: &BTreeMap<ZeroizedString, StagedFileValue>,
) -> Result<Vec<StagedEntry>, CtlError> {
    let mut out = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let name = key.0.as_str();
        if name.starts_with("..") {
            return Err(CtlError::Validation(format!(
                "stage-keys refused reserved entry name (len={})",
                name.len()
            )));
        }
        validate_basename(name)?;
        let label = safe_log_label(name);
        let decoded = match value {
            StagedFileValue::Utf8(s) => Zeroizing::new(s.0.as_bytes().to_vec()),
            StagedFileValue::Base64(b64) => {
                let bytes = BASE64_STANDARD
                    .decode(b64.base64.0.as_bytes())
                    .map_err(|_| {
                        CtlError::Validation(format!(
                            "stage-keys failed to decode base64 content for entry {label}"
                        ))
                    })?;
                Zeroizing::new(bytes)
            }
        };
        if decoded.len() as u64 > MAX_STAGED_KEY_BYTES {
            return Err(CtlError::Validation(format!(
                "stage-keys refused oversized entry {label} (exceeds {MAX_STAGED_KEY_BYTES} bytes)"
            )));
        }
        out.push((name.to_owned(), decoded));
    }
    Ok(out)
}

fn validate_basename(name: &str) -> Result<(), CtlError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(CtlError::Validation(format!(
            "stage-keys refused unsafe entry name (len={})",
            name.len()
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(CtlError::Validation(format!(
            "stage-keys refused non-basename entry (len={})",
            name.len()
        ))),
    }
}

fn read_bounded_secret(path: &Path, name: &str) -> Result<Zeroizing<Vec<u8>>, CtlError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    let label = safe_log_label(name);
    if !meta.is_file() {
        return Err(CtlError::Validation(format!(
            "stage-keys source {label} is not a regular file"
        )));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(MAX_STAGED_KEY_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_STAGED_KEY_BYTES {
        return Err(CtlError::Validation(format!(
            "stage-keys refused oversized file {label} (exceeds {MAX_STAGED_KEY_BYTES} bytes)"
        )));
    }
    Ok(buf)
}

fn write_staged_file(dst_path: &Path, content: &[u8], force: bool) -> Result<(), CtlError> {
    match fs::symlink_metadata(dst_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CtlError::Validation(format!(
                    "stage-keys refused existing symlink at destination {}",
                    dst_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(CtlError::Validation(format!(
                    "stage-keys refused non-regular entry at destination {}",
                    dst_path.display()
                )));
            }
            if !force {
                // Idempotent initContainer restart support: if the existing regular
                // 0600 file already has byte-identical contents, succeed cleanly;
                // refuse differing contents unless `--force` is passed.
                let existing = read_bounded_secret(dst_path, "destination")?;
                #[cfg(unix)]
                let mode_ok = {
                    use std::os::unix::fs::PermissionsExt;
                    (meta.permissions().mode() & 0o777) == 0o600
                };
                #[cfg(not(unix))]
                let mode_ok = true;
                if mode_ok && verify_slices_are_equal(&existing, content).is_ok() {
                    return Ok(());
                }
                return Err(CtlError::Exists(dst_path.display().to_string()));
            }
            fs::remove_file(dst_path)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(CtlError::Io(err)),
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(dst_path)?;
    file.write_all(content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(CtlError::Validation(format!(
                "stage-keys could not enforce mode 0600 on {}",
                dst_path.display()
            )));
        }
    }
    file.sync_all()?;
    Ok(())
}

fn verify_dst_is_tmpfs(dst_canon: &Path) -> Result<(), CtlError> {
    #[cfg(target_os = "linux")]
    {
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
        if is_tmpfs_mount_from_mountinfo(dst_canon, &mountinfo) {
            return Ok(());
        }
        Err(CtlError::Validation(format!(
            "stage-keys --require-tmpfs rejected {}: destination is not on tmpfs/ramfs",
            dst_canon.display()
        )))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dst_canon;
        Err(CtlError::Validation(
            "stage-keys --require-tmpfs is only supported on Linux (/proc/self/mountinfo)"
                .to_owned(),
        ))
    }
}

/// Parses Linux `/proc/self/mountinfo` and returns `true` iff the deepest mount
/// point covering `target` has filesystem type `tmpfs` or `ramfs`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_tmpfs_mount_from_mountinfo(target: &Path, mountinfo: &str) -> bool {
    let mut best_len: usize = 0;
    let mut best_fstype: Option<&str> = None;

    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_fields = left.split_whitespace();
        // Fields before " - ": mount_id parent_id major:minor root mount_point options...
        let Some(raw_mount_point) = left_fields.nth(4) else {
            continue;
        };
        let Some(fstype) = right.split_whitespace().next() else {
            continue;
        };
        let decoded = decode_mountinfo_path(raw_mount_point);
        let mount_path = Path::new(&decoded);
        if target.starts_with(mount_path) {
            let depth = decoded.len();
            if depth >= best_len {
                best_len = depth;
                best_fstype = Some(fstype);
            }
        }
    }

    matches!(best_fstype, Some("tmpfs" | "ramfs"))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn decode_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if (b'0'..=b'3').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn stages_k8s_projected_secret_symlinks_with_exact_0600() {
        let root = tempfile::tempdir().expect("tempdir");
        let src = root.path().join("secret-src");
        let dst = root.path().join("keys-tmpfs");
        fs::create_dir(&src).expect("src");
        fs::create_dir(&dst).expect("dst");

        // Emulate Kubernetes Secret volume projection:
        //   ..2026_12_11_00_00_00.123456/ca.key
        //   ..data -> ..2026_12_11_00_00_00.123456
        //   ca.key -> ..data/ca.key
        let ts_dir = src.join("..2026_12_11_00_00_00.123456");
        fs::create_dir(&ts_dir).expect("ts_dir");
        fs::write(ts_dir.join("restricted.key"), b"SECRET-KEY-BYTES").expect("write key");
        fs::write(ts_dir.join("restricted.pem"), b"CERT-BYTES").expect("write cert");
        // Simulate K8s fsGroup widening source permissions to 0440.
        fs::set_permissions(
            ts_dir.join("restricted.key"),
            fs::Permissions::from_mode(0o440),
        )
        .expect("chmod");
        symlink("..2026_12_11_00_00_00.123456", src.join("..data")).expect("..data");
        symlink("..data/restricted.key", src.join("restricted.key")).expect("key link");
        symlink("..data/restricted.pem", src.join("restricted.pem")).expect("cert link");

        let out = stage_keys(&src, &dst, false, false).expect("stage_keys");
        assert_eq!(out.count, 2);
        // Re-running without --force on identical staged 0600 files is idempotent (initContainer restart).
        let out_again = stage_keys(&src, &dst, false, false).expect("idempotent re-run");
        assert_eq!(out_again, out);
        assert_eq!(
            out.staged_files,
            vec!["restricted.key".to_owned(), "restricted.pem".to_owned()]
        );

        for (name, expected) in [
            ("restricted.key", &b"SECRET-KEY-BYTES"[..]),
            ("restricted.pem", &b"CERT-BYTES"[..]),
        ] {
            let p = dst.join(name);
            let lmeta = fs::symlink_metadata(&p).expect("lmeta");
            assert!(
                !lmeta.file_type().is_symlink(),
                "{name} must not be symlink"
            );
            assert!(lmeta.is_file());
            assert_eq!(lmeta.permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::read(&p).expect("read"), expected);
        }
    }

    #[test]
    fn refuses_symlink_escaping_src_directory() {
        let root = tempfile::tempdir().expect("tempdir");
        let src = root.path().join("src");
        let dst = root.path().join("dst");
        fs::create_dir(&src).expect("src");
        fs::create_dir(&dst).expect("dst");

        let outside = root.path().join("outside-secret");
        fs::write(&outside, b"DO-NOT-COPY").expect("outside");
        symlink(&outside, src.join("escape.key")).expect("escape symlink");

        let err = stage_keys(&src, &dst, false, false).expect_err("escape must fail");
        assert!(matches!(err, CtlError::Validation(_)));
        assert!(!dst.join("escape.key").exists());
    }

    #[test]
    fn refuses_existing_destination_without_force_and_always_refuses_dst_symlink() {
        let root = tempfile::tempdir().expect("tempdir");
        let src = root.path().join("src");
        let dst = root.path().join("dst");
        fs::create_dir(&src).expect("src");
        fs::create_dir(&dst).expect("dst");
        fs::write(src.join("k.pem"), b"v2").expect("src");
        fs::write(dst.join("k.pem"), b"v1").expect("dst");

        let err = stage_keys(&src, &dst, false, false).expect_err("exists");
        assert!(matches!(err, CtlError::Exists(_)));

        let out = stage_keys(&src, &dst, false, true).expect("force replace");
        assert_eq!(out.count, 1);
        assert_eq!(fs::read(dst.join("k.pem")).expect("read"), b"v2");

        // Even with force=true, refuse overwriting a symlink at destination.
        fs::remove_file(dst.join("k.pem")).expect("rm");
        let decoy = root.path().join("decoy");
        fs::write(&decoy, b"orig").expect("decoy");
        symlink(&decoy, dst.join("k.pem")).expect("dst symlink");
        let err = stage_keys(&src, &dst, false, true).expect_err("dst symlink must fail");
        assert!(matches!(err, CtlError::Validation(_)));
        assert_eq!(fs::read(&decoy).expect("decoy intact"), b"orig");
    }

    #[test]
    fn refuses_oversized_file_and_unexpected_subdirectory() {
        let root = tempfile::tempdir().expect("tempdir");
        let src = root.path().join("src");
        let dst = root.path().join("dst");
        fs::create_dir(&src).expect("src");
        fs::create_dir(&dst).expect("dst");
        fs::create_dir(src.join("nested")).expect("nested");

        let err = stage_keys(&src, &dst, false, false).expect_err("subdir");
        assert!(matches!(err, CtlError::Validation(_)));
        fs::remove_dir(src.join("nested")).expect("rm subdir");

        let big = vec![b'a'; (MAX_STAGED_KEY_BYTES as usize) + 1];
        fs::write(src.join("big.key"), &big).expect("big");
        let err = stage_keys(&src, &dst, false, false).expect_err("oversized");
        assert!(matches!(err, CtlError::Validation(_)));
    }

    #[test]
    fn mountinfo_tmpfs_detection_picks_deepest_mount() {
        let sample = "\
25 1 0:22 / / rw,relatime shared:1 - overlay overlay rw,lowerdir=/a
64 25 0:45 / /run/arkavo-ca/keys rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=16384k
65 64 259:1 / /run/arkavo-ca/keys/disk rw,relatime - ext4 /dev/nvme1n1 rw
66 25 0:46 / /run/my\\040keys rw,relatime - tmpfs tmpfs rw
";
        assert!(is_tmpfs_mount_from_mountinfo(
            Path::new("/run/arkavo-ca/keys"),
            sample
        ));
        assert!(!is_tmpfs_mount_from_mountinfo(
            Path::new("/var/lib/arkavo-ca"),
            sample
        ));
        assert!(!is_tmpfs_mount_from_mountinfo(
            Path::new("/run/arkavo-ca/keys/disk"),
            sample
        ));
        assert!(is_tmpfs_mount_from_mountinfo(
            Path::new("/run/my keys"),
            sample
        ));
    }

    #[test]
    fn stages_sectioned_ecs_json_bundle_with_binary_base64_and_config_dst() {
        let root = tempfile::tempdir().expect("tempdir");
        let keys_dst = root.path().join("keys");
        let cfg_dst = root.path().join("config");
        fs::create_dir(&keys_dst).expect("keys_dst");
        fs::create_dir(&cfg_dst).expect("cfg_dst");

        let raw_ticket: [u8; 6] = [0x00, 0x01, 0xfe, 0xff, 0x42, 0x99];
        let ticket_b64 = BASE64_STANDARD.encode(raw_ticket);
        let payload = format!(
            r#"{{
                "keys": {{
                    "restricted.key": "-----BEGIN PRIVATE KEY-----\nTOPSECRET\n-----END PRIVATE KEY-----\n",
                    "ticket.key": {{"base64": "{ticket_b64}"}}
                }},
                "config": {{
                    "config.toml": "log_number = 1\n"
                }}
            }}"#
        );

        let out = stage_keys_from_json_str(&payload, &keys_dst, Some(&cfg_dst), false, false)
            .expect("stage sectioned");
        assert_eq!(out.count, 2);
        assert_eq!(
            out.staged_files,
            vec!["restricted.key".to_owned(), "ticket.key".to_owned()]
        );
        assert_eq!(out.staged_config_files, vec!["config.toml".to_owned()]);
        let summary_json = serde_json::to_string(&out).expect("serialize");
        assert!(!summary_json.contains("TOPSECRET"));
        assert!(!summary_json.contains(&ticket_b64));

        // Idempotent re-run succeeds without --force.
        let out2 = stage_keys_from_json_str(&payload, &keys_dst, Some(&cfg_dst), false, false)
            .expect("idempotent re-run");
        assert_eq!(out2, out);

        for (dir, name, expected) in [
            (
                &keys_dst,
                "restricted.key",
                &b"-----BEGIN PRIVATE KEY-----\nTOPSECRET\n-----END PRIVATE KEY-----\n"[..],
            ),
            (&keys_dst, "ticket.key", &raw_ticket[..]),
            (&cfg_dst, "config.toml", &b"log_number = 1\n"[..]),
        ] {
            let p = dir.join(name);
            let lmeta = fs::symlink_metadata(&p).expect("lmeta");
            assert!(!lmeta.file_type().is_symlink());
            assert_eq!(lmeta.permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::read(&p).expect("read"), expected);
        }
    }

    #[test]
    fn stages_flat_json_bundle_without_config_dst() {
        let root = tempfile::tempdir().expect("tempdir");
        let dst = root.path().join("keys");
        fs::create_dir(&dst).expect("dst");

        let payload = r#"{"ca.pem": "CERT-PEM", "raw.bin": {"base64": "AQIDBA=="}}"#;
        let out = stage_keys_from_json_str(payload, &dst, None, false, false).expect("flat stage");
        assert_eq!(out.count, 2);
        assert!(out.config_dst.is_none());
        assert!(out.staged_config_files.is_empty());
        assert_eq!(
            fs::read(dst.join("raw.bin")).expect("raw"),
            vec![1, 2, 3, 4]
        );
    }

    #[test]
    fn refuses_empty_placeholder_and_unknown_fields_and_does_not_leak_secrets() {
        let root = tempfile::tempdir().expect("tempdir");
        let keys_dst = root.path().join("keys");
        let cfg_dst = root.path().join("config");
        fs::create_dir(&keys_dst).expect("keys");
        fs::create_dir(&cfg_dst).expect("cfg");

        // Unpopulated CloudFormation placeholder `{}` MUST fail closed.
        assert!(stage_keys_from_json_str("{}", &keys_dst, Some(&cfg_dst), false, false).is_err());
        assert!(stage_keys_from_json_str("{}", &keys_dst, None, false, false).is_err());
        assert!(
            stage_keys_from_json_str(
                r#"{"keys": {}, "config": {}}"#,
                &keys_dst,
                Some(&cfg_dst),
                false,
                false
            )
            .is_err()
        );

        // Unknown top-level key in sectioned mode refused.
        assert!(
            stage_keys_from_json_str(
                r#"{"keys": {"a": "b"}, "unexpected": {"c": "d"}}"#,
                &keys_dst,
                Some(&cfg_dst),
                false,
                false
            )
            .is_err()
        );

        // Malformed JSON error must NOT echo secret substring.
        let err = stage_keys_from_json_str(
            r#"{"keys": {"a": "SUPER_SECRET_KEY_MATERIAL"#,
            &keys_dst,
            Some(&cfg_dst),
            false,
            false,
        )
        .expect_err("malformed");
        assert!(!err.to_string().contains("SUPER_SECRET_KEY_MATERIAL"));

        // Invalid base64 error must NOT echo payload.
        let err = stage_keys_from_json_str(
            r#"{"k": {"base64": "!!!NOT_VALID_BASE64_SECRET!!!"}}"#,
            &keys_dst,
            None,
            false,
            false,
        )
        .expect_err("bad b64");
        assert!(!err.to_string().contains("NOT_VALID_BASE64_SECRET"));

        // Swapped key/value where a PEM private key ends up as the JSON entry name
        // must be rejected AND completely redacted from error output.
        let swapped_pem =
            "-----BEGIN PRIVATE KEY-----\nMIIEvQ/SWAPPED_SECRET_KEY\n-----END PRIVATE KEY-----\n";
        let swapped_payload = serde_json::json!({ swapped_pem: "restricted.key" }).to_string();
        let err = stage_keys_from_json_str(&swapped_payload, &keys_dst, None, false, false)
            .expect_err("swapped PEM key name must fail");
        let msg = err.to_string();
        assert!(
            !msg.contains("BEGIN PRIVATE KEY"),
            "leaked PEM header: {msg}"
        );
        assert!(
            !msg.contains("SWAPPED_SECRET_KEY"),
            "leaked PEM body: {msg}"
        );
        assert!(
            msg.contains("len="),
            "expected length-only rejection: {msg}"
        );

        // Hex/base64-like key without a filename extension or >48 bytes must be redacted even on value error.
        let hex_seed_key = "a1b2c3d4".repeat(8);
        assert!(safe_log_label(&hex_seed_key).starts_with("<redacted entry"));
        assert_eq!(safe_log_label("restricted.key"), "'restricted.key'");

        // Custom StagedFileValue Visitor rejects unknown/missing/duplicate fields without leaking secrets.
        for bad_obj in [
            r#"{"k": {"base64": "AQID", "extra": "SECRET_EXTRA_VAL"}}"#,
            r#"{"k": {}}"#,
            r#"{"k": 12345}"#,
            r#"{"k": {"base64": "AQID", "base64": "BAUG"}}"#,
        ] {
            let err = stage_keys_from_json_str(bad_obj, &keys_dst, None, false, false)
                .expect_err("invalid StagedFileValue must fail");
            assert!(!err.to_string().contains("SECRET_EXTRA_VAL"));
        }
    }

    #[test]
    fn env_json_validates_all_entries_before_writing_and_blocks_traversal_and_same_dst() {
        let root = tempfile::tempdir().expect("tempdir");
        let keys_dst = root.path().join("keys");
        let cfg_dst = root.path().join("config");
        fs::create_dir(&keys_dst).expect("keys");
        fs::create_dir(&cfg_dst).expect("cfg");

        // Same --dst and --config-dst refused.
        assert!(
            stage_keys_from_json_str(
                r#"{"keys": {"a": "1"}}"#,
                &keys_dst,
                Some(&keys_dst),
                false,
                false
            )
            .is_err()
        );

        // Path traversal / reserved name in second entry must prevent FIRST entry from being written.
        for bad_name in ["../escape.key", "sub/a.key", "sub\\a.key", "..data"] {
            let payload = serde_json::json!({
                "aaa-first.key": "should-not-be-written",
                bad_name: "evil"
            })
            .to_string();
            let err = stage_keys_from_json_str(&payload, &keys_dst, None, false, false)
                .expect_err("bad entry name");
            assert!(matches!(err, CtlError::Validation(_)));
            assert!(
                !keys_dst.join("aaa-first.key").exists(),
                "all-or-nothing validation violated for {bad_name}"
            );
        }

        // Symlink --config-dst refused.
        let link_cfg = root.path().join("cfg-link");
        symlink(&cfg_dst, &link_cfg).expect("symlink");
        assert!(
            stage_keys_from_json_str(
                r#"{"keys": {"a": "1"}, "config": {"config.toml": "x = 1"}}"#,
                &keys_dst,
                Some(&link_cfg),
                false,
                false
            )
            .is_err()
        );

        // Invalid env var names rejected.
        assert!(stage_keys_from_env_json("", &keys_dst, None, false, false).is_err());
        assert!(stage_keys_from_env_json("1BAD", &keys_dst, None, false, false).is_err());
        assert!(stage_keys_from_env_json("BAD-NAME", &keys_dst, None, false, false).is_err());
    }
}
