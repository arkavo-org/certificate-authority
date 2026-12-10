//! Filesystem permission guards shared across config, KMS helpers, and external HWM helpers.
//!
//! Enforces `O_NOFOLLOW`, regular-file checks, no group/world writability, and
//! (where detectable without `unsafe`) refusal of files writable by the current
//! unprivileged CA user.

use std::fs::OpenOptions;
use std::path::Path;

/// Why a file failed a non-writability / execution guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileGuardError {
    /// Opening or stating the path failed (including `ELOOP` on symlinks).
    Open,
    /// Path is not a regular file.
    NotRegularFile,
    /// File is group- or world-writable (`mode & 0o022 != 0`).
    GroupOrWorldWritable,
    /// File is owned by and writable by the current unprivileged user (`mode & 0o200 != 0`).
    OwnerWritableByCurrentUser,
    /// Helper binary does not have an execute bit set (`mode & 0o111 == 0`).
    NotExecutable,
}

impl FileGuardError {
    /// Stable human-readable reason string.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Open => "path cannot be opened safely (missing or symlink)",
            Self::NotRegularFile => "path must be a regular file",
            Self::GroupOrWorldWritable => "file must not be group- or world-writable",
            Self::OwnerWritableByCurrentUser => {
                "file must not be writable by the unprivileged CA user"
            }
            Self::NotExecutable => "helper binary must be executable",
        }
    }
}

/// Validates metadata of an already-opened file against strict non-writability rules.
///
/// Refuses non-regular files, group/world writability, and—when `forbid_owner_write`
/// is `true`—files owned and writable by the current unprivileged effective UID.
pub(crate) fn check_open_file_metadata(
    meta: &std::fs::Metadata,
    require_executable: bool,
    forbid_owner_write: bool,
) -> Result<(), FileGuardError> {
    if !meta.is_file() {
        return Err(FileGuardError::NotRegularFile);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(FileGuardError::GroupOrWorldWritable);
        }
        if require_executable && (mode & 0o111 == 0) {
            return Err(FileGuardError::NotExecutable);
        }
        if forbid_owner_write
            && let Some(euid) = current_euid()
            && euid != 0
            && meta.uid() == euid
            && (mode & 0o200 != 0)
        {
            return Err(FileGuardError::OwnerWritableByCurrentUser);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (require_executable, forbid_owner_write);
    }
    Ok(())
}

/// Opens `path` with `O_NOFOLLOW` and checks that it is a regular file that is
/// not writable by group/others or by the current unprivileged user.
///
/// When `require_executable` is `true`, also verifies that at least one execute
/// bit is set.
pub fn check_hardened_file(path: &Path, require_executable: bool) -> Result<(), FileGuardError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|_| FileGuardError::Open)?;
    let meta = file.metadata().map_err(|_| FileGuardError::Open)?;
    check_open_file_metadata(&meta, require_executable, true)
}

#[cfg(unix)]
fn current_euid() -> Option<u32> {
    use std::sync::OnceLock;

    static EUID: OnceLock<Option<u32>> = OnceLock::new();
    *EUID.get_or_init(|| {
        // Linux fast path: read effective UID from /proc/self/status without disk I/O.
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let mut fields = rest.split_whitespace();
                    let _real = fields.next()?;
                    if let Some(eff) = fields.next()
                        && let Ok(uid) = eff.parse::<u32>()
                    {
                        return Some(uid);
                    }
                }
            }
        }
        // Portable Unix fallback (macOS/BSD) using 100% safe Rust (no unsafe FFI).
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let pid = std::process::id();
        let dir = std::env::temp_dir();
        for attempt in 0u32..32 {
            let candidate = dir.join(format!(".arkavo-ca-euid-probe-{pid}-{attempt}"));
            let opened = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&candidate);
            if let Ok(file) = opened {
                let uid = file.metadata().ok().map(|meta| meta.uid());
                let _ = std::fs::remove_file(&candidate);
                if uid.is_some() {
                    return uid;
                }
            }
        }
        None
    })
}
