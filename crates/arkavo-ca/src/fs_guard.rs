//! Filesystem permission guards shared across config, KMS helpers, and external HWM helpers.
//!
//! Enforces `O_NOFOLLOW`, regular-file checks, no group/world writability on
//! both the target file and its parent directory, and (fail-closed) refusal of
//! files or parent directories owned by the current unprivileged CA user so a
//! compromised CA process cannot `chmod u+w` or rename-replace external helper
//! binaries or configs.

use std::fs::OpenOptions;
use std::path::Path;

/// Why a file or its parent directory failed a non-writability / execution guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileGuardError {
    /// Opening or stating the path failed (including `ELOOP` on symlinks).
    Open,
    /// Path is not a regular file.
    NotRegularFile,
    /// Parent directory is missing, not a directory, or a symlink.
    InvalidParentDir,
    /// File is group- or world-writable (`mode & 0o022 != 0`).
    GroupOrWorldWritable,
    /// Parent directory is group- or world-writable (`mode & 0o022 != 0`),
    /// allowing rename-replacement attacks.
    ParentGroupOrWorldWritable,
    /// File is owned by the current unprivileged CA user (who could `chmod u+w` it).
    OwnedByCurrentUser,
    /// Parent directory is owned by the current unprivileged CA user (who could
    /// rename-replace files inside it).
    ParentOwnedByCurrentUser,
    /// File is owned and writable by the current unprivileged user (`mode & 0o200 != 0`).
    OwnerWritableByCurrentUser,
    /// Helper binary does not have an execute bit set (`mode & 0o111 == 0`).
    NotExecutable,
    /// Effective UID could not be determined; fail closed rather than skipping ownership checks.
    CannotVerifyOwnership,
}

impl FileGuardError {
    /// Stable human-readable reason string.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Open => "path cannot be opened safely (missing or symlink)",
            Self::NotRegularFile => "path must be a regular file",
            Self::InvalidParentDir => "parent directory is invalid or a symlink",
            Self::GroupOrWorldWritable => "file must not be group- or world-writable",
            Self::ParentGroupOrWorldWritable => {
                "parent directory must not be group- or world-writable"
            }
            Self::OwnedByCurrentUser => {
                "file must not be owned by the unprivileged CA user (must be owned by root or another admin user)"
            }
            Self::ParentOwnedByCurrentUser => {
                "parent directory must not be owned by the unprivileged CA user"
            }
            Self::OwnerWritableByCurrentUser => {
                "file must not be writable by the unprivileged CA user"
            }
            Self::NotExecutable => "helper binary must be executable",
            Self::CannotVerifyOwnership => {
                "could not determine effective UID to verify file ownership"
            }
        }
    }
}

/// Policy controlling strictness of ownership checks in [`check_hardened_file_with_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileGuardPolicy {
    /// Require at least one execute bit (`mode & 0o111 != 0`).
    pub require_executable: bool,
    /// Allow files and parent directories owned by the current unprivileged user
    /// as long as the file itself has `mode & 0o222 == 0` (non-writable) and the
    /// parent is not group/world-writable. Intended ONLY for non-root test harnesses.
    pub allow_self_owned: bool,
}

impl FileGuardPolicy {
    /// Strict production policy for executable helper binaries (`kms_command`, `hwm_command`).
    #[must_use]
    pub const fn strict_executable() -> Self {
        Self {
            require_executable: true,
            allow_self_owned: false,
        }
    }

    /// Strict production policy for config files referencing external helper commands.
    #[must_use]
    pub const fn strict_config() -> Self {
        Self {
            require_executable: false,
            allow_self_owned: false,
        }
    }
}

/// Validates metadata of an already-opened file against non-writability and
/// optional ownership rules. Fails closed if `forbid_owner_control` is true
/// and the current effective UID cannot be determined.
pub(crate) fn check_open_file_metadata(
    meta: &std::fs::Metadata,
    require_executable: bool,
    forbid_owner_control: bool,
    allow_self_owned: bool,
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
        if forbid_owner_control {
            let euid = current_euid().ok_or(FileGuardError::CannotVerifyOwnership)?;
            if euid != 0 && meta.uid() == euid {
                if !allow_self_owned {
                    return Err(FileGuardError::OwnedByCurrentUser);
                }
                if mode & 0o200 != 0 {
                    return Err(FileGuardError::OwnerWritableByCurrentUser);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (require_executable, forbid_owner_control, allow_self_owned);
    }
    Ok(())
}

/// Validates the parent directory of `path` against symlink swaps, group/world
/// writability, and (under strict policy) ownership by the unprivileged CA user.
///
/// # Errors
///
/// Fails closed if the parent directory is missing, not a real directory,
/// group/world-writable, or owned by the current unprivileged user when
/// `forbid_owner_control && !allow_self_owned`.
pub fn check_parent_directory(
    path: &Path,
    forbid_owner_control: bool,
    allow_self_owned: bool,
) -> Result<(), FileGuardError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        Some(_) => Path::new("."),
        None => return Err(FileGuardError::InvalidParentDir),
    };
    let link_meta =
        std::fs::symlink_metadata(parent).map_err(|_| FileGuardError::InvalidParentDir)?;
    let meta = if link_meta.file_type().is_symlink() {
        // Allow OS-managed symlinked directories (e.g. merged-/usr `/bin -> usr/bin`)
        // only when the symlink itself is NOT owned by the unprivileged CA user, and
        // validate the resolved target directory below.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if forbid_owner_control {
                let euid = current_euid().ok_or(FileGuardError::CannotVerifyOwnership)?;
                if euid != 0 && link_meta.uid() == euid && !allow_self_owned {
                    return Err(FileGuardError::ParentOwnedByCurrentUser);
                }
            }
        }
        std::fs::metadata(parent).map_err(|_| FileGuardError::InvalidParentDir)?
    } else {
        link_meta
    };
    if !meta.is_dir() {
        return Err(FileGuardError::InvalidParentDir);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(FileGuardError::ParentGroupOrWorldWritable);
        }
        if forbid_owner_control {
            let euid = current_euid().ok_or(FileGuardError::CannotVerifyOwnership)?;
            if euid != 0 && meta.uid() == euid && !allow_self_owned {
                return Err(FileGuardError::ParentOwnedByCurrentUser);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (forbid_owner_control, allow_self_owned);
    }
    Ok(())
}

/// Opens `path` with `O_NOFOLLOW` and enforces strict production non-writability
/// and ownership separation on BOTH the file and its parent directory.
pub fn check_hardened_file(path: &Path, require_executable: bool) -> Result<(), FileGuardError> {
    check_hardened_file_with_policy(
        path,
        FileGuardPolicy {
            require_executable,
            allow_self_owned: false,
        },
    )
}

/// Opens `path` with `O_NOFOLLOW` and checks file and parent directory metadata
/// under `policy`.
pub fn check_hardened_file_with_policy(
    path: &Path,
    policy: FileGuardPolicy,
) -> Result<(), FileGuardError> {
    check_parent_directory(path, true, policy.allow_self_owned)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|_| FileGuardError::Open)?;
    let meta = file.metadata().map_err(|_| FileGuardError::Open)?;
    check_open_file_metadata(
        &meta,
        policy.require_executable,
        true,
        policy.allow_self_owned,
    )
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
