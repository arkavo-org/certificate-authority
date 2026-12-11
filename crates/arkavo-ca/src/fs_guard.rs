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
    let parent_res = check_parent_directory(path, true, policy.allow_self_owned);
    if let Err(err) = parent_res
        && (policy.require_executable || !matches!(err, FileGuardError::ParentOwnedByCurrentUser))
    {
        return Err(err);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|_| FileGuardError::Open)?;
    let meta = file.metadata().map_err(|_| FileGuardError::Open)?;
    let readonly_mount = !policy.require_executable && is_file_on_readonly_mount(path, &meta);
    if !readonly_mount {
        parent_res?;
    }
    check_open_file_metadata(
        &meta,
        policy.require_executable,
        !readonly_mount,
        policy.allow_self_owned,
    )
}

/// Returns `true` iff `path` and its parent directory are non-symlinks whose
/// already-opened inode resides on a kernel-enforced read-only mount (`ro` in
/// Linux `/proc/self/mountinfo`), where `chmod`/`unlink`/`rename`/writes fail
/// with `EROFS` even when owned by the current unprivileged UID.
///
/// Fails closed (`false`) on non-Linux platforms, symlinks, `(dev, ino)`
/// mismatches, or any error reading `/proc/self/mountinfo`.
pub(crate) fn is_file_on_readonly_mount(path: &Path, open_meta: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;

        let Ok(link_meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if link_meta.file_type().is_symlink() || !link_meta.is_file() {
            return false;
        }
        let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return false;
        };
        let Ok(parent_link) = std::fs::symlink_metadata(parent) else {
            return false;
        };
        if parent_link.file_type().is_symlink() || !parent_link.is_dir() {
            return false;
        }
        let (Ok(canon_file), Ok(canon_parent)) =
            (std::fs::canonicalize(path), std::fs::canonicalize(parent))
        else {
            return false;
        };
        let Ok(canon_meta) = std::fs::metadata(&canon_file) else {
            return false;
        };
        if canon_meta.dev() != open_meta.dev() || canon_meta.ino() != open_meta.ino() {
            return false;
        }
        let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
            return false;
        };
        is_readonly_mount_from_mountinfo(&canon_file, &mountinfo)
            && is_readonly_mount_from_mountinfo(&canon_parent, &mountinfo)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, open_meta);
        false
    }
}

/// Parses Linux `/proc/self/mountinfo` and returns `true` iff the deepest
/// (topmost stacked) mount covering `target` carries the `ro` flag in either
/// its per-mount VFS options (e.g., `ReadOnly: true` container bind mounts) or
/// its superblock options.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_readonly_mount_from_mountinfo(target: &Path, mountinfo: &str) -> bool {
    let mut best_depth: usize = 0;
    let mut best_is_ro = false;

    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_fields = left.split_whitespace();
        // Fields before " - ": mount_id parent_id major:minor root mount_point vfs_opts...
        let Some(raw_mount_point) = left_fields.nth(4) else {
            continue;
        };
        let Some(vfs_opts) = left_fields.next() else {
            continue;
        };
        // Fields after " - ": fstype mount_source super_opts
        let super_opts = right.split_whitespace().nth(2).unwrap_or("");
        let decoded = decode_mountinfo_path(raw_mount_point);
        let mount_path = Path::new(&decoded);
        if target.starts_with(mount_path) {
            let depth = mount_path.components().count();
            // Use `>=` so later stacked over-mounts at the same mount point win.
            if depth >= best_depth {
                best_depth = depth;
                best_is_ro = has_ro_option(vfs_opts) || has_ro_option(super_opts);
            }
        }
    }

    best_depth > 0 && best_is_ro
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn has_ro_option(opts: &str) -> bool {
    opts.split(',').any(|opt| opt == "ro")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_detects_ro_bind_mount_over_rw_superblock() {
        let mountinfo = "\
101 99 0:42 / / ro,relatime - overlay overlay rw,lowerdir=/a,upperdir=/b
102 101 259:1 /ecs/vol/ca-cfg /etc/arkavo-ca ro,nosuid,nodev,relatime - ext4 /dev/nvme0n1p1 rw,errors=remount-ro
103 101 259:1 /ecs/vol/ca-data /var/lib/arkavo-ca rw,nosuid,nodev,relatime - ext4 /dev/nvme0n1p1 rw,errors=remount-ro
";
        assert!(is_readonly_mount_from_mountinfo(
            Path::new("/etc/arkavo-ca/config.toml"),
            mountinfo
        ));
        assert!(is_readonly_mount_from_mountinfo(
            Path::new("/etc/arkavo-ca"),
            mountinfo
        ));
        assert!(!is_readonly_mount_from_mountinfo(
            Path::new("/var/lib/arkavo-ca/config.toml"),
            mountinfo
        ));
    }

    #[test]
    fn mountinfo_rejects_sibling_prefix_and_errors_remount_ro() {
        let mountinfo = "\
101 99 259:1 / / rw,relatime - ext4 /dev/root rw,errors=remount-ro
102 101 259:1 /vol /etc/arkavo-ca ro,nosuid,nodev - ext4 /dev/nvme0n1p1 rw
";
        assert!(!is_readonly_mount_from_mountinfo(
            Path::new("/etc/arkavo-ca-evil/config.toml"),
            mountinfo
        ));
        assert!(!is_readonly_mount_from_mountinfo(
            Path::new("/tmp/config.toml"),
            mountinfo
        ));
    }

    #[test]
    fn mountinfo_stacked_overmount_last_entry_wins() {
        let ro_then_rw = "\
101 99 259:1 / / ro,relatime - ext4 /dev/root ro
102 101 259:1 /a /etc/arkavo-ca ro,nosuid - ext4 /dev/nvme0n1p1 rw
103 102 259:1 /b /etc/arkavo-ca rw,nosuid - ext4 /dev/nvme0n1p1 rw
";
        assert!(!is_readonly_mount_from_mountinfo(
            Path::new("/etc/arkavo-ca/config.toml"),
            ro_then_rw
        ));

        let rw_then_ro = "\
101 99 259:1 / / rw,relatime - ext4 /dev/root rw
102 101 259:1 /a /etc/arkavo-ca rw,nosuid - ext4 /dev/nvme0n1p1 rw
103 102 259:1 /b /etc/arkavo-ca ro,nosuid - ext4 /dev/nvme0n1p1 rw
";
        assert!(is_readonly_mount_from_mountinfo(
            Path::new("/etc/arkavo-ca/config.toml"),
            rw_then_ro
        ));
    }

    #[test]
    fn mountinfo_decodes_octal_escapes() {
        let mountinfo = "\
101 99 259:1 / / rw,relatime - ext4 /dev/root rw
102 101 259:1 /v /etc/arkavo\\040ca ro,relatime - ext4 /dev/nvme0n1p1 rw
";
        assert!(is_readonly_mount_from_mountinfo(
            Path::new("/etc/arkavo ca/config.toml"),
            mountinfo
        ));
    }
}
