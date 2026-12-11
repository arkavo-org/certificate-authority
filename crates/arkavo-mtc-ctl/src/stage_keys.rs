//! Zero-shell secret staging (`arkavo-mtc-ctl stage-keys`) for Kubernetes `initContainer`s.
//!
//! Copies mounted Kubernetes Secret files (which use `..data` symlinks and
//! `fsGroup`-widened permissions) into an in-memory `tmpfs` directory with
//! exact `0600` regular-file permissions owned by the runtime UID, satisfying
//! `arkavo-ca-api`'s strict `O_NOFOLLOW` + `0600` checks without requiring
//! `/bin/sh` or coreutils in any runtime container image.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::CtlError;

/// Maximum individual staged secret file size (1 MiB).
pub const MAX_STAGED_KEY_BYTES: u64 = 1024 * 1024;
/// Maximum number of secret files staged in a single invocation.
pub const MAX_STAGED_FILES: usize = 64;

/// Public JSON summary emitted by `stage-keys` (never includes secret bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StageKeysOutput {
    /// Destination directory where files were staged.
    pub dst: String,
    /// Sorted list of staged file names (basenames only).
    pub staged_files: Vec<String>,
    /// Number of files staged.
    pub count: usize,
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

        let resolved = fs::canonicalize(entry.path()).map_err(|_| {
            CtlError::Validation(format!(
                "stage-keys could not resolve source entry '{name}'"
            ))
        })?;
        if !resolved.starts_with(&src_canon) {
            return Err(CtlError::Validation(format!(
                "stage-keys refused symlink '{name}' escaping --src directory"
            )));
        }
        let meta = fs::metadata(&resolved)?;
        if !meta.is_file() {
            return Err(CtlError::Validation(format!(
                "stage-keys refused non-regular entry '{name}' in --src"
            )));
        }
        if meta.len() > MAX_STAGED_KEY_BYTES {
            return Err(CtlError::Validation(format!(
                "stage-keys refused oversized file '{name}' (exceeds {MAX_STAGED_KEY_BYTES} bytes)"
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
    })
}

fn validate_basename(name: &str) -> Result<(), CtlError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(CtlError::Validation(format!(
            "stage-keys refused unsafe entry name '{name}'"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(CtlError::Validation(format!(
            "stage-keys refused non-basename entry '{name}'"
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
    if !meta.is_file() {
        return Err(CtlError::Validation(format!(
            "stage-keys source '{name}' is not a regular file"
        )));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(MAX_STAGED_KEY_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_STAGED_KEY_BYTES {
        return Err(CtlError::Validation(format!(
            "stage-keys refused oversized file '{name}' (exceeds {MAX_STAGED_KEY_BYTES} bytes)"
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
}
