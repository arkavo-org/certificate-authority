//! Durable tile files for the issuance log.
//!
//! A reader sees either the previous file or the new one. The size file is
//! written after the entry bundle and hash tiles, so a crash does not publish
//! a partial append.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tlog_tiles::{PathElem, TlogTile};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn create_dir_durably(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let Some(parent) = dir.parent() else {
        return Err(ErrorKind::InvalidInput.into());
    };
    if parent.as_os_str().is_empty() {
        fs::create_dir(dir)?;
        return Ok(());
    }
    create_dir_durably(parent)?;
    let parent_file = File::open(parent)?;
    fs::create_dir(dir)?;
    parent_file.sync_all()
}

/// Replaces `path` so a crash leaves the old bytes or the new bytes.
///
/// Uses a unique temp file opened with `create_new(true)` (and `O_NOFOLLOW` on
/// Unix) to avoid predictable temp-path collisions and symlink attacks.
pub(crate) fn write_durably(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or(ErrorKind::InvalidInput)?;
    create_dir_durably(parent)?;
    // Open the parent directory before renaming so FD exhaustion cannot fail
    // after the atomic rename has already committed on disk.
    let parent_file = File::open(parent)?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp = PathBuf::from(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    parent_file.sync_all()
}

pub(crate) fn bundle_path(index: u64, width: u32) -> String {
    TlogTile::new(0, index, width, Some(PathElem::Entries)).path()
}

pub(crate) fn append_entry(out: &mut Vec<u8>, entry: &[u8]) -> io::Result<()> {
    let len =
        u16::try_from(entry.len()).map_err(|_| io::Error::new(ErrorKind::InvalidData, "entry"))?;
    out.extend(len.to_be_bytes());
    out.extend_from_slice(entry);
    Ok(())
}

/// Decodes exactly `width` length-prefixed entries. Trailing bytes are rejected.
pub(crate) fn decode_bundle_exact(data: &[u8], width: u32) -> io::Result<Vec<Vec<u8>>> {
    let mut rest = data;
    let count =
        usize::try_from(width).map_err(|_| io::Error::new(ErrorKind::InvalidData, "width"))?;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let (len_bytes, tail) = rest
            .split_first_chunk::<2>()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "entry bundle"))?;
        let len = usize::from(u16::from_be_bytes(*len_bytes));
        let (entry, tail) = tail
            .split_at_checked(len)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "entry bundle"))?;
        entries.push(entry.to_vec());
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(io::Error::new(ErrorKind::InvalidData, "entry bundle"));
    }
    Ok(entries)
}
