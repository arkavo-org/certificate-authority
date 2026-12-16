//! Authoritative issuance log. Only log number 1 is sequenced.
//!
//! The CA assigns `serial = (1 << 48) | index` and is the only writer.
//! Entry bundles and hash tiles are stored before the size file, which is
//! the commit point. `open` rebuilds the tree from the entries and returns
//! an error if a stored tile byte differs. It does not rewrite either file.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arkavo_ca_api::{MlDsaLevel, MlDsaPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mtc::{
    CQRP_MAX_ACTIVE_LANDMARKS, Landmark, LandmarkDocument, MAX_LANDMARK_VALUE, MtcLogEntry,
    covering_landmark_subtree, pack_serial,
};
use signed_note::{
    KeyName, Note, NoteSignature, NoteVerifier, SignatureType, VerifierList, compute_key_id,
};
use tlog_checkpoint::CheckpointText;
use tlog_core::Subtree;
use tlog_core::{
    EMPTY_HASH, Hash, HashReader, TlogError, consistency_proof, node_hash, record_hash,
    stored_hash_index, stored_hashes, subtree_hash, subtree_inclusion_proof, tree_hash,
    tree_hash_indexes, verify_consistency_proof,
};
use tlog_cosignature::subtree_v1::{
    SubtreeV1NoteVerifier, build_cosigned_message, checkpoint_cosignature,
};
use tlog_tiles::{Tile, TlogTile};

use crate::hwm::{HighWaterMark, HighWaterMarkStore, HwmError, SharedFencedHwm};
use crate::identity::CaIdentity;
use crate::signer::{Signer, SignerRole};
use crate::tiles;

/// Default issuance log number for development/test mode.
pub const LOG_NUMBER: u16 = crate::identity::DEFAULT_LOG_NUMBER;

/// Default checkpoint origin for development/test documentation PEN (`32473.1001`, log `1`).
pub const LOG_ORIGIN: &str = "oid/1.3.6.1.4.1.32473.1001.0.1";

/// Default signed-note name of the CA cosigner for development/test documentation PEN (`32473.1001`).
pub const COSIGNER_NAME: &str = "oid/1.3.6.1.4.1.32473.1001";

const SIZE_FILE: &str = "size";
const CHECKPOINT_FILE: &str = "checkpoint";
const COVERAGE_JOURNAL: &str = "coverage.log";
const LEGACY_COVERAGE_FILE: &str = "coverage";
const LANDMARKS_FILE: &str = "landmarks.log";
const LANDMARKS_INTENT_FILE: &str = "landmarks.intent";
const LOCK_FILE: &str = "writer.lock";
const COVERAGE_HEADER: &[u8] = b"v1\n";
const LANDMARKS_HEADER: &[u8] = b"v1\n";
const SEVEN_DAYS_SECS: u64 = 7 * 86_400;
const MAX_CACHED_ENTRIES: usize = 512;
const MAX_CACHED_INTERVALS: usize = 64;
const MAX_COVERAGE_LINE_BYTES: usize = 16 * 1024;

/// Why the issuance log refused an operation or a directory.
#[derive(Debug, thiserror::Error)]
pub enum LogError {
    /// A filesystem operation failed.
    #[error("issuance log i/o: {0}")]
    Io(#[from] std::io::Error),
    /// The entry is not a durable `MTCLogEntry`. No index was assigned.
    #[error("entry refused")]
    Refused,
    /// The serial does not fit in log 1.
    #[error("serial does not fit in log 1")]
    Serial,
    /// Stored entries, tiles, or the checkpoint do not describe one tree.
    #[error("issuance log diverges")]
    Diverged,
    /// The clock could not supply a non-zero POSIX second.
    #[error("checkpoint timestamp must be non-zero")]
    Timestamp,
    /// This handle is not the CA cosigner.
    #[error("signer role {0} cannot sign the issuance log")]
    Role(SignerRole),
    /// The checkpoint key is not the key that opened the log.
    #[error("checkpoint signer does not match the log")]
    SignerMismatch,
    /// Another process holds the log directory.
    #[error("issuance log is locked")]
    Locked,
    /// There is no checkpoint yet, or the index is outside one.
    #[error("no inclusion for index {0}")]
    NoInclusion(u64),
    /// The signer returned a signature of the wrong length.
    #[error("signature length")]
    Signature,
    /// A note could not be encoded or verified.
    #[error("note: {0}")]
    Note(#[from] signed_note::NoteError),
    /// The checkpoint text could not be encoded.
    #[error("checkpoint text")]
    Checkpoint,
    /// Active or rolling 7-day landmark cap (`CQRP` §2.6.2) has been reached.
    #[error("active landmark cap reached")]
    LandmarkCapReached,
    /// External high-water mark fencing or compare-and-set failed.
    #[error(transparent)]
    HighWaterMark(#[from] HwmError),
    /// Local log state is behind or diverges from external high-water mark or mirror checkpoint.
    #[error("rollback or equivocation detected: {0}")]
    RollbackDetected(&'static str),
}

/// One durably allocated landmark persisted in `landmarks.log`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocatedLandmark {
    /// Consecutive landmark number (`1..=2^48 - 1`).
    pub number: u64,
    /// Issuance log tree size at allocation (`<= 2^48 - 1`).
    pub tree_size: u64,
    /// Expiration timestamp in Unix seconds (`>= notAfter` of every entry `< tree_size`).
    pub expiry: u64,
    /// Allocation timestamp in Unix seconds.
    pub allocated_at: u64,
}

impl AllocatedLandmark {
    /// Converts to the `mtc` wire representation.
    #[must_use]
    pub const fn to_landmark(self) -> Landmark {
        Landmark {
            number: self.number,
            tree_size: self.tree_size,
            expiry: self.expiry,
        }
    }
}

/// Inclusion of one entry in its covering landmark subtree (`PLANTS-09` §6.4.4).
#[derive(Clone, Debug, PartialEq)]
pub struct LandmarkInclusion {
    /// Lowest-numbered landmark whose `tree_size > index`.
    pub landmark: AllocatedLandmark,
    /// Log index.
    pub index: u64,
    /// Subscriber serial.
    pub serial: u64,
    /// Covering landmark subtree start.
    pub start: u64,
    /// Covering landmark subtree end, exclusive.
    pub end: u64,
    /// Hash of `[start, end)`.
    pub hash: Hash,
    /// SHA-256 hashes from `subtree_inclusion_proof` for `[start, end)`.
    pub proof: Vec<Hash>,
}

/// An entry that was durably appended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Appended {
    /// Zero-based index in log 1.
    pub index: u64,
    /// `(1 << 48) | index`. Index 0 is [`mtc::MIN_SERIAL`].
    pub serial: u64,
}

/// One non-empty covering half, signed with timestamp 0.
#[derive(Clone, Debug, PartialEq)]
pub struct SignedSubtree {
    /// Inclusive start index.
    pub start: u64,
    /// Exclusive end index.
    pub end: u64,
    /// Subtree hash.
    pub hash: Hash,
    /// Raw ML-DSA-44 signature. Not a checkpoint signature blob.
    pub signature: Vec<u8>,
}

/// Inclusion of one entry in the covering half that contains it.
///
/// `start` and `end` are that half, not the checkpoint interval, unless the
/// half itself is the checkpoint interval.
#[derive(Clone, Debug, PartialEq)]
pub struct Inclusion {
    /// Log index.
    pub index: u64,
    /// Subscriber serial.
    pub serial: u64,
    /// Half start.
    pub start: u64,
    /// Half end, exclusive.
    pub end: u64,
    /// Hash of `[start, end)`.
    pub hash: Hash,
    /// SHA-256 hashes from `subtree_inclusion_proof` for this half.
    pub proof: Vec<Hash>,
    /// CA subtree signature over this half at timestamp 0.
    pub signature: Vec<u8>,
}

/// A CA-signed checkpoint and the inclusions for entries it newly covers.
#[derive(Clone, Debug, PartialEq)]
pub struct Checkpoint {
    /// POSIX seconds. Never zero.
    pub timestamp: u64,
    /// Tree size signed by the checkpoint.
    pub size: u64,
    /// Root hash of that tree.
    pub hash: Hash,
    /// Signed note. The signature carries the non-zero timestamp.
    pub note: Vec<u8>,
    /// Non-empty halves from `Subtree::split_interval`, left then right.
    pub subtrees: Vec<SignedSubtree>,
    /// One proof per entry covered by this checkpoint and not an earlier one.
    pub inclusions: Vec<Inclusion>,
}

/// Covering interval since the previous checkpoint, with the half signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Interval {
    lo: u64,
    hi: u64,
    left: Option<Vec<u8>>,
    right: Option<Vec<u8>>,
}

/// Compact index pointing to one committed line in `coverage.log`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IntervalMeta {
    lo: u64,
    hi: u64,
    offset: u64,
    len: usize,
}

/// Disk-backed `HashReader` that reads committed hashes directly from on-disk
/// `tlog-tiles` hash tiles without keeping all hashes in RAM.
struct DiskHashes<'a> {
    dir: &'a Path,
    size: u64,
}

impl HashReader for DiskHashes<'_> {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        let mut tile_cache: HashMap<(u8, u64), (Tile, Vec<u8>)> = HashMap::new();
        let mut out = Vec::with_capacity(indexes.len());
        let h = TlogTile::HEIGHT;
        let full = u64::from(TlogTile::FULL_WIDTH);
        for &index in indexes {
            let needed = Tile::from_index(h, index);
            let level = needed.level();
            let tile_index = needed.level_index();
            let shift = u32::from(h).saturating_mul(u32::from(level));
            if shift >= 64 {
                return Err(TlogError::IndexesNotInTree);
            }
            let level_total = self.size >> shift;
            let tile_base = tile_index
                .checked_shl(u32::from(h))
                .ok_or(TlogError::BadMath)?;
            if tile_base >= level_total {
                return Err(TlogError::IndexesNotInTree);
            }
            let avail = (level_total - tile_base).min(full);
            let disk_w = u32::try_from(avail).map_err(|_| TlogError::BadMath)?;
            if disk_w < needed.width() {
                return Err(TlogError::IndexesNotInTree);
            }
            let key = (level, tile_index);
            if let std::collections::hash_map::Entry::Vacant(entry) = tile_cache.entry(key) {
                let path = self
                    .dir
                    .join(TlogTile::new(level, tile_index, disk_w, None).path());
                let bytes = fs::read(path).map_err(|_| TlogError::InvalidTile)?;
                let tile = Tile::new(h, level, tile_index, disk_w, None);
                entry.insert((tile, bytes));
            }
            let (tile, bytes) = tile_cache.get(&key).ok_or(TlogError::InvalidTile)?;
            out.push(tile.hash_at_index(bytes, index)?);
        }
        Ok(out)
    }
}

/// Disk-backed hashes plus hashes for an entry that is not committed yet.
struct Overlay<'a> {
    dir: &'a Path,
    committed_size: u64,
    at: u64,
    fresh: &'a [Hash],
}

impl HashReader for Overlay<'_> {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        let committed: Vec<u64> = indexes
            .iter()
            .copied()
            .filter(|&index| index < self.at)
            .collect();
        let mut disk_hashes = if committed.is_empty() {
            Vec::new().into_iter()
        } else {
            DiskHashes {
                dir: self.dir,
                size: self.committed_size,
            }
            .read_hashes(&committed)?
            .into_iter()
        };
        indexes
            .iter()
            .map(|&index| {
                if index < self.at {
                    disk_hashes.next().ok_or(TlogError::IndexesNotInTree)
                } else {
                    let offset =
                        usize::try_from(index - self.at).map_err(|_| TlogError::BadMath)?;
                    self.fresh
                        .get(offset)
                        .copied()
                        .ok_or(TlogError::IndexesNotInTree)
                }
            })
            .collect()
    }
}

/// Disk-backed committed hashes plus in-memory simulated hashes for a tail
/// recovery candidate, enabling full Merkle root verification before touching disk.
struct SimulatedTailHashes<'a> {
    dir: &'a Path,
    committed_size: u64,
    extra: HashMap<u64, Hash>,
}

impl HashReader for SimulatedTailHashes<'_> {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        let mut committed = Vec::new();
        for &index in indexes {
            if !self.extra.contains_key(&index) {
                committed.push(index);
            }
        }
        let mut disk_hashes = if committed.is_empty() {
            Vec::new().into_iter()
        } else {
            DiskHashes {
                dir: self.dir,
                size: self.committed_size,
            }
            .read_hashes(&committed)?
            .into_iter()
        };
        indexes
            .iter()
            .map(|&index| {
                if let Some(&hash) = self.extra.get(&index) {
                    Ok(hash)
                } else {
                    disk_hashes.next().ok_or(TlogError::IndexesNotInTree)
                }
            })
            .collect()
    }
}

/// The hashes needed to extend the last signed tree, kept in memory.
///
/// Tile files can change while the CA runs, so nothing the CA signs is hashed
/// from them. This starts from hashes that reproduce the last signed root and
/// grows only by entries the CA appended itself.
struct SignedTail {
    signed_size: u64,
    signed_root: Hash,
    hashes: HashMap<u64, Hash>,
}

impl HashReader for SignedTail {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        indexes
            .iter()
            .map(|index| {
                self.hashes
                    .get(index)
                    .copied()
                    .ok_or(TlogError::IndexesNotInTree)
            })
            .collect()
    }
}

impl SignedTail {
    /// Reads the signed tree's hashes once from `reader` and requires them to
    /// reproduce `signed_root`.
    fn load<R: HashReader>(
        signed_size: u64,
        signed_root: Hash,
        reader: &R,
    ) -> Result<Self, LogError> {
        let mut tail = Self {
            signed_size,
            signed_root,
            hashes: HashMap::new(),
        };
        if signed_size > 0 {
            let indexes = tree_hash_indexes(signed_size).map_err(|_| LogError::Diverged)?;
            let hashes = reader
                .read_hashes(&indexes)
                .map_err(|_| LogError::Diverged)?;
            tail.hashes = indexes.into_iter().zip(hashes).collect();
        }
        if tree_hash(signed_size, &tail).map_err(|_| LogError::Diverged)? != signed_root {
            return Err(LogError::Diverged);
        }
        Ok(tail)
    }

    /// The hashes that appending `bytes` at `index` completes.
    fn plan(&self, index: u64, bytes: &[u8]) -> Result<Vec<Hash>, LogError> {
        stored_hashes(index, bytes, self).map_err(|_| LogError::Diverged)
    }

    fn extend(&mut self, index: u64, fresh: Vec<Hash>) {
        self.hashes
            .extend((stored_hash_index(0, index)..).zip(fresh));
    }

    /// Root of the first `size` entries, proven to extend the last signed tree.
    fn extended_root(&self, size: u64) -> Result<Hash, LogError> {
        let root = tree_hash(size, self).map_err(|_| LogError::Diverged)?;
        let proof =
            consistency_proof(size, self.signed_size, self).map_err(|_| LogError::Diverged)?;
        verify_consistency_proof(&proof, size, root, self.signed_size, self.signed_root)
            .map_err(|_| LogError::Diverged)?;
        Ok(root)
    }

    /// Makes `(size, root)` the signed tree and drops hashes it no longer needs.
    fn rebase(&mut self, size: u64, root: Hash) -> Result<(), LogError> {
        *self = Self::load(size, root, self)?;
        Ok(())
    }
}

/// Hashes for the next checkpoint, taken from [`SignedTail`] only.
struct VerifiedExtension {
    root: Hash,
    left: Hash,
    right: Hash,
}

/// The CA's authoritative issuance log.
#[must_use]
pub struct IssuanceLog {
    dir: PathBuf,
    _lock: WriterLock,
    identity: CaIdentity,
    public: MlDsaPublicKey,
    size: u64,
    tail: SignedTail,
    entry_cache: BTreeMap<u64, Vec<u8>>,
    interval_index: Vec<IntervalMeta>,
    recent_intervals: VecDeque<Interval>,
    coverage_len: u64,
    landmarks: Vec<AllocatedLandmark>,
    pending_landmark: Option<AllocatedLandmark>,
    note: Vec<u8>,
    timestamp: Option<u64>,
    hwm: Option<SharedFencedHwm>,
    poisoned: bool,
}

impl IssuanceLog {
    /// Opens a log directory using the documentation-PEN development/test default identity.
    ///
    /// # Errors
    ///
    /// Fails if `signer` is not the CA cosigner, the directory is locked, or
    /// the stored tiles do not match the stored entries. A mismatch is not repaired.
    pub fn open(dir: &Path, signer: &dyn Signer) -> Result<Self, LogError> {
        Self::open_with_identity(dir, signer, CaIdentity::documentation_default())
    }

    /// Opens a log directory with an explicit validated [`CaIdentity`], creating it when empty.
    ///
    /// # Errors
    ///
    /// Fails if `signer` is not the CA cosigner, the directory is locked, the
    /// stored checkpoint/origin does not match `identity`, or the stored tiles
    /// do not match the stored entries. A mismatch is not repaired.
    pub fn open_with_identity(
        dir: &Path,
        signer: &dyn Signer,
        identity: CaIdentity,
    ) -> Result<Self, LogError> {
        Self::open_with_identity_and_hwm(dir, signer, identity, None)
    }

    /// Opens a log directory with an explicit validated [`CaIdentity`] and an
    /// optional external fenced [`HighWaterMarkStore`].
    ///
    /// Uses a two-phase protocol: reads the external HWM and verifies local
    /// state first (without fencing out a healthy primary on failure), then
    /// acquires a strictly higher fencing token and re-verifies.
    ///
    /// Refuses startup if the external HWM record is absent while the local log
    /// already has a signed checkpoint or allocated landmarks (use
    /// [`Self::open_with_identity_and_hwm_options`] with `allow_hwm_bootstrap = true`
    /// only for one-time migration of a pre-HWM log).
    ///
    /// # Errors
    ///
    /// Fails closed if `signer` is not the CA cosigner, the directory is locked,
    /// stored tiles/checkpoint diverge, the external HWM cannot be fenced, or a
    /// disk rollback / root mismatch / landmark rollback is detected.
    pub fn open_with_identity_and_hwm(
        dir: &Path,
        signer: &dyn Signer,
        identity: CaIdentity,
        hwm_store: Option<Arc<dyn HighWaterMarkStore>>,
    ) -> Result<Self, LogError> {
        Self::open_with_identity_and_hwm_options(dir, signer, identity, hwm_store, false)
    }

    /// Same as [`Self::open_with_identity_and_hwm`] with an explicit
    /// `allow_hwm_bootstrap` opt-in for one-time migration of an existing log
    /// onto a brand-new external HWM store.
    ///
    /// # Errors
    ///
    /// See [`Self::open_with_identity_and_hwm`].
    pub fn open_with_identity_and_hwm_options(
        dir: &Path,
        signer: &dyn Signer,
        identity: CaIdentity,
        hwm_store: Option<Arc<dyn HighWaterMarkStore>>,
        allow_hwm_bootstrap: bool,
    ) -> Result<Self, LogError> {
        let mut log = Self::open_local_unattached(dir, signer, identity)?;
        if let Some(store) = hwm_store {
            let _ = log.preflight_hwm_read(store.as_ref(), allow_hwm_bootstrap)?;
            log.attach_fenced_hwm(store, allow_hwm_bootstrap)?;
        } else {
            log.discard_uncommitted_landmark_intent();
        }
        Ok(log)
    }

    /// Phase 1 helper: opens and validates local log tiles, checkpoint, and
    /// landmarks WITHOUT acquiring an external HWM fence.
    pub(crate) fn open_local_unattached(
        dir: &Path,
        signer: &dyn Signer,
        identity: CaIdentity,
    ) -> Result<Self, LogError> {
        require_cosigner(signer)?;
        let dir = std::path::absolute(dir)?;
        tiles::create_dir_durably(&dir)?;
        let lock = lock_dir(&dir)?;
        let size = read_size(&dir)?;
        if size.is_none()
            && (dir.join(CHECKPOINT_FILE).exists()
                || dir.join(COVERAGE_JOURNAL).exists()
                || dir.join(LEGACY_COVERAGE_FILE).exists()
                || dir.join(LANDMARKS_FILE).exists())
        {
            // A signed checkpoint without a commit point is not a log we can extend.
            return Err(LogError::Diverged);
        }
        let size = size.unwrap_or(0);
        verify_tiles_streaming(&dir, size)?;
        let loaded = load_checkpoint(&dir, signer.public_key(), &identity, size)?;
        let landmarks = load_landmarks(&dir, size)?;
        let pending_landmark = load_landmark_intent(&dir, &landmarks, size)?;
        let tail = load_signed_tail(&dir, size, &loaded)?;
        Ok(Self {
            dir,
            _lock: lock,
            identity,
            public: signer.public_key().clone(),
            size,
            tail,
            entry_cache: BTreeMap::new(),
            interval_index: loaded.interval_index,
            recent_intervals: loaded.recent_intervals,
            coverage_len: loaded.coverage_len,
            landmarks,
            pending_landmark,
            note: loaded.note,
            timestamp: loaded.timestamp,
            hwm: None,
            poisoned: false,
        })
    }

    /// Phase 1 helper: reads the external HWM (without incrementing the fencing
    /// token) and validates local log size, root hash, and landmark sequence.
    ///
    /// Failing here never fences out a healthy primary on another host.
    pub(crate) fn preflight_hwm_read(
        &self,
        store: &dyn HighWaterMarkStore,
        allow_hwm_bootstrap: bool,
    ) -> Result<Option<HighWaterMark>, LogError> {
        let existing = store.read(self.identity.log_origin(), self.identity.log_number())?;
        match &existing {
            Some(hwm) => {
                self.validate_against_hwm(hwm)?;
            }
            None => {
                if (self.checkpoint_size() > 0 || !self.landmarks.is_empty())
                    && !allow_hwm_bootstrap
                {
                    return Err(LogError::RollbackDetected(
                        "external high-water mark record is absent while local log has signed checkpoints or landmarks (pass --allow-hwm-bootstrap only for initial migration)",
                    ));
                }
            }
        }
        Ok(existing)
    }

    /// Phase 2 helper: acquires a strictly higher fencing token from `store`,
    /// re-verifies all rollback/root/landmark invariants against the fenced
    /// record, and binds the HWM lease to this log handle.
    pub(crate) fn attach_fenced_hwm(
        &mut self,
        store: Arc<dyn HighWaterMarkStore>,
        allow_hwm_bootstrap: bool,
    ) -> Result<(), LogError> {
        let mut leased =
            store.acquire_fence(self.identity.log_origin(), self.identity.log_number())?;
        let checkpoint_size = self.checkpoint_size();
        if leased.size > 0 || leased.landmark_number > 0 {
            self.validate_against_hwm(&leased)?;
        } else if checkpoint_size > 0 || !self.landmarks.is_empty() {
            // Only a brand-new record (fencing_token == 1, version == 1) with explicit
            // bootstrap opt-in may be seeded from an existing pre-HWM local log.
            if !allow_hwm_bootstrap || leased.fencing_token != 1 || leased.version != 1 {
                return Err(LogError::RollbackDetected(
                    "external high-water mark is at size 0 while local log already has signed state",
                ));
            }
            if checkpoint_size > 0 {
                let local_cp_root =
                    tree_hash(checkpoint_size, self).map_err(|_| LogError::Diverged)?;
                leased = store.advance(&leased, checkpoint_size, local_cp_root.0)?;
            }
            if let Some(latest_lm) = self.landmarks.last() {
                leased = store.advance_landmark(&leased, latest_lm.number, latest_lm.tree_size)?;
            }
        }
        // Reconcile any write-ahead `landmarks.intent` left by a crash around
        // `store.advance_landmark`: roll forward `landmarks.log` if the HWM
        // durably committed that exact landmark, otherwise discard the stale intent.
        if let Some(pending) = self.pending_landmark.take() {
            if leased.landmark_number == pending.number
                && leased.landmark_tree_size == pending.tree_size
            {
                let mut next = self.landmarks.clone();
                next.push(pending);
                let encoded = encode_landmarks_journal(&next);
                tiles::write_durably(&self.dir.join(LANDMARKS_FILE), &encoded)?;
                self.landmarks = next;
            }
            clear_landmark_intent(&self.dir);
        }
        self.hwm = Some(SharedFencedHwm::new(store, leased));
        Ok(())
    }

    pub(crate) fn discard_uncommitted_landmark_intent(&mut self) {
        if self.pending_landmark.take().is_some() {
            clear_landmark_intent(&self.dir);
        }
    }

    fn validate_against_hwm(&self, hwm: &HighWaterMark) -> Result<(), LogError> {
        let checkpoint_size = self.checkpoint_size();
        if self.size < hwm.size {
            return Err(LogError::RollbackDetected(
                "local log size is behind external high-water mark",
            ));
        }
        if hwm.size > 0 {
            let local_root = tree_hash(hwm.size, self).map_err(|_| LogError::Diverged)?;
            if local_root.0 != hwm.root {
                return Err(LogError::RollbackDetected(
                    "local Merkle root diverges from external high-water mark",
                ));
            }
            if checkpoint_size > hwm.size {
                return Err(LogError::RollbackDetected(
                    "external high-water mark is behind local signed checkpoint",
                ));
            }
        } else if checkpoint_size > 0 {
            return Err(LogError::RollbackDetected(
                "external high-water mark is at size 0 while local log already has a signed checkpoint",
            ));
        }
        if hwm.landmark_number > 0 {
            if let Some(local_lm) = self
                .landmarks
                .iter()
                .find(|lm| lm.number == hwm.landmark_number)
            {
                if local_lm.tree_size != hwm.landmark_tree_size {
                    return Err(LogError::RollbackDetected(
                        "local landmark tree size diverges from external high-water mark",
                    ));
                }
            } else if let Some(pending) = self.pending_landmark
                && pending.number == hwm.landmark_number
                && pending.tree_size == hwm.landmark_tree_size
                && pending.tree_size <= checkpoint_size
            {
                // Crash occurred after `advance_landmark` committed to the external
                // HWM and before `landmarks.log` was atomically replaced. Phase 2
                // will roll forward `landmarks.log` from `landmarks.intent`.
            } else {
                return Err(LogError::RollbackDetected(
                    "local landmark history is behind external high-water mark",
                ));
            }
        }
        Ok(())
    }

    /// Phase 1 tail-recovery preflight: requires a PRE-EXISTING non-zero
    /// external high-water mark proving no CA checkpoint exists beyond
    /// `mirror_size`, and verifies local prefix consistency WITHOUT acquiring
    /// a fence or mutating disk state.
    pub(crate) fn preflight_tail_recovery(
        &self,
        store: &dyn HighWaterMarkStore,
        mirror_size: u64,
        mirror_root: Hash,
    ) -> Result<HighWaterMark, LogError> {
        let Some(existing) = store.read(self.identity.log_origin(), self.identity.log_number())?
        else {
            return Err(LogError::RollbackDetected(
                "mirror tail recovery requires a pre-existing external high-water mark; escalate --log-number",
            ));
        };
        if existing.size == 0 {
            return Err(LogError::RollbackDetected(
                "mirror tail recovery refuses an uninitialized size-0 external high-water mark; escalate --log-number",
            ));
        }
        if existing.size > mirror_size {
            return Err(LogError::RollbackDetected(
                "external high-water mark exceeds mirror checkpoint; cannot prove tail completeness, escalate --log-number",
            ));
        }
        if existing.size == mirror_size && existing.root != mirror_root.0 {
            return Err(LogError::RollbackDetected(
                "external high-water mark diverges from mirror checkpoint",
            ));
        }
        if existing.size <= self.size {
            let local_root = tree_hash(existing.size, self).map_err(|_| LogError::Diverged)?;
            if local_root.0 != existing.root {
                return Err(LogError::RollbackDetected(
                    "local Merkle root diverges from external high-water mark",
                ));
            }
        }
        if existing.landmark_number > 0 {
            let matches_lm = self.landmarks.iter().any(|lm| {
                lm.number == existing.landmark_number && lm.tree_size == existing.landmark_tree_size
            }) || self.pending_landmark.is_some_and(|pending| {
                pending.number == existing.landmark_number
                    && pending.tree_size == existing.landmark_tree_size
                    && pending.tree_size <= self.checkpoint_size()
            });
            if !matches_lm {
                return Err(LogError::RollbackDetected(
                    "local landmark history rolled back past external high-water mark; escalate --log-number",
                ));
            }
        }
        Ok(existing)
    }

    /// Pre-validates recovered mirror entries and verifies the exact rebuilt
    /// Merkle root at BOTH `mirror_size` and (when `self.size < hwm.size <= mirror_size`)
    /// `hwm.size` strictly in memory BEFORE writing any bytes to disk.
    pub(crate) fn verify_recovered_tail_in_memory(
        &self,
        signer: &dyn Signer,
        entries: &[Vec<u8>],
        mirror_size: u64,
        mirror_root: Hash,
        mirror_ca_note: &[u8],
        hwm: &HighWaterMark,
    ) -> Result<Vec<MtcLogEntry>, LogError> {
        self.same_signer(signer)?;
        if mirror_size <= self.size {
            self.verify_against_mirror_checkpoint(mirror_size, mirror_root)?;
            return Ok(Vec::new());
        }
        let expected_missing = mirror_size - self.size;
        if entries.len() as u64 != expected_missing {
            return Err(LogError::RollbackDetected(
                "mirror tail entry count does not match missing range",
            ));
        }
        let (_, note_size, note_root) =
            verify_note(mirror_ca_note, signer.public_key(), &self.identity)?;
        if note_size != mirror_size || note_root != mirror_root {
            return Err(LogError::RollbackDetected(
                "mirror CA checkpoint note does not match target size/root",
            ));
        }
        let mut decoded_entries = Vec::with_capacity(entries.len());
        let mut sim = SimulatedTailHashes {
            dir: &self.dir,
            committed_size: self.size,
            extra: HashMap::new(),
        };
        let mut next_index = self.size;
        for raw in entries {
            let entry = MtcLogEntry::decode(raw).map_err(|_| LogError::Diverged)?;
            let canonical = accept_entry(&entry)?;
            if canonical.as_slice() != raw.as_slice() {
                return Err(LogError::Diverged);
            }
            let start_idx = stored_hash_index(0, next_index);
            let fresh = stored_hashes(next_index, raw, &sim).map_err(|_| LogError::Diverged)?;
            for (offset, hash) in fresh.into_iter().enumerate() {
                let pos = start_idx
                    .checked_add(offset as u64)
                    .ok_or(LogError::Diverged)?;
                sim.extra.insert(pos, hash);
            }
            next_index = next_index.checked_add(1).ok_or(LogError::Serial)?;
            decoded_entries.push(entry);
        }
        let rebuilt_root = tree_hash(mirror_size, &sim).map_err(|_| LogError::Diverged)?;
        if rebuilt_root != mirror_root {
            return Err(LogError::RollbackDetected(
                "rebuilt local tail root does not match verified mirror checkpoint",
            ));
        }
        if hwm.size > self.size && hwm.size <= mirror_size {
            let intermediate_root = tree_hash(hwm.size, &sim).map_err(|_| LogError::Diverged)?;
            if intermediate_root.0 != hwm.root {
                return Err(LogError::RollbackDetected(
                    "rebuilt local tail diverges from external high-water mark at hwm.size",
                ));
            }
        }
        Ok(decoded_entries)
    }

    /// Acquires the external HWM fence for verified tail recovery and re-checks
    /// that no primary advanced the HWM during preflight.
    pub(crate) fn attach_fenced_hwm_for_tail_recovery(
        &mut self,
        store: Arc<dyn HighWaterMarkStore>,
        expected_hwm: &HighWaterMark,
        mirror_size: u64,
        mirror_root: Hash,
    ) -> Result<(), LogError> {
        let leased = store.acquire_fence(self.identity.log_origin(), self.identity.log_number())?;
        if leased.size == 0
            || leased.size > mirror_size
            || leased.size != expected_hwm.size
            || leased.root != expected_hwm.root
            || leased.landmark_number != expected_hwm.landmark_number
            || leased.landmark_tree_size != expected_hwm.landmark_tree_size
            || leased.bundle_sequence != expected_hwm.bundle_sequence
        {
            return Err(LogError::RollbackDetected(
                "external high-water mark changed during recovery; re-run preflight or escalate --log-number",
            ));
        }
        if leased.size == mirror_size && leased.root != mirror_root.0 {
            return Err(LogError::RollbackDetected(
                "external high-water mark root conflicts with mirror checkpoint",
            ));
        }
        if let Some(pending) = self.pending_landmark.take() {
            if leased.landmark_number == pending.number
                && leased.landmark_tree_size == pending.tree_size
            {
                let mut next = self.landmarks.clone();
                next.push(pending);
                let encoded = encode_landmarks_journal(&next);
                tiles::write_durably(&self.dir.join(LANDMARKS_FILE), &encoded)?;
                self.landmarks = next;
            }
            clear_landmark_intent(&self.dir);
        }
        self.hwm = Some(SharedFencedHwm::new(store, leased));
        Ok(())
    }

    /// Current fenced external high-water mark, if an external store is configured.
    #[must_use]
    pub fn high_water_mark(&self) -> Option<HighWaterMark> {
        self.hwm.as_ref().and_then(SharedFencedHwm::current)
    }

    pub(crate) fn hwm_lease(&self) -> Option<SharedFencedHwm> {
        self.hwm.clone()
    }

    /// Advances the fenced external trust-bundle sequence high-water mark to at
    /// least `floor.max(1)` and strictly past the previous sequence.
    ///
    /// Returns `Ok(None)` when no external [`HighWaterMarkStore`] is configured.
    ///
    /// # Errors
    ///
    /// Fails closed if the log is poisoned or the external HWM rejects the CAS.
    pub fn advance_bundle_sequence(&mut self, floor: u64) -> Result<Option<u64>, LogError> {
        if self.is_poisoned() {
            return Err(LogError::Diverged);
        }
        let Some(hwm) = self.hwm.as_ref() else {
            return Ok(None);
        };
        match hwm.advance_bundle_sequence(floor) {
            Ok(seq) => Ok(Some(seq)),
            Err(err) => {
                if hwm.is_poisoned() {
                    self.poisoned = true;
                }
                Err(LogError::HighWaterMark(err))
            }
        }
    }

    fn poison(&mut self) {
        self.poisoned = true;
        if let Some(hwm) = &self.hwm {
            hwm.poison();
        }
    }

    /// Verifies on startup that the local log has not rolled back behind a
    /// verified mirror checkpoint (`local_size >= mirror_size` and matching
    /// Merkle root hash at `mirror_size`).
    ///
    /// # Errors
    ///
    /// Fails closed with [`LogError::RollbackDetected`] if `self.size < mirror_size`
    /// or the Merkle root at `mirror_size` does not match `mirror_root`.
    pub fn verify_against_mirror_checkpoint(
        &self,
        mirror_size: u64,
        mirror_root: Hash,
    ) -> Result<(), LogError> {
        if self.size < mirror_size {
            return Err(LogError::RollbackDetected(
                "local log size is behind mirror checkpoint",
            ));
        }
        if mirror_size > 0 {
            let local_root = tree_hash(mirror_size, self).map_err(|_| LogError::Diverged)?;
            if local_root != mirror_root {
                return Err(LogError::RollbackDetected(
                    "local Merkle root diverges from mirror checkpoint",
                ));
            }
            if let Some(hwm) = self.high_water_mark()
                && hwm.size == mirror_size
                && hwm.root != mirror_root.0
            {
                return Err(LogError::RollbackDetected(
                    "external high-water mark diverges from mirror checkpoint",
                ));
            }
        }
        Ok(())
    }

    /// Verifies that a `404 Not Found` response from a configured mirror
    /// monitoring prefix is consistent with a brand-new log.
    ///
    /// Fails closed with [`LogError::RollbackDetected`] if the local log
    /// already has a CA-signed checkpoint (`checkpoint_size > 0`) or the
    /// external high-water mark has already advanced past size 0.
    ///
    /// # Errors
    ///
    /// Returns [`LogError::RollbackDetected`] whenever any checkpoint has
    /// already been signed for this log.
    pub fn verify_mirror_monitor_empty(&self) -> Result<(), LogError> {
        if self.checkpoint_size() > 0 {
            return Err(LogError::RollbackDetected(
                "mirror monitor returned 404 Not Found but local log already has a signed checkpoint",
            ));
        }
        if let Some(hwm) = self.high_water_mark()
            && hwm.size > 0
        {
            return Err(LogError::RollbackDetected(
                "mirror monitor returned 404 Not Found but external high-water mark is non-zero",
            ));
        }
        Ok(())
    }

    /// Rebuilds missing local tail entries `[self.size..mirror_size)` from
    /// verified mirror entry tiles and adopts the original CA-signed checkpoint
    /// note covering `mirror_size`.
    ///
    /// Callers MUST first verify that no external high-water mark exists beyond
    /// `mirror_size`. If `external_hwm.size > mirror_size`, tail completeness
    /// cannot be proven and recovery must escalate to the next `--log-number`.
    ///
    /// # Errors
    ///
    /// Fails closed if `mirror_ca_note` does not verify under `signer`, if
    /// `entries` do not yield `mirror_root` at `mirror_size`, or if the external
    /// high-water mark rejects the target state.
    pub fn adopt_recovered_mirror_tail(
        &mut self,
        signer: &dyn Signer,
        entries: &[Vec<u8>],
        mirror_size: u64,
        mirror_root: Hash,
        mirror_ca_note: &[u8],
    ) -> Result<(), LogError> {
        if self.is_poisoned() {
            return Err(LogError::Diverged);
        }
        self.same_signer(signer)?;
        if mirror_size <= self.size {
            return self.verify_against_mirror_checkpoint(mirror_size, mirror_root);
        }
        // Pre-validate every entry AND the rebuilt Merkle root in memory BEFORE
        // writing any bytes to disk so a bad mirror tile never leaves a partial log.
        let hwm_snapshot = self.high_water_mark().ok_or(LogError::RollbackDetected(
            "mirror tail recovery requires a fenced external high-water mark",
        ))?;
        let (note_ts, _, _) = verify_note(mirror_ca_note, signer.public_key(), &self.identity)?;
        let decoded_entries = self.verify_recovered_tail_in_memory(
            signer,
            entries,
            mirror_size,
            mirror_root,
            mirror_ca_note,
            &hwm_snapshot,
        )?;
        for entry in &decoded_entries {
            self.append(entry)?;
        }
        let (left, right) = Subtree::split_interval(self.checkpoint_size(), mirror_size)
            .map_err(|_| LogError::Diverged)?;
        let next = self.verified_extension(&left, &right)?;
        if next.root != mirror_root {
            self.poison();
            return Err(LogError::RollbackDetected(
                "rebuilt local tail root does not match verified mirror checkpoint",
            ));
        }
        let lo = self.checkpoint_size();
        if lo < mirror_size {
            if let Some(hwm) = self.hwm.as_ref() {
                let mut guard = hwm.lock().map_err(|()| LogError::Diverged)?;
                if guard.poisoned {
                    drop(guard);
                    self.poisoned = true;
                    return Err(LogError::Diverged);
                }
                let store = Arc::clone(&guard.store);
                match store.advance(&guard.current, mirror_size, mirror_root.0) {
                    Ok(updated) => guard.current = updated,
                    Err(err) => {
                        if matches!(
                            err,
                            HwmError::Fenced | HwmError::Conflict | HwmError::Rollback
                        ) {
                            guard.poisoned = true;
                            drop(guard);
                            self.poisoned = true;
                        }
                        return Err(LogError::HighWaterMark(err));
                    }
                }
            }
            let left_signed = self.sign_half(signer, &left, next.left)?;
            let right_signed = self.sign_half(signer, &right, next.right)?;
            let interval = Interval {
                lo,
                hi: mirror_size,
                left: left_signed.as_ref().map(|half| half.signature.clone()),
                right: right_signed.as_ref().map(|half| half.signature.clone()),
            };
            let line = encode_interval_line(&interval)?;
            let (offset, len, new_coverage_len) =
                append_coverage_line(&self.dir, self.coverage_len, &line)?;
            if let Err(err) = tiles::write_durably(&self.dir.join(CHECKPOINT_FILE), mirror_ca_note)
            {
                self.poison();
                return Err(err.into());
            }
            self.coverage_len = new_coverage_len;
            self.interval_index.push(IntervalMeta {
                lo,
                hi: mirror_size,
                offset,
                len,
            });
            self.cache_interval(interval);
            self.note = mirror_ca_note.to_vec();
            self.timestamp = Some(note_ts);
            self.rebase_tail(mirror_size, mirror_root)?;
        }
        Ok(())
    }

    /// Validated CA/mirror identity and log number bound to this log.
    #[must_use]
    pub fn identity(&self) -> &CaIdentity {
        &self.identity
    }

    /// Issuance log number (`1..=5`).
    #[must_use]
    pub const fn log_number(&self) -> u16 {
        self.identity.log_number()
    }

    /// Checkpoint and landmark log origin derived from [`Self::identity`].
    #[must_use]
    pub fn log_origin(&self) -> &str {
        self.identity.log_origin()
    }

    /// CA cosigner signed-note key name derived from [`Self::identity`].
    #[must_use]
    pub fn cosigner_name(&self) -> &str {
        self.identity.ca_cosigner_name()
    }

    /// Number of committed entries.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Returns `true` if a prior commit failed after a potentially durable write
    /// (or the external high-water mark lease was fenced/poisoned) and the
    /// handle must be reopened from disk.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned || self.hwm.as_ref().is_some_and(SharedFencedHwm::is_poisoned)
    }

    /// Reads the committed entry bytes at `index` from the bounded cache or on-disk tile.
    ///
    /// # Errors
    ///
    /// Fails if `index` has not been committed or the stored bundle cannot be decoded.
    pub fn entry(&self, index: u64) -> Result<Vec<u8>, LogError> {
        if index >= self.size {
            return Err(LogError::NoInclusion(index));
        }
        if let Some(cached) = self.entry_cache.get(&index) {
            return Ok(cached.clone());
        }
        let full = u64::from(TlogTile::FULL_WIDTH);
        let tile_index = index / full;
        let width = u32::try_from((self.size - tile_index * full).min(full))
            .map_err(|_| LogError::Diverged)?;
        let offset = usize::try_from(index % full).map_err(|_| LogError::Diverged)?;
        let data = read_exact(&self.dir.join(tiles::bundle_path(tile_index, width)))?;
        let mut parsed =
            tiles::decode_bundle_exact(&data, width).map_err(|_| LogError::Diverged)?;
        if offset >= parsed.len() {
            return Err(LogError::Diverged);
        }
        Ok(parsed.swap_remove(offset))
    }

    /// The signed checkpoint note, if `checkpoint` has run.
    #[must_use]
    pub fn checkpoint_note(&self) -> Option<&[u8]> {
        if self.note.is_empty() {
            None
        } else {
            Some(&self.note)
        }
    }

    /// POSIX seconds of the current checkpoint.
    #[must_use]
    pub fn checkpoint_timestamp(&self) -> Option<u64> {
        self.timestamp
    }

    /// Appends an entry the caller has already accepted.
    ///
    /// The index is assigned only after the entry bundle, hash tiles, and
    /// size file are durable. An entry that cannot be encoded does not
    /// advance the size.
    ///
    /// # Errors
    ///
    /// Fails, without consuming an index, if `entry` is not a valid
    /// `MTCLogEntry` or the directory cannot be updated.
    pub fn append(&mut self, entry: &MtcLogEntry) -> Result<Appended, LogError> {
        if self.is_poisoned() {
            return Err(LogError::Diverged);
        }
        let bytes = accept_entry(entry)?;
        let index = self.size;
        let serial =
            pack_serial(self.identity.log_number(), index).map_err(|_| LogError::Serial)?;
        let fresh = self.tail.plan(index, &bytes)?;
        self.write_bundle(index, &bytes)?;
        let written_tiles = self.write_hash_tiles(index, &fresh)?;
        let new_size = index.checked_add(1).ok_or(LogError::Serial)?;
        if let Err(err) = tiles::write_durably(
            &self.dir.join(SIZE_FILE),
            format!("{new_size}\n").as_bytes(),
        ) {
            // The atomic rename may have committed before directory sync failed;
            // poison the handle so callers must reopen from disk instead of reusing `index`.
            self.poison();
            return Err(err.into());
        }
        self.size = new_size;
        self.tail.extend(index, fresh);
        self.cache_entry(index, bytes);
        self.prune_superseded_partials(index, &written_tiles);
        Ok(Appended { index, serial })
    }

    /// Signs one checkpoint over every entry appended since the previous one.
    ///
    /// The checkpoint timestamp is the current POSIX second and is not zero.
    /// Subtree signatures use timestamp 0 and cover only the non-empty halves
    /// of `Subtree::split_interval`. Calling this again with no new entries
    /// returns the stored checkpoint and does not sign a second note.
    ///
    /// # Errors
    ///
    /// Fails if `signer` is not the CA cosigner that opened the log, the
    /// clock cannot produce a monotonic non-zero timestamp, or there is nothing to sign.
    pub fn checkpoint(&mut self, signer: &dyn Signer) -> Result<Checkpoint, LogError> {
        let timestamp = posix_now()?;
        self.checkpoint_at(signer, timestamp)
    }

    pub(crate) fn checkpoint_at(
        &mut self,
        signer: &dyn Signer,
        timestamp: u64,
    ) -> Result<Checkpoint, LogError> {
        if self.is_poisoned() {
            return Err(LogError::Diverged);
        }
        self.same_signer(signer)?;
        let size = self.size;
        let lo = self.checkpoint_size();
        if size == lo {
            return self.stored_checkpoint(size);
        }
        if timestamp == 0 || self.timestamp.is_some_and(|prev| timestamp < prev) {
            return Err(LogError::Timestamp);
        }
        // CQRP §2.4.3.2 requires `entry.notBefore <= first_checkpoint_timestamp`
        // and `first_checkpoint_timestamp - entry.notBefore <= 24h`.
        let (batch_floor, batch_ceiling) = self.batch_not_before_window(lo, size)?;
        if timestamp < batch_floor || batch_ceiling.is_some_and(|ceil| timestamp > ceil) {
            return Err(LogError::Timestamp);
        }
        let (left, right) = Subtree::split_interval(lo, size).map_err(|_| LogError::Diverged)?;
        let next = self.verified_extension(&left, &right)?;
        let root = next.root;
        // Durably advance the external fenced high-water mark BEFORE emitting any
        // CA subtree or checkpoint signature; fail closed if fencing or CAS fails.
        if let Some(hwm) = self.hwm.as_ref() {
            let mut guard = hwm.lock().map_err(|()| LogError::Diverged)?;
            if guard.poisoned {
                drop(guard);
                self.poisoned = true;
                return Err(LogError::Diverged);
            }
            // The mark can be ahead of the last checkpoint after a crash; the new
            // tree must extend it too.
            if guard.current.size > 0
                && !tree_hash(guard.current.size, &self.tail)
                    .is_ok_and(|hash| hash.0 == guard.current.root)
            {
                guard.poisoned = true;
                drop(guard);
                self.poisoned = true;
                return Err(LogError::Diverged);
            }
            let store = Arc::clone(&guard.store);
            let current_hwm = &mut guard.current;
            let advance_result = store.advance(current_hwm, size, root.0);
            match advance_result {
                Ok(updated) => *current_hwm = updated,
                Err(HwmError::Conflict) => {
                    // Recover cleanly if a previous helper call timed out after
                    // committing under OUR fencing token (either this exact size,
                    // an earlier prefix whose Merkle root matches our local log,
                    // or a trust-bundle sequence advance under our fence).
                    let fresh = store
                        .read(self.identity.log_origin(), self.identity.log_number())
                        .ok()
                        .flatten();
                    match fresh {
                        Some(fresh)
                            if fresh.fencing_token == current_hwm.fencing_token
                                && fresh.size == size
                                && fresh.root == root.0
                                && fresh.landmark_number == current_hwm.landmark_number
                                && fresh.landmark_tree_size == current_hwm.landmark_tree_size
                                && fresh.bundle_sequence >= current_hwm.bundle_sequence =>
                        {
                            *current_hwm = fresh;
                        }
                        Some(fresh)
                            if fresh.fencing_token == current_hwm.fencing_token
                                && fresh.size >= current_hwm.size
                                && fresh.size < size
                                && fresh.landmark_number == current_hwm.landmark_number
                                && fresh.landmark_tree_size == current_hwm.landmark_tree_size
                                && fresh.bundle_sequence >= current_hwm.bundle_sequence
                                && (fresh.size == 0
                                    || tree_hash(fresh.size, &self.tail)
                                        .is_ok_and(|h| h.0 == fresh.root)) =>
                        {
                            match store.advance(&fresh, size, root.0) {
                                Ok(updated) => *current_hwm = updated,
                                Err(err) => {
                                    if matches!(
                                        err,
                                        HwmError::Fenced | HwmError::Conflict | HwmError::Rollback
                                    ) {
                                        guard.poisoned = true;
                                        drop(guard);
                                        self.poisoned = true;
                                    }
                                    return Err(LogError::HighWaterMark(err));
                                }
                            }
                        }
                        _ => {
                            guard.poisoned = true;
                            drop(guard);
                            self.poisoned = true;
                            return Err(LogError::HighWaterMark(HwmError::Conflict));
                        }
                    }
                }
                Err(err) => {
                    if matches!(err, HwmError::Fenced | HwmError::Rollback) {
                        guard.poisoned = true;
                        drop(guard);
                        self.poisoned = true;
                    }
                    return Err(LogError::HighWaterMark(err));
                }
            }
        }
        let left_signed = self.sign_half(signer, &left, next.left)?;
        let right_signed = self.sign_half(signer, &right, next.right)?;
        let note = sign_checkpoint_note(signer, &self.identity, timestamp, size, root)?;
        let interval = Interval {
            lo,
            hi: size,
            left: left_signed.as_ref().map(|half| half.signature.clone()),
            right: right_signed.as_ref().map(|half| half.signature.clone()),
        };
        let line = encode_interval_line(&interval)?;
        // Append O(1) interval line to coverage.log before committing the
        // checkpoint note. Any uncommitted tail is truncated on recovery.
        let (offset, len, new_coverage_len) =
            append_coverage_line(&self.dir, self.coverage_len, &line)?;
        if let Err(err) = tiles::write_durably(&self.dir.join(CHECKPOINT_FILE), &note) {
            self.poison();
            return Err(err.into());
        }
        self.coverage_len = new_coverage_len;
        self.interval_index.push(IntervalMeta {
            lo,
            hi: size,
            offset,
            len,
        });
        self.cache_interval(interval);
        self.note = note;
        self.timestamp = Some(timestamp);
        self.rebase_tail(size, root)?;
        self.checkpoint_view(timestamp, lo, size, root, left_signed, right_signed)
    }

    /// Inclusion proof of `index` against the half that contains it.
    ///
    /// # Errors
    ///
    /// Fails if `index` is not inside a signed checkpoint.
    pub fn inclusion(&self, index: u64) -> Result<Inclusion, LogError> {
        let serial = pack_serial(self.identity.log_number(), index)
            .map_err(|_| LogError::NoInclusion(index))?;
        let slot = self
            .interval_index
            .partition_point(|interval| interval.hi <= index);
        let meta = self
            .interval_index
            .get(slot)
            .copied()
            .filter(|interval| (interval.lo..interval.hi).contains(&index))
            .ok_or(LogError::NoInclusion(index))?;
        let interval = self.load_interval(meta)?;
        let (left, right) =
            Subtree::split_interval(interval.lo, interval.hi).map_err(|_| LogError::Diverged)?;
        let (subtree, signature) = if left.contains(index) {
            (&left, interval.left.as_deref())
        } else if right.contains(index) {
            (&right, interval.right.as_deref())
        } else {
            return Err(LogError::Diverged);
        };
        // An empty half cannot contain an index. The checkpoint interval is
        // not substituted when it is not this half.
        let signature = signature.ok_or(LogError::Diverged)?;
        let proof =
            subtree_inclusion_proof(subtree, index, self).map_err(|_| LogError::Diverged)?;
        let hash = subtree_hash(subtree, self).map_err(|_| LogError::Diverged)?;
        Ok(Inclusion {
            index,
            serial,
            start: subtree.lo(),
            end: subtree.hi(),
            hash,
            proof,
            signature: signature.to_vec(),
        })
    }

    fn cache_entry(&mut self, index: u64, bytes: Vec<u8>) {
        self.entry_cache.insert(index, bytes);
        while self.entry_cache.len() > MAX_CACHED_ENTRIES {
            let _ = self.entry_cache.pop_first();
        }
    }

    fn cache_interval(&mut self, interval: Interval) {
        self.recent_intervals.push_back(interval);
        while self.recent_intervals.len() > MAX_CACHED_INTERVALS {
            let _ = self.recent_intervals.pop_front();
        }
    }

    fn load_interval(&self, meta: IntervalMeta) -> Result<Interval, LogError> {
        if let Some(cached) = self
            .recent_intervals
            .iter()
            .find(|interval| interval.lo == meta.lo && interval.hi == meta.hi)
        {
            return Ok(cached.clone());
        }
        // Page historical interval on demand and verify its ML-DSA-44 half signatures.
        let mut file = File::open(self.dir.join(COVERAGE_JOURNAL))?;
        file.seek(SeekFrom::Start(meta.offset))?;
        let mut buf = vec![0u8; meta.len];
        file.read_exact(&mut buf)?;
        let text = std::str::from_utf8(&buf).map_err(|_| LogError::Diverged)?;
        let line = text.strip_suffix('\n').ok_or(LogError::Diverged)?;
        let interval = decode_interval_line(meta.lo, line)?;
        if interval.hi != meta.hi {
            return Err(LogError::Diverged);
        }
        let verifier = verifier_for(&self.public, &self.identity)?;
        let (left, right) =
            Subtree::split_interval(interval.lo, interval.hi).map_err(|_| LogError::Diverged)?;
        verify_half(
            &self.public,
            &verifier,
            &self.identity,
            self,
            &left,
            interval.left.as_deref(),
        )?;
        verify_half(
            &self.public,
            &verifier,
            &self.identity,
            self,
            &right,
            interval.right.as_deref(),
        )?;
        Ok(interval)
    }

    /// Number of entries covered by the latest CA-signed checkpoint.
    #[must_use]
    pub fn checkpoint_size(&self) -> u64 {
        self.interval_index.last().map_or(0, |interval| interval.hi)
    }

    /// All durably allocated landmarks in ascending landmark-number order.
    #[must_use]
    pub fn landmarks(&self) -> &[AllocatedLandmark] {
        &self.landmarks
    }

    /// Most recently allocated landmark, if any.
    #[must_use]
    pub fn latest_landmark(&self) -> Option<AllocatedLandmark> {
        self.landmarks.last().copied()
    }

    /// Builds the strict `c2sp.org/mtc-tlog@v0.2.0` `/landmarks` document at `now`.
    ///
    /// # Errors
    ///
    /// Fails if `now == 0` or the persisted landmark history is inconsistent.
    pub fn landmarks_document(&self, now: u64) -> Result<LandmarkDocument, LogError> {
        let history: Vec<Landmark> = self
            .landmarks
            .iter()
            .copied()
            .map(AllocatedLandmark::to_landmark)
            .collect();
        LandmarkDocument::from_history(&history, now).map_err(|_| LogError::Diverged)
    }

    /// Allocates and durably persists the next landmark covering `target_tree_size`
    /// (`PLANTS-09` §§6.4.1–6.4.2, `CQRP` §2.6.2).
    ///
    /// Skips allocation and returns `Ok(None)` when `target_tree_size == prev_landmark.tree_size`
    /// (including `target_tree_size == 0`) so `/landmarks` tree sizes remain strictly monotonic.
    ///
    /// Enforces `expiry = max(now + max_cert_lifetime, max_not_after_in_prefix, prev_landmark.expiry)`
    /// and bounds both active landmarks (`expiry >= now`) and rolling 7-day allocations by
    /// `max_active_landmarks` (`<= CQRP_MAX_ACTIVE_LANDMARKS`).
    ///
    /// # Errors
    ///
    /// Fails if the log is poisoned, `now == 0` or moved backwards past the previous
    /// landmark allocation, `target_tree_size` exceeds the committed log size or shrinks
    /// below the previous landmark, the active/7-day cap is reached, or disk persistence fails.
    pub fn allocate_landmark_at(
        &mut self,
        target_tree_size: u64,
        now: u64,
        max_cert_lifetime: u64,
        max_active_landmarks: usize,
        extra_prefix_max_not_after: u64,
    ) -> Result<Option<AllocatedLandmark>, LogError> {
        if self.is_poisoned() {
            return Err(LogError::Diverged);
        }
        if now == 0 {
            return Err(LogError::Timestamp);
        }
        if max_active_landmarks == 0 || max_active_landmarks > CQRP_MAX_ACTIVE_LANDMARKS {
            return Err(LogError::Refused);
        }
        if target_tree_size > self.size || target_tree_size > MAX_LANDMARK_VALUE {
            return Err(LogError::Diverged);
        }
        let (prev_number, prev_tree_size, prev_expiry) = match self.landmarks.last() {
            Some(prev) => {
                if now < prev.allocated_at {
                    return Err(LogError::Timestamp);
                }
                (prev.number, prev.tree_size, prev.expiry)
            }
            None => (0, 0, 0),
        };
        let allocated = if let Some(pending) = self.pending_landmark {
            // A prior `advance_landmark` call returned an uncertain `Backend`
            // error (e.g. helper timeout) after durably writing `landmarks.intent`.
            // Reuse that exact pending landmark verbatim so we NEVER overwrite
            // `landmarks.intent` with a larger tree size while the HWM may have
            // committed `pending`.
            pending
        } else {
            if target_tree_size < prev_tree_size {
                return Err(LogError::Diverged);
            }
            if target_tree_size == prev_tree_size {
                // PLANTS-09 §6.4.2 step 4.1: skip when idle so tree sizes stay strictly monotonic.
                return Ok(None);
            }
            let active_count = self.landmarks.iter().filter(|lm| lm.expiry >= now).count();
            if active_count >= max_active_landmarks {
                return Err(LogError::LandmarkCapReached);
            }
            let window_start = now.saturating_sub(SEVEN_DAYS_SECS);
            let rolling_7d = self
                .landmarks
                .iter()
                .filter(|lm| lm.allocated_at > window_start)
                .count();
            if rolling_7d >= max_active_landmarks {
                return Err(LogError::LandmarkCapReached);
            }
            let number = prev_number.checked_add(1).ok_or(LogError::Serial)?;
            if number > MAX_LANDMARK_VALUE {
                return Err(LogError::Serial);
            }
            let slice_max_not_after =
                self.max_not_after_in_range(prev_tree_size, target_tree_size)?;
            let baseline = now
                .checked_add(max_cert_lifetime)
                .ok_or(LogError::Timestamp)?;
            let expiry = baseline
                .max(slice_max_not_after)
                .max(extra_prefix_max_not_after)
                .max(prev_expiry);
            let fresh = AllocatedLandmark {
                number,
                tree_size: target_tree_size,
                expiry,
                allocated_at: now,
            };
            // Write durable local `landmarks.intent` BEFORE advancing the external
            // landmark HWM so a crash or timeout between HWM commit and `landmarks.log`
            // replacement cleanly rolls forward on restart or retry, while a restored
            // pre-landmark snapshot (lacking `landmarks.intent`) still fails closed.
            if self.hwm.is_some() {
                tiles::write_durably(
                    &self.dir.join(LANDMARKS_INTENT_FILE),
                    &encode_landmark_intent(fresh),
                )?;
                self.pending_landmark = Some(fresh);
            }
            fresh
        };
        if let Some(hwm) = self.hwm.as_ref() {
            let mut guard = hwm.lock().map_err(|()| LogError::Diverged)?;
            if guard.poisoned {
                drop(guard);
                self.poisoned = true;
                return Err(LogError::Diverged);
            }
            let store = Arc::clone(&guard.store);
            let current_hwm = &mut guard.current;
            match store.advance_landmark(current_hwm, allocated.number, allocated.tree_size) {
                Ok(updated) => *current_hwm = updated,
                Err(HwmError::Conflict) => {
                    let fresh = store
                        .read(self.identity.log_origin(), self.identity.log_number())
                        .ok()
                        .flatten();
                    match fresh {
                        Some(fresh)
                            if fresh.fencing_token == current_hwm.fencing_token
                                && fresh.landmark_number == allocated.number
                                && fresh.landmark_tree_size == allocated.tree_size
                                && fresh.size >= current_hwm.size
                                && fresh.size <= self.size
                                && fresh.bundle_sequence >= current_hwm.bundle_sequence =>
                        {
                            *current_hwm = fresh;
                        }
                        Some(fresh)
                            if fresh.fencing_token == current_hwm.fencing_token
                                && fresh.landmark_number == prev_number
                                && fresh.landmark_tree_size == prev_tree_size
                                && fresh.size >= current_hwm.size
                                && fresh.size <= self.size
                                && fresh.bundle_sequence >= current_hwm.bundle_sequence =>
                        {
                            match store.advance_landmark(
                                &fresh,
                                allocated.number,
                                allocated.tree_size,
                            ) {
                                Ok(updated) => *current_hwm = updated,
                                Err(err) => {
                                    if matches!(err, HwmError::Fenced | HwmError::Rollback) {
                                        guard.poisoned = true;
                                        drop(guard);
                                        self.pending_landmark = None;
                                        clear_landmark_intent(&self.dir);
                                        self.poisoned = true;
                                    } else if matches!(err, HwmError::Conflict) {
                                        guard.poisoned = true;
                                        drop(guard);
                                        self.poisoned = true;
                                    }
                                    return Err(LogError::HighWaterMark(err));
                                }
                            }
                        }
                        _ => {
                            guard.poisoned = true;
                            drop(guard);
                            self.poisoned = true;
                            return Err(LogError::HighWaterMark(HwmError::Conflict));
                        }
                    }
                }
                Err(err) => {
                    if matches!(err, HwmError::Fenced | HwmError::Rollback) {
                        guard.poisoned = true;
                        drop(guard);
                        self.pending_landmark = None;
                        clear_landmark_intent(&self.dir);
                        self.poisoned = true;
                    }
                    return Err(LogError::HighWaterMark(err));
                }
            }
        }
        let mut next = self.landmarks.clone();
        next.push(allocated);
        let encoded = encode_landmarks_journal(&next);
        if let Err(err) = tiles::write_durably(&self.dir.join(LANDMARKS_FILE), &encoded) {
            self.poison();
            return Err(err.into());
        }
        self.pending_landmark = None;
        clear_landmark_intent(&self.dir);
        self.landmarks = next;
        Ok(Some(allocated))
    }

    /// Inclusion proof of `index` against the lowest-numbered allocated landmark
    /// whose `tree_size > index` (`PLANTS-09` §6.4.4).
    ///
    /// Returns `Ok(None)` when no allocated landmark covers `index` yet.
    ///
    /// # Errors
    ///
    /// Fails if `index` does not pack into log 1 or the stored Merkle tiles diverge.
    pub fn landmark_inclusion(&self, index: u64) -> Result<Option<LandmarkInclusion>, LogError> {
        let serial = pack_serial(self.identity.log_number(), index)
            .map_err(|_| LogError::NoInclusion(index))?;
        let slot = self
            .landmarks
            .partition_point(|landmark| landmark.tree_size <= index);
        let Some(&landmark) = self.landmarks.get(slot) else {
            return Ok(None);
        };
        let prev_tree_size = if slot == 0 {
            0
        } else {
            self.landmarks[slot - 1].tree_size
        };
        let subtree = covering_landmark_subtree(prev_tree_size, landmark.tree_size, index)
            .map_err(|_| LogError::Diverged)?;
        let proof =
            subtree_inclusion_proof(&subtree, index, self).map_err(|_| LogError::Diverged)?;
        let hash = subtree_hash(&subtree, self).map_err(|_| LogError::Diverged)?;
        Ok(Some(LandmarkInclusion {
            landmark,
            index,
            serial,
            start: subtree.lo(),
            end: subtree.hi(),
            hash,
            proof,
        }))
    }

    fn max_not_after_in_range(&self, lo: u64, hi: u64) -> Result<u64, LogError> {
        let mut max_na = 0u64;
        for index in lo..hi {
            let raw = self.entry(index)?;
            let entry = MtcLogEntry::decode(&raw).map_err(|_| LogError::Diverged)?;
            if let mtc::MtcLogEntryBody::Tbs(tbs) = entry.body {
                let na = tbs.validity.not_after.to_unix_duration().as_secs();
                max_na = max_na.max(na);
            }
        }
        Ok(max_na)
    }

    /// `notBefore` limits of the unsigned entries `lo..hi`, which must still be
    /// the entries that were appended.
    fn batch_not_before_window(
        &mut self,
        lo: u64,
        hi: u64,
    ) -> Result<(u64, Option<u64>), LogError> {
        const MAX_CHECKPOINT_DELAY_SECS: u64 = 86_400;
        let mut floor = 0u64;
        let mut ceiling: Option<u64> = None;
        for index in lo..hi {
            let raw = self.entry(index)?;
            if self.tail.hashes.get(&stored_hash_index(0, index)) != Some(&record_hash(&raw)) {
                self.poison();
                return Err(LogError::Diverged);
            }
            let entry = MtcLogEntry::decode(&raw).map_err(|_| LogError::Diverged)?;
            if let mtc::MtcLogEntryBody::Tbs(tbs) = entry.body {
                let nb = tbs.validity.not_before.to_unix_duration().as_secs();
                floor = floor.max(nb);
                let entry_ceil = nb.saturating_add(MAX_CHECKPOINT_DELAY_SECS);
                ceiling = Some(ceiling.map_or(entry_ceil, |prev| prev.min(entry_ceil)));
            }
        }
        Ok((floor, ceiling))
    }

    fn same_signer(&self, signer: &dyn Signer) -> Result<(), LogError> {
        require_cosigner(signer)?;
        if signer.public_key().spki_der() != self.public.spki_der() {
            return Err(LogError::SignerMismatch);
        }
        Ok(())
    }

    /// Hashes the next checkpoint may sign, or an error if the tree does not
    /// extend the last signed one or the tiles on disk disagree with it.
    ///
    /// A disagreement stops the log: it must be reopened, which checks every
    /// stored entry and tile.
    fn verified_extension(
        &mut self,
        left: &Subtree,
        right: &Subtree,
    ) -> Result<VerifiedExtension, LogError> {
        let next = VerifiedExtension {
            root: self.tail.extended_root(self.size)?,
            left: subtree_hash(left, &self.tail).map_err(|_| LogError::Diverged)?,
            right: subtree_hash(right, &self.tail).map_err(|_| LogError::Diverged)?,
        };
        // Relying parties and the mirror read the tiles, so they must describe
        // the tree that is about to be signed.
        let stored = VerifiedExtension {
            root: tree_hash(self.size, self).map_err(|_| LogError::Diverged)?,
            left: subtree_hash(left, self).map_err(|_| LogError::Diverged)?,
            right: subtree_hash(right, self).map_err(|_| LogError::Diverged)?,
        };
        if (stored.root, stored.left, stored.right) != (next.root, next.left, next.right) {
            tracing::error!(size = self.size, "log.tiles_changed");
            self.poison();
            return Err(LogError::Diverged);
        }
        Ok(next)
    }

    fn rebase_tail(&mut self, size: u64, root: Hash) -> Result<(), LogError> {
        self.tail.rebase(size, root).inspect_err(|_| {
            self.poisoned = true;
        })
    }

    fn write_bundle(&self, index: u64, bytes: &[u8]) -> Result<(), LogError> {
        let full = u64::from(TlogTile::FULL_WIDTH);
        let tile_index = index / full;
        let width_before = u32::try_from(index % full).map_err(|_| LogError::Diverged)?;
        let width_after = width_before.checked_add(1).ok_or(LogError::Diverged)?;
        let mut body = if width_before == 0 {
            Vec::new()
        } else {
            let existing =
                read_exact(&self.dir.join(tiles::bundle_path(tile_index, width_before)))?;
            let parsed = tiles::decode_bundle_exact(&existing, width_before)
                .map_err(|_| LogError::Diverged)?;
            // Verify every entry in the existing partial bundle against the
            // committed level-0 hash tile (and cache when populated) so on-disk
            // corruption is never silently carried forward even when uncached.
            let expected_tile = read_exact(
                &self
                    .dir
                    .join(TlogTile::new(0, tile_index, width_before, None).path()),
            )?;
            let mut actual_hashes = Vec::with_capacity(parsed.len() * 32);
            let base = tile_index * full;
            for (offset, entry) in parsed.iter().enumerate() {
                let at = base + u64::try_from(offset).map_err(|_| LogError::Diverged)?;
                if let Some(cached) = self.entry_cache.get(&at)
                    && cached.as_slice() != entry.as_slice()
                {
                    return Err(LogError::Diverged);
                }
                actual_hashes.extend_from_slice(&record_hash(entry).0);
            }
            if actual_hashes != expected_tile {
                return Err(LogError::Diverged);
            }
            existing
        };
        tiles::append_entry(&mut body, bytes).map_err(|_| LogError::Refused)?;
        tiles::write_durably(
            &self.dir.join(tiles::bundle_path(tile_index, width_after)),
            &body,
        )?;
        Ok(())
    }

    fn write_hash_tiles(&self, index: u64, fresh: &[Hash]) -> Result<Vec<TlogTile>, LogError> {
        let start = stored_hash_index(0, index);
        let overlay = Overlay {
            dir: &self.dir,
            committed_size: self.size,
            at: start,
            fresh,
        };
        let new_size = index.checked_add(1).ok_or(LogError::Serial)?;
        let tiles = TlogTile::new_tiles(index, new_size);
        for tile in &tiles {
            let data = tile.read_data(&overlay).map_err(|_| LogError::Diverged)?;
            // New widths use a new path. A committed tile file is not replaced.
            tiles::write_durably(&self.dir.join(tile.path()), &data)?;
        }
        Ok(tiles)
    }

    /// Best-effort deletion of partial bundles and partial hash tiles superseded
    /// by the just-committed `index` (prevents 128.5x disk amplification).
    fn prune_superseded_partials(&self, index: u64, written_tiles: &[TlogTile]) {
        let full = u64::from(TlogTile::FULL_WIDTH);
        let tile_index = index / full;
        if let Ok(width_before) = u32::try_from(index % full)
            && width_before > 0
        {
            let _ = fs::remove_file(self.dir.join(tiles::bundle_path(tile_index, width_before)));
        }
        for tile in written_tiles {
            if let Some(prev_width) = tile.width().checked_sub(1)
                && prev_width > 0
            {
                let prev = TlogTile::new(tile.level(), tile.level_index(), prev_width, None);
                let _ = fs::remove_file(self.dir.join(prev.path()));
            }
        }
    }

    fn sign_half(
        &self,
        signer: &dyn Signer,
        subtree: &Subtree,
        hash: Hash,
    ) -> Result<Option<SignedSubtree>, LogError> {
        if subtree.lo() == subtree.hi() {
            return Ok(None);
        }
        let signature = sign_subtree(signer, &self.identity, subtree.lo(), subtree.hi(), &hash)?;
        Ok(Some(SignedSubtree {
            start: subtree.lo(),
            end: subtree.hi(),
            hash,
            signature,
        }))
    }

    fn stored_checkpoint(&mut self, size: u64) -> Result<Checkpoint, LogError> {
        let timestamp = self.timestamp.ok_or(LogError::Refused)?;
        let root = tree_hash(size, self).map_err(|_| LogError::Diverged)?;
        if (size, root) != (self.tail.signed_size, self.tail.signed_root) {
            self.poison();
            return Err(LogError::Diverged);
        }
        let last_meta = self
            .interval_index
            .last()
            .copied()
            .ok_or(LogError::Refused)?;
        let last = self.load_interval(last_meta)?;
        let (left, right) = halves_from_interval(self, &last)?;
        let mut subtrees = Vec::new();
        if let Some(half) = left {
            subtrees.push(half);
        }
        if let Some(half) = right {
            subtrees.push(half);
        }
        Ok(Checkpoint {
            timestamp,
            size,
            hash: root,
            note: self.note.clone(),
            subtrees,
            inclusions: Vec::new(),
        })
    }

    fn checkpoint_view(
        &mut self,
        timestamp: u64,
        lo: u64,
        size: u64,
        root: Hash,
        left: Option<SignedSubtree>,
        right: Option<SignedSubtree>,
    ) -> Result<Checkpoint, LogError> {
        let mut subtrees = Vec::new();
        if let Some(half) = left {
            subtrees.push(half);
        }
        if let Some(half) = right {
            subtrees.push(half);
        }
        let mut inclusions = Vec::new();
        for index in lo..size {
            let inclusion = self.inclusion(index)?;
            // `inclusion` reads tiles again, so match it to what was signed.
            if !subtrees.iter().any(|half| {
                (half.start, half.end, half.hash)
                    == (inclusion.start, inclusion.end, inclusion.hash)
            }) {
                self.poison();
                return Err(LogError::Diverged);
            }
            inclusions.push(inclusion);
        }
        Ok(Checkpoint {
            timestamp,
            size,
            hash: root,
            note: self.note.clone(),
            subtrees,
            inclusions,
        })
    }
}

impl HashReader for IssuanceLog {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        DiskHashes {
            dir: &self.dir,
            size: self.size,
        }
        .read_hashes(indexes)
    }
}

fn require_cosigner(signer: &dyn Signer) -> Result<(), LogError> {
    if signer.role() != SignerRole::CaCosigner {
        return Err(LogError::Role(signer.role()));
    }
    Ok(())
}

fn accept_entry(entry: &MtcLogEntry) -> Result<Vec<u8>, LogError> {
    if !entry.extensions.is_empty() {
        return Err(LogError::Refused);
    }
    let bytes = entry.encode().map_err(|_| LogError::Refused)?;
    let decoded = MtcLogEntry::decode(&bytes).map_err(|_| LogError::Refused)?;
    if decoded != *entry {
        return Err(LogError::Refused);
    }
    Ok(bytes)
}

fn posix_now() -> Result<u64, LogError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| LogError::Timestamp)?
        .as_secs();
    if secs == 0 {
        return Err(LogError::Timestamp);
    }
    Ok(secs)
}

fn cosigner_name(identity: &CaIdentity) -> Result<KeyName, LogError> {
    KeyName::new(identity.ca_cosigner_name().to_owned()).map_err(LogError::Note)
}

fn verifier_for(
    public: &MlDsaPublicKey,
    identity: &CaIdentity,
) -> Result<SubtreeV1NoteVerifier, LogError> {
    let name = cosigner_name(identity)?;
    let mut material = Vec::with_capacity(1 + public.raw().len());
    material.push(SignatureType::MlDsa44 as u8);
    material.extend_from_slice(public.raw());
    let id = compute_key_id(&name, &material[..1], &material[1..]);
    let encoded = format!("{name}+{id:08x}+{}", STANDARD.encode(&material));
    SubtreeV1NoteVerifier::new_from_encoded_key(&encoded).map_err(LogError::Note)
}

fn sign_subtree(
    signer: &dyn Signer,
    identity: &CaIdentity,
    start: u64,
    end: u64,
    hash: &Hash,
) -> Result<Vec<u8>, LogError> {
    let name = cosigner_name(identity)?;
    // Timestamp 0 is the subtree statement. A checkpoint uses a non-zero time.
    let message = build_cosigned_message(&name, 0, identity.log_origin(), start, end, hash);
    let signature = signer.sign(&message).map_err(|_| LogError::Signature)?;
    if signature.len() != MlDsaLevel::L44.signature_len() {
        return Err(LogError::Signature);
    }
    signer
        .public_key()
        .verify(&message, &signature)
        .map_err(|_| LogError::Signature)?;
    Ok(signature)
}

fn sign_checkpoint_note(
    signer: &dyn Signer,
    identity: &CaIdentity,
    timestamp: u64,
    size: u64,
    root: Hash,
) -> Result<Vec<u8>, LogError> {
    if timestamp == 0 {
        return Err(LogError::Timestamp);
    }
    let text = CheckpointText::new(identity.log_origin(), size, root, &[])
        .map_err(|_| LogError::Checkpoint)?;
    let name = cosigner_name(identity)?;
    let message = build_cosigned_message(&name, timestamp, identity.log_origin(), 0, size, &root);
    let raw = signer.sign(&message).map_err(|_| LogError::Signature)?;
    if raw.len() != MlDsaLevel::L44.signature_len() {
        return Err(LogError::Signature);
    }
    signer
        .public_key()
        .verify(&message, &raw)
        .map_err(|_| LogError::Signature)?;
    let verifier = verifier_for(signer.public_key(), identity)?;
    let blob = checkpoint_cosignature(timestamp, &raw);
    let signature = NoteSignature::new(name, verifier.key_id(), blob);
    let note = Note::new(&text.to_bytes(), &[signature])?;
    Ok(note.to_bytes())
}

/// Exclusive writer-lock guard that explicitly releases the `flock` on drop.
///
/// Relying on `close(2)` alone leaves the lock held if a sibling thread
/// briefly duplicates the open file description during `fork(2)` before
/// `execve(2)` closes `O_CLOEXEC` descriptors. Calling `File::unlock` on drop
/// releases the open file description's lock immediately.
struct WriterLock(File);

impl Drop for WriterLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn lock_dir(dir: &Path) -> Result<WriterLock, LogError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(LOCK_FILE))?;
    match file.try_lock() {
        Ok(()) => Ok(WriterLock(file)),
        Err(TryLockError::WouldBlock) => Err(LogError::Locked),
        Err(TryLockError::Error(err)) => Err(LogError::Io(err)),
    }
}

fn read_size(dir: &Path) -> Result<Option<u64>, LogError> {
    match fs::read(dir.join(SIZE_FILE)) {
        Ok(bytes) => Ok(Some(parse_size(&bytes)?)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(LogError::Io(err)),
    }
}

fn parse_size(bytes: &[u8]) -> Result<u64, LogError> {
    let text = std::str::from_utf8(bytes).map_err(|_| LogError::Diverged)?;
    let Some(text) = text.strip_suffix('\n') else {
        return Err(LogError::Diverged);
    };
    if text.contains('\n') {
        return Err(LogError::Diverged);
    }
    parse_u64(text)
}

fn parse_u64(text: &str) -> Result<u64, LogError> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(LogError::Diverged);
    }
    text.parse().map_err(|_| LogError::Diverged)
}

fn read_exact(path: &Path) -> Result<Vec<u8>, LogError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.kind() == ErrorKind::NotFound => Err(LogError::Diverged),
        Err(err) => Err(LogError::Io(err)),
    }
}

/// Stream-verifies every entry bundle and hash tile in O(1) RAM.
fn verify_tiles_streaming(dir: &Path, size: u64) -> Result<(), LogError> {
    if size == 0 {
        return Ok(());
    }
    let full = u64::from(TlogTile::FULL_WIDTH);
    let num_bundles = size.div_ceil(full);
    for tile_index in 0..num_bundles {
        let width =
            u32::try_from((size - tile_index * full).min(full)).map_err(|_| LogError::Diverged)?;
        let data = read_exact(&dir.join(tiles::bundle_path(tile_index, width)))?;
        let parsed = tiles::decode_bundle_exact(&data, width).map_err(|_| LogError::Diverged)?;
        let mut expected = Vec::with_capacity(parsed.len() * 32);
        for entry in &parsed {
            let decoded = MtcLogEntry::decode(entry).map_err(|_| LogError::Diverged)?;
            if !decoded.extensions.is_empty() {
                return Err(LogError::Diverged);
            }
            expected.extend_from_slice(&record_hash(entry).0);
        }
        let tile = TlogTile::new(0, tile_index, width, None);
        let actual = read_exact(&dir.join(tile.path()))?;
        if actual != expected {
            return Err(LogError::Diverged);
        }
    }
    let h = u32::from(TlogTile::HEIGHT);
    let mut level: u8 = 1;
    loop {
        let shift = h.saturating_mul(u32::from(level));
        if shift >= 64 {
            break;
        }
        let level_total = size >> shift;
        if level_total == 0 {
            break;
        }
        let num_tiles = level_total.div_ceil(full);
        for tile_index in 0..num_tiles {
            let width = u32::try_from((level_total - tile_index * full).min(full))
                .map_err(|_| LogError::Diverged)?;
            let mut expected =
                Vec::with_capacity(usize::try_from(width).map_err(|_| LogError::Diverged)? * 32);
            for offset in 0..u64::from(width) {
                let child_index = tile_index * full + offset;
                let child_tile = TlogTile::new(level - 1, child_index, TlogTile::FULL_WIDTH, None);
                let child_bytes = read_exact(&dir.join(child_tile.path()))?;
                expected.extend_from_slice(&full_tile_root(&child_bytes)?.0);
            }
            let tile = TlogTile::new(level, tile_index, width, None);
            let actual = read_exact(&dir.join(tile.path()))?;
            if actual != expected {
                return Err(LogError::Diverged);
            }
        }
        level = level.checked_add(1).ok_or(LogError::Diverged)?;
    }
    Ok(())
}

fn full_tile_root(data: &[u8]) -> Result<Hash, LogError> {
    let full = usize::try_from(TlogTile::FULL_WIDTH).map_err(|_| LogError::Diverged)?;
    if data.len() != full * 32 {
        return Err(LogError::Diverged);
    }
    let (chunks, remainder) = data.as_chunks::<32>();
    if !remainder.is_empty() {
        return Err(LogError::Diverged);
    }
    let mut current: Vec<Hash> = chunks.iter().copied().map(Hash).collect();
    while current.len() > 1 {
        let (pairs, rem) = current.as_chunks::<2>();
        if !rem.is_empty() {
            return Err(LogError::Diverged);
        }
        let mut next = Vec::with_capacity(pairs.len());
        for pair in pairs {
            next.push(node_hash(pair[0], pair[1]));
        }
        current = next;
    }
    current.into_iter().next().ok_or(LogError::Diverged)
}

struct LoadedCheckpoint {
    note: Vec<u8>,
    size: u64,
    root: Hash,
    timestamp: Option<u64>,
    interval_index: Vec<IntervalMeta>,
    recent_intervals: VecDeque<Interval>,
    coverage_len: u64,
}

/// Rebuilds [`SignedTail`] when a log is opened: the signed tree must match the
/// verified checkpoint, and entries after it are hashed from the entry bundles.
fn load_signed_tail(
    dir: &Path,
    size: u64,
    loaded: &LoadedCheckpoint,
) -> Result<SignedTail, LogError> {
    let mut tail = SignedTail::load(loaded.size, loaded.root, &DiskHashes { dir, size })?;
    let full = u64::from(TlogTile::FULL_WIDTH);
    let mut index = loaded.size;
    while index < size {
        let tile_index = index / full;
        let base = tile_index * full;
        let width = u32::try_from((size - base).min(full)).map_err(|_| LogError::Diverged)?;
        let data = read_exact(&dir.join(tiles::bundle_path(tile_index, width)))?;
        let parsed = tiles::decode_bundle_exact(&data, width).map_err(|_| LogError::Diverged)?;
        let skip = usize::try_from(index - base).map_err(|_| LogError::Diverged)?;
        for bytes in &parsed[skip..] {
            let fresh = tail.plan(index, bytes)?;
            tail.extend(index, fresh);
            index += 1;
        }
    }
    Ok(tail)
}

fn legacy_coverage_path(dir: &Path, size: u64) -> PathBuf {
    dir.join(format!("coverage-{size}"))
}

fn append_coverage_line(
    dir: &Path,
    committed_len: u64,
    line: &[u8],
) -> Result<(u64, usize, u64), LogError> {
    let path = dir.join(COVERAGE_JOURNAL);
    let creating = committed_len == 0 && !path.exists();
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&path)?;
    // Truncate any uncommitted trailing bytes from an interrupted prior attempt.
    file.set_len(committed_len)?;
    file.seek(SeekFrom::Start(committed_len))?;
    let line_offset = if committed_len == 0 {
        file.write_all(COVERAGE_HEADER)?;
        u64::try_from(COVERAGE_HEADER.len()).map_err(|_| LogError::Diverged)?
    } else {
        committed_len
    };
    file.write_all(line)?;
    file.sync_all()?;
    if creating {
        let dir_file = File::open(dir)?;
        dir_file.sync_all()?;
    }
    let new_len = line_offset
        .checked_add(u64::try_from(line.len()).map_err(|_| LogError::Diverged)?)
        .ok_or(LogError::Diverged)?;
    Ok((line_offset, line.len(), new_len))
}

fn load_checkpoint(
    dir: &Path,
    public: &MlDsaPublicKey,
    identity: &CaIdentity,
    tree_size: u64,
) -> Result<LoadedCheckpoint, LogError> {
    let journal_path = dir.join(COVERAGE_JOURNAL);
    let note = match fs::read(dir.join(CHECKPOINT_FILE)) {
        Ok(note) => note,
        Err(err)
            if err.kind() == ErrorKind::NotFound
                && !journal_path.exists()
                && !dir.join(LEGACY_COVERAGE_FILE).exists() =>
        {
            return Ok(LoadedCheckpoint {
                note: Vec::new(),
                size: 0,
                root: EMPTY_HASH,
                timestamp: None,
                interval_index: Vec::new(),
                recent_intervals: VecDeque::new(),
                coverage_len: 0,
            });
        }
        Err(err) => return Err(err.into()),
    };
    let (timestamp, checkpoint_size, root) = verify_note(&note, public, identity)?;
    if checkpoint_size > tree_size {
        return Err(LogError::Diverged);
    }
    let reader = DiskHashes {
        dir,
        size: tree_size,
    };
    if tree_hash(checkpoint_size, &reader).map_err(|_| LogError::Diverged)? != root {
        return Err(LogError::Diverged);
    }
    // Migrate legacy snapshot coverage files once into the append-only journal.
    if !journal_path.exists() {
        let legacy = match fs::read(legacy_coverage_path(dir, checkpoint_size)) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                read_exact(&dir.join(LEGACY_COVERAGE_FILE))?
            }
            Err(err) => return Err(err.into()),
        };
        tiles::write_durably(&journal_path, &legacy)?;
    }
    let (interval_index, recent_intervals, coverage_len) =
        scan_coverage_journal(&journal_path, checkpoint_size)?;
    verify_recent_interval_sigs(public, identity, &reader, &recent_intervals)?;
    Ok(LoadedCheckpoint {
        note,
        size: checkpoint_size,
        root,
        timestamp: Some(timestamp),
        interval_index,
        recent_intervals,
        coverage_len,
    })
}

fn scan_coverage_journal(
    path: &Path,
    checkpoint_size: u64,
) -> Result<(Vec<IntervalMeta>, VecDeque<Interval>, u64), LogError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let mut reader = BufReader::new(file);
    let mut header = Vec::new();
    let header_len = reader.read_until(b'\n', &mut header)?;
    if header.as_slice() != COVERAGE_HEADER {
        return Err(LogError::Diverged);
    }
    let mut offset = u64::try_from(header_len).map_err(|_| LogError::Diverged)?;
    let mut prev = 0u64;
    let mut interval_index = Vec::new();
    let mut recent_intervals = VecDeque::with_capacity(MAX_CACHED_INTERVALS);
    let mut committed_len: Option<u64> = None;
    let mut buf = Vec::new();
    while prev < checkpoint_size {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 || n > MAX_COVERAGE_LINE_BYTES {
            return Err(LogError::Diverged);
        }
        let text = std::str::from_utf8(&buf).map_err(|_| LogError::Diverged)?;
        if text.contains('\r') {
            return Err(LogError::Diverged);
        }
        let line = text.strip_suffix('\n').ok_or(LogError::Diverged)?;
        let interval = decode_interval_line(prev, line)?;
        if interval.hi > checkpoint_size {
            return Err(LogError::Diverged);
        }
        interval_index.push(IntervalMeta {
            lo: interval.lo,
            hi: interval.hi,
            offset,
            len: n,
        });
        prev = interval.hi;
        recent_intervals.push_back(interval);
        while recent_intervals.len() > MAX_CACHED_INTERVALS {
            let _ = recent_intervals.pop_front();
        }
        offset = offset
            .checked_add(u64::try_from(n).map_err(|_| LogError::Diverged)?)
            .ok_or(LogError::Diverged)?;
        if prev == checkpoint_size {
            committed_len = Some(offset);
            break;
        }
    }
    let committed_len = committed_len.ok_or(LogError::Diverged)?;
    if interval_index.is_empty() {
        return Err(LogError::Diverged);
    }
    // Truncate any uncommitted trailing coverage line written before a crash.
    let file = reader.into_inner();
    if file.metadata()?.len() > committed_len {
        file.set_len(committed_len)?;
        file.sync_all()?;
    }
    Ok((interval_index, recent_intervals, committed_len))
}

fn verify_note(
    note_bytes: &[u8],
    public: &MlDsaPublicKey,
    identity: &CaIdentity,
) -> Result<(u64, u64, Hash), LogError> {
    let verifier = verifier_for(public, identity)?;
    let note = Note::from_bytes(note_bytes)?;
    if note.signatures().len() != 1 {
        return Err(LogError::Diverged);
    }
    let (verified, unverified) = note.verify(&VerifierList::new(vec![Box::new(verifier)]))?;
    if verified.len() != 1 || !unverified.is_empty() {
        return Err(LogError::Diverged);
    }
    if verified[0].name().as_str() != identity.ca_cosigner_name() {
        return Err(LogError::Diverged);
    }
    let blob = verified[0].signature();
    let timestamp = checkpoint_timestamp(blob)?;
    let text = CheckpointText::from_bytes(note.text()).map_err(|_| LogError::Diverged)?;
    if text.origin() != identity.log_origin() || !text.extension().is_empty() {
        return Err(LogError::Diverged);
    }
    let raw = blob.get(8..).ok_or(LogError::Diverged)?;
    let name = cosigner_name(identity)?;
    let message = build_cosigned_message(
        &name,
        timestamp,
        identity.log_origin(),
        0,
        text.size(),
        text.hash(),
    );
    public
        .verify(&message, raw)
        .map_err(|_| LogError::Diverged)?;
    Ok((timestamp, text.size(), *text.hash()))
}

fn checkpoint_timestamp(blob: &[u8]) -> Result<u64, LogError> {
    let expected = 8 + MlDsaLevel::L44.signature_len();
    if blob.len() != expected {
        return Err(LogError::Diverged);
    }
    let mut head = [0u8; 8];
    head.copy_from_slice(&blob[..8]);
    let timestamp = u64::from_be_bytes(head);
    if timestamp == 0 {
        return Err(LogError::Diverged);
    }
    Ok(timestamp)
}

fn verify_recent_interval_sigs<R: HashReader>(
    public: &MlDsaPublicKey,
    identity: &CaIdentity,
    reader: &R,
    intervals: &VecDeque<Interval>,
) -> Result<(), LogError> {
    let verifier = verifier_for(public, identity)?;
    let mut prev: Option<u64> = None;
    for interval in intervals {
        if let Some(expected_lo) = prev
            && interval.lo != expected_lo
        {
            return Err(LogError::Diverged);
        }
        if interval.hi <= interval.lo {
            return Err(LogError::Diverged);
        }
        let (left, right) =
            Subtree::split_interval(interval.lo, interval.hi).map_err(|_| LogError::Diverged)?;
        verify_half(
            public,
            &verifier,
            identity,
            reader,
            &left,
            interval.left.as_deref(),
        )?;
        verify_half(
            public,
            &verifier,
            identity,
            reader,
            &right,
            interval.right.as_deref(),
        )?;
        prev = Some(interval.hi);
    }
    Ok(())
}

fn verify_half<R: HashReader>(
    public: &MlDsaPublicKey,
    verifier: &SubtreeV1NoteVerifier,
    identity: &CaIdentity,
    reader: &R,
    subtree: &Subtree,
    signature: Option<&[u8]>,
) -> Result<(), LogError> {
    if subtree.lo() == subtree.hi() {
        return if signature.is_none() {
            Ok(())
        } else {
            Err(LogError::Diverged)
        };
    }
    let Some(signature) = signature else {
        return Err(LogError::Diverged);
    };
    if signature.len() != MlDsaLevel::L44.signature_len() {
        return Err(LogError::Diverged);
    }
    let hash = subtree_hash(subtree, reader).map_err(|_| LogError::Diverged)?;
    if !verifier.verify_subtree(identity.log_origin(), subtree, &hash, signature) {
        return Err(LogError::Diverged);
    }
    let name = cosigner_name(identity)?;
    let message = build_cosigned_message(
        &name,
        0,
        identity.log_origin(),
        subtree.lo(),
        subtree.hi(),
        &hash,
    );
    public
        .verify(&message, signature)
        .map_err(|_| LogError::Diverged)?;
    Ok(())
}

fn halves_from_interval(
    log: &IssuanceLog,
    interval: &Interval,
) -> Result<(Option<SignedSubtree>, Option<SignedSubtree>), LogError> {
    let (left, right) =
        Subtree::split_interval(interval.lo, interval.hi).map_err(|_| LogError::Diverged)?;
    Ok((
        signed_half(log, &left, interval.left.as_deref())?,
        signed_half(log, &right, interval.right.as_deref())?,
    ))
}

fn signed_half(
    log: &IssuanceLog,
    subtree: &Subtree,
    signature: Option<&[u8]>,
) -> Result<Option<SignedSubtree>, LogError> {
    if subtree.lo() == subtree.hi() {
        return Ok(None);
    }
    let Some(signature) = signature else {
        return Err(LogError::Diverged);
    };
    let hash = subtree_hash(subtree, log).map_err(|_| LogError::Diverged)?;
    Ok(Some(SignedSubtree {
        start: subtree.lo(),
        end: subtree.hi(),
        hash,
        signature: signature.to_vec(),
    }))
}

fn encode_interval_line(interval: &Interval) -> Result<Vec<u8>, LogError> {
    let (left, right) =
        Subtree::split_interval(interval.lo, interval.hi).map_err(|_| LogError::Diverged)?;
    let mut out = String::new();
    out.push_str(&interval.hi.to_string());
    out.push(' ');
    out.push_str(&sig_token(&left, interval.left.as_deref())?);
    out.push(' ');
    out.push_str(&sig_token(&right, interval.right.as_deref())?);
    out.push('\n');
    Ok(out.into_bytes())
}

fn sig_token(subtree: &Subtree, signature: Option<&[u8]>) -> Result<String, LogError> {
    if subtree.lo() == subtree.hi() {
        return if signature.is_none() {
            Ok(String::from("-"))
        } else {
            Err(LogError::Diverged)
        };
    }
    let Some(signature) = signature else {
        return Err(LogError::Diverged);
    };
    Ok(STANDARD.encode(signature))
}

fn decode_interval_line(lo: u64, line: &str) -> Result<Interval, LogError> {
    let mut parts = line.split(' ');
    let hi = parse_u64(parts.next().ok_or(LogError::Diverged)?)?;
    let left = parts.next().ok_or(LogError::Diverged)?;
    let right = parts.next().ok_or(LogError::Diverged)?;
    if parts.next().is_some() || hi <= lo {
        return Err(LogError::Diverged);
    }
    let (left_subtree, right_subtree) =
        Subtree::split_interval(lo, hi).map_err(|_| LogError::Diverged)?;
    Ok(Interval {
        lo,
        hi,
        left: parse_sig_token(&left_subtree, left)?,
        right: parse_sig_token(&right_subtree, right)?,
    })
}

fn encode_landmarks_journal(landmarks: &[AllocatedLandmark]) -> Vec<u8> {
    use std::fmt::Write as _;

    let mut out = String::from("v1\n");
    for lm in landmarks {
        let _ = writeln!(
            out,
            "{} {} {} {}",
            lm.number, lm.tree_size, lm.expiry, lm.allocated_at
        );
    }
    out.into_bytes()
}

fn encode_landmark_intent(lm: AllocatedLandmark) -> Vec<u8> {
    format!(
        "v1\n{} {} {} {}\n",
        lm.number, lm.tree_size, lm.expiry, lm.allocated_at
    )
    .into_bytes()
}

fn clear_landmark_intent(dir: &Path) {
    let _ = fs::remove_file(dir.join(LANDMARKS_INTENT_FILE));
}

fn load_landmark_intent(
    dir: &Path,
    existing: &[AllocatedLandmark],
    tree_size: u64,
) -> Result<Option<AllocatedLandmark>, LogError> {
    let bytes = match fs::read(dir.join(LANDMARKS_INTENT_FILE)) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| LogError::Diverged)?;
    if !text.ends_with('\n') || text.contains('\r') {
        return Err(LogError::Diverged);
    }
    let Some(rest) =
        text.strip_prefix(std::str::from_utf8(LANDMARKS_HEADER).map_err(|_| LogError::Diverged)?)
    else {
        return Err(LogError::Diverged);
    };
    let mut lines = rest.split_terminator('\n');
    let Some(line) = lines.next() else {
        return Err(LogError::Diverged);
    };
    if lines.next().is_some() {
        return Err(LogError::Diverged);
    }
    let mut parts = line.split(' ');
    let number = parse_u64(parts.next().ok_or(LogError::Diverged)?)?;
    let lm_size = parse_u64(parts.next().ok_or(LogError::Diverged)?)?;
    let expiry = parse_u64(parts.next().ok_or(LogError::Diverged)?)?;
    let allocated_at = parse_u64(parts.next().ok_or(LogError::Diverged)?)?;
    if parts.next().is_some() {
        return Err(LogError::Diverged);
    }
    let intent = AllocatedLandmark {
        number,
        tree_size: lm_size,
        expiry,
        allocated_at,
    };
    // If `landmarks.log` already persisted this exact landmark (crash happened
    // between replacing `landmarks.log` and deleting `landmarks.intent`), clean up.
    if existing.last().copied() == Some(intent) {
        clear_landmark_intent(dir);
        return Ok(None);
    }
    let (prev_number, prev_size, prev_expiry, prev_allocated_at) =
        existing.last().map_or((0, 0, 0, 0), |lm| {
            (lm.number, lm.tree_size, lm.expiry, lm.allocated_at)
        });
    let expected_number = prev_number.checked_add(1).ok_or(LogError::Diverged)?;
    if number != expected_number
        || number > MAX_LANDMARK_VALUE
        || lm_size == 0
        || lm_size > MAX_LANDMARK_VALUE
        || lm_size > tree_size
        || lm_size <= prev_size
        || expiry == 0
        || expiry < prev_expiry
        || allocated_at == 0
        || allocated_at < prev_allocated_at
    {
        return Err(LogError::Diverged);
    }
    Ok(Some(intent))
}

fn load_landmarks(dir: &Path, tree_size: u64) -> Result<Vec<AllocatedLandmark>, LogError> {
    let bytes = match fs::read(dir.join(LANDMARKS_FILE)) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| LogError::Diverged)?;
    if !text.ends_with('\n') || text.contains('\r') {
        return Err(LogError::Diverged);
    }
    let Some(rest) =
        text.strip_prefix(std::str::from_utf8(LANDMARKS_HEADER).map_err(|_| LogError::Diverged)?)
    else {
        return Err(LogError::Diverged);
    };
    let mut landmarks = Vec::new();
    let mut prev_size = 0u64;
    let mut prev_expiry = 0u64;
    let mut prev_allocated_at = 0u64;
    for (offset, line) in rest.split_terminator('\n').enumerate() {
        let mut parts = line.split(' ');
        let number = parse_u64(parts.next().ok_or(LogError::Diverged)?)?;
        let lm_size = parse_u64(parts.next().ok_or(LogError::Diverged)?)?;
        let expiry = parse_u64(parts.next().ok_or(LogError::Diverged)?)?;
        let allocated_at = parse_u64(parts.next().ok_or(LogError::Diverged)?)?;
        if parts.next().is_some() {
            return Err(LogError::Diverged);
        }
        let expected_number = u64::try_from(offset)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or(LogError::Diverged)?;
        if number != expected_number
            || number > MAX_LANDMARK_VALUE
            || lm_size == 0
            || lm_size > MAX_LANDMARK_VALUE
            || lm_size > tree_size
            || lm_size <= prev_size
            || expiry == 0
            || expiry < prev_expiry
            || allocated_at == 0
            || allocated_at < prev_allocated_at
        {
            return Err(LogError::Diverged);
        }
        prev_size = lm_size;
        prev_expiry = expiry;
        prev_allocated_at = allocated_at;
        landmarks.push(AllocatedLandmark {
            number,
            tree_size: lm_size,
            expiry,
            allocated_at,
        });
    }
    Ok(landmarks)
}

fn parse_sig_token(subtree: &Subtree, token: &str) -> Result<Option<Vec<u8>>, LogError> {
    if subtree.lo() == subtree.hi() {
        return if token == "-" {
            Ok(None)
        } else {
            Err(LogError::Diverged)
        };
    }
    if token == "-" {
        return Err(LogError::Diverged);
    }
    let signature = STANDARD.decode(token).map_err(|_| LogError::Diverged)?;
    if signature.len() != MlDsaLevel::L44.signature_len() {
        return Err(LogError::Diverged);
    }
    Ok(Some(signature))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::fs;
    use std::path::Path;

    use arkavo_ca_api::{MlDsaKey, MlDsaLevel};
    use mtc::{MIN_SERIAL, MtcLogEntryBody, MtcLogEntryExtension};
    use signed_note::{KeyName, Note};
    use tlog_core::{Subtree, evaluate_subtree_inclusion_proof, record_hash, subtree_hash};
    use tlog_cosignature::subtree_v1::build_cosigned_message;
    use tlog_tiles::TlogTile;

    use super::*;
    use crate::signer::SoftwareSigner;

    fn signer_at(dir: &Path) -> SoftwareSigner {
        let path = dir.join("ca-cosigner.pem");
        let key = MlDsaKey::generate(MlDsaLevel::L44).expect("generate");
        key.write_pem_file(&path).expect("write pem");
        SoftwareSigner::open(SignerRole::CaCosigner, &path).expect("open signer")
    }

    fn entry() -> MtcLogEntry {
        MtcLogEntry {
            extensions: Vec::new(),
            body: MtcLogEntryBody::Null,
        }
    }

    fn refused_entry() -> MtcLogEntry {
        MtcLogEntry {
            extensions: vec![MtcLogEntryExtension {
                extension_type: 1,
                data: Vec::new(),
            }],
            ..entry()
        }
    }

    #[test]
    fn interrupted_checkpoint_preserves_the_previously_committed_interval() {
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = signer_at(dir.path());
        let log_dir = dir.path().join("log");
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("open");
        log.append(&entry()).expect("first entry");
        let first = log.checkpoint(&signer).expect("first checkpoint");
        log.append(&entry()).expect("second entry");
        // Simulate a crash after an uncommitted coverage line was appended to
        // `coverage.log`, before `checkpoint` was replaced.
        let mut journal = OpenOptions::new()
            .append(true)
            .open(log_dir.join(COVERAGE_JOURNAL))
            .expect("open journal");
        journal
            .write_all(b"2 uncommitted-partial-line")
            .expect("append torn tail");
        journal.sync_all().expect("sync torn tail");
        drop(journal);
        drop(log);
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("recover previous head");
        assert_eq!(log.checkpoint_note(), Some(first.note.as_slice()));
        let second = log.checkpoint(&signer).expect("commit second checkpoint");
        drop(log);
        // Legacy snapshot migration still recovers cleanly if `coverage.log` is absent.
        let legacy_bytes = fs::read(log_dir.join(COVERAGE_JOURNAL)).expect("read journal");
        fs::remove_file(log_dir.join(COVERAGE_JOURNAL)).expect("remove journal");
        fs::write(legacy_coverage_path(&log_dir, 2), &legacy_bytes).expect("write legacy");
        let log = IssuanceLog::open(&log_dir, &signer).expect("recover new head");
        assert_eq!(log.checkpoint_note(), Some(second.note.as_slice()));
        assert_eq!(log.inclusion(0).expect("first inclusion").end, 1);
        assert_eq!(log.inclusion(1).expect("second inclusion").start, 1);
    }

    #[test]
    fn multi_tile_log_pages_entries_and_intervals_from_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = signer_at(dir.path());
        let log_dir = dir.path().join("log");
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("open");
        // Exceed 1 full tile (256) and MAX_CACHED_INTERVALS (64) to exercise
        // level-1 hash tiles, disk-paged entries, and disk-paged intervals.
        for i in 0..260u64 {
            let appended = log.append(&entry()).expect("append");
            assert_eq!(appended.index, i);
            if i < 70 || i == 259 {
                log.checkpoint_at(&signer, 1_700_000_000 + i)
                    .expect("checkpoint");
            }
        }
        assert!(log.recent_intervals.len() <= MAX_CACHED_INTERVALS);
        // Paged historical interval (index 0 was evicted from recent_intervals).
        let inc0 = log.inclusion(0).expect("paged inclusion 0");
        assert_eq!((inc0.start, inc0.end), (0, 1));
        let inc259 = log.inclusion(259).expect("recent inclusion 259");
        assert_eq!(inc259.index, 259);
        drop(log);

        // Reopen verifies level-0 + level-1 tiles in streaming O(1) RAM.
        let reopened = IssuanceLog::open(&log_dir, &signer).expect("reopen");
        assert_eq!(reopened.size(), 260);
        assert!(reopened.entry(0).is_ok());
        assert!(reopened.entry(259).is_ok());
        assert_eq!(reopened.inclusion(0).expect("reopened inc 0").end, 1);
        drop(reopened);

        // Tampering with level-1 hash tile must fail closed on open.
        let level1_tile = log_dir.join(TlogTile::new(1, 0, 1, None).path());
        let mut bytes = fs::read(&level1_tile).expect("read level 1 tile");
        bytes[0] ^= 0xff;
        fs::write(&level1_tile, &bytes).expect("tamper level 1 tile");
        assert!(matches!(
            IssuanceLog::open(&log_dir, &signer),
            Err(LogError::Diverged)
        ));
    }

    #[test]
    fn append_detects_tampered_uncached_partial_bundle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = signer_at(dir.path());
        let log_dir = dir.path().join("log");
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("open");
        log.append(&entry()).expect("append 0");
        drop(log);

        // Reopen starts with an empty entry_cache.
        let mut reopened = IssuanceLog::open(&log_dir, &signer).expect("reopen");
        assert!(reopened.entry_cache.is_empty());

        // Tamper with the on-disk partial bundle entry byte without altering its length.
        let bundle = log_dir.join(tiles::bundle_path(0, 1));
        let mut bytes = fs::read(&bundle).expect("read bundle");
        let last = bytes.last_mut().expect("non-empty bundle");
        *last ^= 0x01;
        fs::write(&bundle, &bytes).expect("tamper bundle");

        assert!(matches!(reopened.append(&entry()), Err(LogError::Diverged)));
        assert_eq!(reopened.size(), 1);
    }

    #[test]
    fn landmarks_log_persists_validates_and_rejects_corruption() {
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = signer_at(dir.path());
        let log_dir = dir.path().join("log");
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("open");
        for _ in 0..13 {
            log.append(&entry()).expect("append");
        }
        let now = 1_767_225_600u64;
        // Allocate landmark 1 at size 5, then landmark 2 at size 13 (PLANTS-09 Figure 10).
        let lm1 = log
            .allocate_landmark_at(5, now, 604_799, CQRP_MAX_ACTIVE_LANDMARKS, now + 900_000)
            .expect("lm1")
            .expect("allocated");
        assert_eq!(lm1.number, 1);
        assert_eq!(lm1.tree_size, 5);
        // Expiry honored extra_prefix_max_not_after > now + max_cert_lifetime.
        assert_eq!(lm1.expiry, now + 900_000);

        // Skipping duplicate tree size returns None.
        assert_eq!(
            log.allocate_landmark_at(5, now + 60, 604_799, CQRP_MAX_ACTIVE_LANDMARKS, 0)
                .expect("idle"),
            None
        );

        // Landmark 2 preserves monotonic expiry even when now + max_cert_lifetime < prev_expiry.
        let lm2 = log
            .allocate_landmark_at(13, now + 60, 604_799, CQRP_MAX_ACTIVE_LANDMARKS, 0)
            .expect("lm2")
            .expect("allocated");
        assert_eq!(lm2.number, 2);
        assert_eq!(lm2.tree_size, 13);
        assert_eq!(lm2.expiry, lm1.expiry);

        // Index 4 belongs to landmark 1 ([4, 5)); index 5 belongs to landmark 2 ([4, 8)).
        let inc4 = log.landmark_inclusion(4).expect("inc4").expect("covered");
        assert_eq!(inc4.landmark.number, 1);
        assert_eq!((inc4.start, inc4.end), (4, 5));
        let inc5 = log.landmark_inclusion(5).expect("inc5").expect("covered");
        assert_eq!(inc5.landmark.number, 2);
        assert_eq!((inc5.start, inc5.end), (4, 8));
        let inc12 = log.landmark_inclusion(12).expect("inc12").expect("covered");
        assert_eq!(inc12.landmark.number, 2);
        assert_eq!((inc12.start, inc12.end), (8, 13));

        // Reopen from disk preserves landmarks cleanly.
        drop(log);
        let reopened = IssuanceLog::open(&log_dir, &signer).expect("reopen");
        assert_eq!(reopened.landmarks(), &[lm1, lm2]);
        drop(reopened);

        // Corrupted landmarks.log (duplicate tree size) fails closed on open.
        fs::write(
            log_dir.join(LANDMARKS_FILE),
            format!(
                "v1\n1 5 {} {now}\n2 5 {} {}\n",
                lm1.expiry,
                lm2.expiry,
                now + 60
            ),
        )
        .expect("corrupt");
        assert!(matches!(
            IssuanceLog::open(&log_dir, &signer),
            Err(LogError::Diverged)
        ));
    }

    #[test]
    fn two_entries_one_checkpoint_reopens_and_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = signer_at(dir.path());
        let log_dir = dir.path().join("log");
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("open");
        assert!(matches!(
            IssuanceLog::open(&log_dir, &signer),
            Err(LogError::Locked)
        ));

        assert!(matches!(
            log.append(&refused_entry()),
            Err(LogError::Refused)
        ));
        assert_eq!(log.size(), 0);

        let first = entry();
        let second = entry();
        let appended = log.append(&first).expect("first");
        assert_eq!(appended.index, 0);
        assert_eq!(appended.serial, MIN_SERIAL);
        assert!(matches!(
            log.append(&refused_entry()),
            Err(LogError::Refused)
        ));
        let appended = log.append(&second).expect("second");
        assert_eq!(appended.index, 1);
        assert_eq!(appended.serial, MIN_SERIAL + 1);
        assert_eq!(log.size(), 2);

        let checkpoint = log.checkpoint(&signer).expect("checkpoint");
        assert_ne!(checkpoint.timestamp, 0);
        assert_eq!(checkpoint.size, 2);
        assert_eq!(checkpoint.subtrees.len(), 2);
        let (left, right) = Subtree::split_interval(0, 2).expect("split");
        assert_eq!((left.lo(), left.hi(), right.lo(), right.hi()), (0, 1, 1, 2));
        assert_eq!(
            (checkpoint.subtrees[0].start, checkpoint.subtrees[0].end),
            (0, 1)
        );
        assert_eq!(
            (checkpoint.subtrees[1].start, checkpoint.subtrees[1].end),
            (1, 2)
        );
        let name = KeyName::new(COSIGNER_NAME.to_owned()).expect("name");
        let note = Note::from_bytes(&checkpoint.note).expect("note");
        let blob = note.signatures()[0].signature();
        let timestamp = u64::from_be_bytes(blob[..8].try_into().expect("timestamp"));
        assert_eq!(timestamp, checkpoint.timestamp);
        let checkpoint_message =
            build_cosigned_message(&name, timestamp, LOG_ORIGIN, 0, 2, &checkpoint.hash);
        signer
            .public_key()
            .verify(&checkpoint_message, &blob[8..])
            .expect("checkpoint signature");

        let note_bytes = checkpoint.note.clone();
        let tile = TlogTile::new_tiles(0, 2).into_iter().next().expect("tile");
        let tile_path = log_dir.join(tile.path());
        let tile_bytes = fs::read(&tile_path).expect("tile bytes");
        drop(log);

        let mut log = IssuanceLog::open(&log_dir, &signer).expect("reopen");
        assert_eq!(fs::read(&tile_path).expect("tile still"), tile_bytes);
        assert_eq!(log.checkpoint_note(), Some(note_bytes.as_slice()));
        assert_eq!(log.checkpoint_timestamp(), Some(timestamp));
        let again = log.checkpoint(&signer).expect("stored checkpoint");
        assert_eq!(again.note, note_bytes);
        assert!(again.inclusions.is_empty());
        assert_eq!(
            fs::read(log_dir.join(CHECKPOINT_FILE)).expect("note file"),
            note_bytes
        );

        let full = Subtree::new(0, 2).expect("checkpoint subtree");
        for (index, half) in [(0u64, &left), (1u64, &right)] {
            let inclusion = log.inclusion(index).expect("inclusion");
            assert_eq!((inclusion.start, inclusion.end), (half.lo(), half.hi()));
            assert_ne!((inclusion.start, inclusion.end), (0, 2));
            let leaf = record_hash(&log.entry(index).expect("entry"));
            let got = evaluate_subtree_inclusion_proof(&inclusion.proof, half, index, leaf)
                .expect("evaluate");
            assert_eq!(got, inclusion.hash);
            assert_eq!(got, subtree_hash(half, &log).expect("half hash"));
            assert!(
                evaluate_subtree_inclusion_proof(&inclusion.proof, &full, index, leaf).is_err()
            );
            let other = if index == 0 { &right } else { &left };
            assert!(
                evaluate_subtree_inclusion_proof(&inclusion.proof, other, index, leaf).is_err()
            );
            let message = build_cosigned_message(
                &name,
                0,
                LOG_ORIGIN,
                inclusion.start,
                inclusion.end,
                &inclusion.hash,
            );
            signer
                .public_key()
                .verify(&message, &inclusion.signature)
                .expect("subtree signature");
            assert_ne!(inclusion.signature.as_slice(), &blob[8..]);
        }

        assert!(matches!(
            log.append(&refused_entry()),
            Err(LogError::Refused)
        ));
        assert_eq!(log.size(), 2);
        drop(log);

        let mut flipped = tile_bytes.clone();
        flipped[0] ^= 1;
        fs::write(&tile_path, &flipped).expect("flip");
        assert!(matches!(
            IssuanceLog::open(&log_dir, &signer),
            Err(LogError::Diverged)
        ));
        assert_eq!(fs::read(&tile_path).expect("not rewritten"), flipped);
    }

    #[test]
    fn rejects_backward_checkpoint_timestamp_and_prunes_partials() {
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = signer_at(dir.path());
        let log_dir = dir.path().join("log");
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("open");
        let entry = MtcLogEntry {
            extensions: Vec::new(),
            body: MtcLogEntryBody::Null,
        };

        log.append(&entry).expect("append 0");
        assert!(log_dir.join(tiles::bundle_path(0, 1)).exists());
        log.checkpoint_at(&signer, 1_700_000_100)
            .expect("checkpoint 1");

        log.append(&entry).expect("append 1");
        // Superseded width-1 partial bundle should be pruned after width-2 commits.
        assert!(!log_dir.join(tiles::bundle_path(0, 1)).exists());
        assert!(log_dir.join(tiles::bundle_path(0, 2)).exists());

        // Backward clock step must fail closed without signing.
        let err = log
            .checkpoint_at(&signer, 1_700_000_099)
            .expect_err("backward timestamp");
        assert!(matches!(err, LogError::Timestamp));
        // Same or greater timestamp succeeds.
        log.checkpoint_at(&signer, 1_700_000_100)
            .expect("monotonic timestamp");
    }

    #[test]
    fn rejects_checkpoint_outside_not_before_24h_window() {
        use der::asn1::OctetString;
        use mtc::{MlDsaLevel, TbsCertificateLogEntry, TrustAnchorId, ml_dsa_spki, spki_sha256};
        use x509_cert::certificate::Version;
        use x509_cert::name::Name;
        use x509_cert::time::{Time, Validity};

        let dir = tempfile::tempdir().expect("tempdir");
        let signer = signer_at(dir.path());
        let mut log = IssuanceLog::open(&dir.path().join("log"), &signer).expect("open");
        let spki = ml_dsa_spki(
            MlDsaLevel::L65,
            &vec![5u8; MlDsaLevel::L65.public_key_len()],
        )
        .expect("spki");
        let nb = 1_700_000_000u64;
        let not_before = Time::from(
            der::DateTime::from_unix_duration(std::time::Duration::from_secs(nb)).expect("nb"),
        );
        let not_after = Time::from(
            der::DateTime::from_unix_duration(std::time::Duration::from_secs(nb + 604_799))
                .expect("na"),
        );
        let entry = MtcLogEntry {
            extensions: Vec::new(),
            body: MtcLogEntryBody::Tbs(Box::new(TbsCertificateLogEntry {
                version: Version::V3,
                issuer: TrustAnchorId::from_dotted("32473.1001")
                    .expect("id")
                    .distinguished_name()
                    .expect("dn"),
                validity: Validity::new(not_before, not_after),
                subject: Name::default(),
                subject_public_key_algorithm: spki.algorithm.clone(),
                subject_public_key_info_hash: OctetString::new(
                    spki_sha256(&spki).expect("hash").as_slice(),
                )
                .expect("os"),
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: None,
            })),
        };
        log.append(&entry).expect("append");
        assert!(matches!(
            log.checkpoint_at(&signer, nb - 1),
            Err(LogError::Timestamp)
        ));
        assert!(matches!(
            log.checkpoint_at(&signer, nb + 86_401),
            Err(LogError::Timestamp)
        ));
        log.checkpoint_at(&signer, nb + 86_400)
            .expect("within 24h window");
    }

    #[test]
    fn writer_lock_drop_unlocks_even_with_duplicated_open_file_description() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock = lock_dir(dir.path()).expect("initial lock");
        assert!(matches!(lock_dir(dir.path()), Err(LogError::Locked)));

        // Simulate a concurrent fork() holding a duplicate descriptor to the
        // same open file description until execve() closes O_CLOEXEC handles.
        let _dup = lock.0.try_clone().expect("clone lock fd");
        drop(lock);

        let relocked =
            lock_dir(dir.path()).expect("WriterLock::drop must unlock before close even if dup'd");
        assert!(matches!(lock_dir(dir.path()), Err(LogError::Locked)));
        drop(relocked);
    }

    /// Signs like the CA cosigner, keeps every message, and can change the last
    /// hash in a tile just before its first signature.
    struct RecordingSigner {
        inner: SoftwareSigner,
        messages: std::sync::Mutex<Vec<Vec<u8>>>,
        change_on_first_sign: std::sync::Mutex<Option<PathBuf>>,
    }

    impl RecordingSigner {
        fn at(dir: &Path) -> Self {
            Self {
                inner: signer_at(dir),
                messages: std::sync::Mutex::new(Vec::new()),
                change_on_first_sign: std::sync::Mutex::new(None),
            }
        }

        fn take_messages(&self) -> Vec<Vec<u8>> {
            std::mem::take(&mut *self.messages.lock().expect("messages"))
        }
    }

    impl Signer for RecordingSigner {
        fn role(&self) -> SignerRole {
            self.inner.role()
        }
        fn public_key(&self) -> &MlDsaPublicKey {
            self.inner.public_key()
        }
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, crate::SignerError> {
            if let Some(path) = self.change_on_first_sign.lock().expect("change").take() {
                let last = fs::metadata(&path).expect("tile").len() - 1;
                flip_byte(&path, usize::try_from(last).expect("offset"));
            }
            self.messages.lock().expect("messages").push(msg.to_vec());
            self.inner.sign(msg)
        }
    }

    fn flip_byte(path: &Path, at: usize) {
        let mut bytes = fs::read(path).expect("read tile");
        bytes[at] ^= 0xff;
        fs::write(path, &bytes).expect("change tile");
    }

    fn level_tile(log_dir: &Path, level: u8, index: u64, width: u32) -> PathBuf {
        log_dir.join(TlogTile::new(level, index, width, None).path())
    }

    /// Signs at `signed` entries, appends up to `total`, changes `tile`, and
    /// expects the next checkpoint to sign nothing and advance nothing.
    fn assert_changed_tile_is_never_signed(signed: u64, total: u64, level: u8, width: u32) {
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = RecordingSigner::at(dir.path());
        let log_dir = dir.path().join("log");
        let store: Arc<dyn HighWaterMarkStore> = Arc::new(
            crate::hwm::FileHighWaterMarkStore::new(dir.path().join("hwm.json")).expect("hwm"),
        );
        let mut log = IssuanceLog::open_with_identity_and_hwm(
            &log_dir,
            &signer,
            CaIdentity::documentation_default(),
            Some(Arc::clone(&store)),
        )
        .expect("open");
        for _ in 0..signed {
            log.append(&entry()).expect("signed entry");
        }
        log.checkpoint_at(&signer, 1_700_000_000)
            .expect("first checkpoint");
        for _ in signed..total {
            log.append(&entry()).expect("new entry");
        }
        signer.take_messages();
        let note = fs::read(log_dir.join(CHECKPOINT_FILE)).expect("note");
        let mark = log.high_water_mark().expect("mark");
        flip_byte(&level_tile(&log_dir, level, 0, width), 0);

        let result = log.checkpoint_at(&signer, 1_700_000_001);
        assert!(
            matches!(result, Err(LogError::Diverged)),
            "signed={signed} total={total} level={level}: {result:?}"
        );
        assert!(signer.take_messages().is_empty(), "nothing may be signed");
        assert!(log.is_poisoned(), "the log must stop");
        assert_eq!(fs::read(log_dir.join(CHECKPOINT_FILE)).expect("note"), note);
        let stored = store
            .read(log.log_origin(), log.log_number())
            .expect("read")
            .expect("record");
        assert_eq!((stored.size, stored.root), (mark.size, mark.root));
        assert!(matches!(log.append(&entry()), Err(LogError::Diverged)));
    }

    #[test]
    fn checkpoint_refuses_a_signed_entry_hash_changed_while_running() {
        assert_changed_tile_is_never_signed(3, 4, 0, 4);
    }

    #[test]
    fn checkpoint_refuses_a_new_entry_hash_changed_while_running() {
        // The level-0 tile holds only entry 0, which no checkpoint covers yet.
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = RecordingSigner::at(dir.path());
        let log_dir = dir.path().join("log");
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("open");
        log.append(&entry()).expect("append");
        flip_byte(&level_tile(&log_dir, 0, 0, 1), 0);
        assert!(matches!(
            log.checkpoint_at(&signer, 1_700_000_000),
            Err(LogError::Diverged)
        ));
        assert!(signer.take_messages().is_empty());
        assert!(log.is_poisoned());
        assert!(!log_dir.join(CHECKPOINT_FILE).exists());
    }

    #[test]
    fn checkpoint_refuses_an_upper_level_hash_changed_while_running() {
        assert_changed_tile_is_never_signed(256, 258, 1, 1);
    }

    #[test]
    fn checkpoint_refuses_a_new_entry_changed_while_running() {
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = RecordingSigner::at(dir.path());
        let log_dir = dir.path().join("log");
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("open");
        log.append(&entry()).expect("append");
        // Entries are read back from disk once they leave the cache.
        log.entry_cache.clear();
        let bundle = log_dir.join(tiles::bundle_path(0, 1));
        let last = fs::metadata(&bundle).expect("bundle").len() - 1;
        flip_byte(&bundle, usize::try_from(last).expect("offset"));
        assert!(matches!(
            log.checkpoint_at(&signer, 1_700_000_000),
            Err(LogError::Diverged)
        ));
        assert!(signer.take_messages().is_empty());
        assert!(log.is_poisoned());
    }

    #[test]
    fn tile_changed_during_signing_never_reaches_a_signature() {
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = RecordingSigner::at(dir.path());
        // Same entries, key and timestamps, with nothing changed on disk.
        let twin_dir = dir.path().join("twin");
        let mut twin = IssuanceLog::open(&twin_dir, &signer).expect("open twin");
        let log_dir = dir.path().join("log");
        let mut log = IssuanceLog::open(&log_dir, &signer).expect("open");
        for at in [1_700_000_000, 1_700_000_001] {
            for _ in 0..3 {
                twin.append(&entry()).expect("append twin");
                log.append(&entry()).expect("append");
            }
            signer.take_messages();
            twin.checkpoint_at(&signer, at).expect("twin checkpoint");
            let expected = signer.take_messages();
            if at == 1_700_000_001 {
                *signer.change_on_first_sign.lock().expect("change") =
                    Some(level_tile(&log_dir, 0, 0, 6));
                assert!(matches!(
                    log.checkpoint_at(&signer, at),
                    Err(LogError::Diverged)
                ));
                assert!(log.is_poisoned(), "the log must stop");
            } else {
                log.checkpoint_at(&signer, at).expect("clean checkpoint");
            }
            assert_eq!(signer.take_messages(), expected);
        }
    }

    #[test]
    fn reopened_log_with_unsigned_entries_signs_the_same_tree() {
        let dir = tempfile::tempdir().expect("tempdir");
        let signer = signer_at(dir.path());
        for (signed, total) in [(0, 1), (5, 7), (250, 258)] {
            let log_dir = dir.path().join(format!("log-{signed}-{total}"));
            let mut log = IssuanceLog::open(&log_dir, &signer).expect("open");
            for _ in 0..signed {
                log.append(&entry()).expect("append");
            }
            if signed > 0 {
                log.checkpoint_at(&signer, 1_700_000_000).expect("first");
            }
            for _ in signed..total {
                log.append(&entry()).expect("append");
            }
            drop(log);
            let mut log = IssuanceLog::open(&log_dir, &signer).expect("reopen");
            log.append(&entry()).expect("append after reopen");
            let cp = log.checkpoint_at(&signer, 1_700_000_001).expect("second");
            let root = tree_hash(total + 1, &log).expect("disk root");
            assert_eq!((cp.size, cp.hash), (total + 1, root));
            for half in &cp.subtrees {
                let subtree = Subtree::new(half.start, half.end).expect("subtree");
                assert_eq!(half.hash, subtree_hash(&subtree, &log).expect("half"));
            }
        }
    }
}
