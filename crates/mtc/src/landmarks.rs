//! `c2sp.org/mtc-tlog@v0.2.0` `/landmarks` document grammar and `PLANTS-09` §6.4 subtree helpers.

use std::fmt::Write as _;

use tlog_core::Subtree;

use crate::Error;

/// Media type required by `c2sp.org/mtc-tlog@v0.2.0` for `/landmarks`.
pub const LANDMARKS_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Maximum `latest_landmark` and landmark `tree_size` (`2^48 - 1`, `mtc-tlog@v0.2.0`).
pub const MAX_LANDMARK_VALUE: u64 = (1u64 << 48) - 1;

/// Relying-party and CQRP §2.6.2 active landmark cap for 7-day validity / 1-hour cadence.
pub const CQRP_MAX_ACTIVE_LANDMARKS: usize = 220;

const MAX_LANDMARKS_DOC_BYTES: usize = 128 * 1024;
const MAX_LANDMARKS_LINES: usize = 4096;

/// One landmark in an issuance log's append-only landmark sequence (`PLANTS-09` §6.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Landmark {
    /// Consecutive landmark number starting from `0` (implicit sentinel).
    pub number: u64,
    /// Issuance log tree size at allocation (`<= 2^48 - 1`).
    pub tree_size: u64,
    /// Expiration time in Unix seconds (`>= notAfter` of every entry `< tree_size`).
    pub expiry: u64,
}

impl Landmark {
    /// Implicit landmark zero sentinel (`0 0`), never active (`PLANTS-09` §6.4.1).
    pub const ZERO: Self = Self {
        number: 0,
        tree_size: 0,
        expiry: 0,
    };

    /// Returns `true` when this landmark is non-zero and has not yet expired at `now`.
    #[must_use]
    pub const fn is_active(&self, now: u64) -> bool {
        self.number > 0 && self.expiry >= now
    }
}

/// Parsed `c2sp.org/mtc-tlog@v0.2.0` `/landmarks` document.
///
/// Entries are ordered from `latest_landmark` downward, ending with at least one
/// expired landmark (`expiry < now`), or `0 0` when all non-zero landmarks are active
/// (or when none have been allocated yet).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandmarkDocument {
    /// Most recent allocated landmark number (`0` when no landmarks exist yet).
    pub latest_landmark: u64,
    /// Consecutive descending landmarks starting at `latest_landmark`.
    pub entries: Vec<Landmark>,
}

impl LandmarkDocument {
    /// Empty landmark document (`0\n0 0\n`) emitted before landmark 1 is allocated.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            latest_landmark: 0,
            entries: vec![Landmark::ZERO],
        }
    }

    /// Builds a strict `mtc-tlog@v0.2.0` document at `now` from an ascending
    /// append-only landmark history (`number = 1..=latest`).
    ///
    /// Emits all currently active landmarks (`expiry >= now`) followed by one
    /// expired predecessor landmark (or the implicit `0 0` sentinel when all
    /// non-zero landmarks are active).
    ///
    /// # Errors
    ///
    /// Fails if `now == 0` or `history` violates `PLANTS-09` §6.4.1 monotonicity.
    pub fn from_history(history: &[Landmark], now: u64) -> Result<Self, Error> {
        if now == 0 {
            return Err(Error::Invalid);
        }
        if history.is_empty() {
            return Ok(Self::empty());
        }
        let mut prev_size = 0u64;
        let mut prev_expiry = 0u64;
        for (offset, landmark) in history.iter().enumerate() {
            let expected_number = u64::try_from(offset)
                .ok()
                .and_then(|n| n.checked_add(1))
                .ok_or(Error::Invalid)?;
            if landmark.number != expected_number
                || landmark.number > MAX_LANDMARK_VALUE
                || landmark.tree_size == 0
                || landmark.tree_size > MAX_LANDMARK_VALUE
                || landmark.tree_size <= prev_size
                || landmark.expiry < prev_expiry
            {
                return Err(Error::Invalid);
            }
            prev_size = landmark.tree_size;
            prev_expiry = landmark.expiry;
        }
        let latest_landmark = history
            .last()
            .map(|landmark| landmark.number)
            .ok_or(Error::Invalid)?;
        let mut entries = Vec::new();
        let mut included_expired = false;
        for landmark in history.iter().rev() {
            entries.push(*landmark);
            if landmark.expiry < now {
                included_expired = true;
                break;
            }
        }
        if !included_expired {
            entries.push(Landmark::ZERO);
        }
        let doc = Self {
            latest_landmark,
            entries,
        };
        doc.validate(now)?;
        Ok(doc)
    }

    /// Encodes the strict `mtc-tlog@v0.2.0` text representation (LF-terminated).
    ///
    /// # Errors
    ///
    /// Fails if the document violates any `mtc-tlog@v0.2.0` invariant at `now`.
    pub fn encode(&self, now: u64) -> Result<String, Error> {
        self.validate(now)?;
        let mut out = String::new();
        let _ = writeln!(out, "{}", self.latest_landmark);
        for entry in &self.entries {
            let _ = writeln!(out, "{} {}", entry.tree_size, entry.expiry);
        }
        Ok(out)
    }

    /// Parses and strictly validates an `mtc-tlog@v0.2.0` `/landmarks` document at `now`.
    ///
    /// Rejects non-UTF-8, CR characters, missing trailing LF, extraneous whitespace,
    /// leading zeros, values `> 2^48 - 1`, more than `latest_landmark + 1` lines,
    /// non-strictly-decreasing tree sizes, increasing expiries, malformed landmark 0,
    /// and documents lacking at least one expired landmark (`expiry < now`).
    ///
    /// # Errors
    ///
    /// Fails closed on any grammar or monotonicity violation.
    pub fn parse(bytes: &[u8], now: u64) -> Result<Self, Error> {
        if now == 0 || bytes.is_empty() || bytes.len() > MAX_LANDMARKS_DOC_BYTES {
            return Err(Error::Invalid);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Invalid)?;
        if !text.ends_with('\n') || text.contains('\r') {
            return Err(Error::Invalid);
        }
        let mut lines = text.split_terminator('\n');
        let header = lines.next().ok_or(Error::Invalid)?;
        let latest_landmark = parse_canonical_u64(header)?;
        if latest_landmark > MAX_LANDMARK_VALUE {
            return Err(Error::Invalid);
        }
        let mut entries = Vec::new();
        for (offset, line) in lines.enumerate() {
            if offset >= MAX_LANDMARKS_LINES {
                return Err(Error::Invalid);
            }
            let offset_u64 = u64::try_from(offset).map_err(|_| Error::Invalid)?;
            if offset_u64 > latest_landmark {
                return Err(Error::Invalid);
            }
            let number = latest_landmark - offset_u64;
            let mut parts = line.split(' ');
            let size_str = parts.next().ok_or(Error::Invalid)?;
            let expiry_str = parts.next().ok_or(Error::Invalid)?;
            if parts.next().is_some() {
                return Err(Error::Invalid);
            }
            let tree_size = parse_canonical_u64(size_str)?;
            let expiry = parse_canonical_u64(expiry_str)?;
            entries.push(Landmark {
                number,
                tree_size,
                expiry,
            });
        }
        let doc = Self {
            latest_landmark,
            entries,
        };
        doc.validate(now)?;
        Ok(doc)
    }

    /// Returns `(landmark, prev_tree_size)` pairs for active landmarks at `now`,
    /// ordered from oldest active landmark to newest, capped at `max_active`
    /// by discarding the newest active landmarks first (`PLANTS-09` §7.4).
    #[must_use]
    pub fn active_intervals(&self, now: u64, max_active: usize) -> Vec<(Landmark, u64)> {
        if now == 0 || max_active == 0 {
            return Vec::new();
        }
        let mut active = Vec::new();
        for pair in self.entries.windows(2) {
            let current = pair[0];
            let previous = pair[1];
            if current.is_active(now) {
                active.push((current, previous.tree_size));
            } else {
                break;
            }
        }
        // `entries` is newest-first; reverse to oldest-first and discard newest beyond cap.
        active.reverse();
        if active.len() > max_active {
            active.truncate(max_active);
        }
        active
    }

    fn validate(&self, now: u64) -> Result<(), Error> {
        if now == 0 || self.latest_landmark > MAX_LANDMARK_VALUE || self.entries.is_empty() {
            return Err(Error::Invalid);
        }
        let count_minus_one = u64::try_from(self.entries.len() - 1).map_err(|_| Error::Invalid)?;
        if count_minus_one > self.latest_landmark {
            return Err(Error::Invalid);
        }
        let mut prev: Option<Landmark> = None;
        for (offset, entry) in self.entries.iter().enumerate() {
            let offset_u64 = u64::try_from(offset).map_err(|_| Error::Invalid)?;
            let expected_number = self
                .latest_landmark
                .checked_sub(offset_u64)
                .ok_or(Error::Invalid)?;
            if entry.number != expected_number || entry.tree_size > MAX_LANDMARK_VALUE {
                return Err(Error::Invalid);
            }
            if entry.number == 0 {
                if entry.tree_size != 0 || entry.expiry != 0 {
                    return Err(Error::Invalid);
                }
            } else if entry.tree_size == 0 {
                return Err(Error::Invalid);
            }
            if let Some(newer) = prev {
                if newer.tree_size <= entry.tree_size {
                    return Err(Error::Order);
                }
                if newer.expiry < entry.expiry {
                    return Err(Error::Order);
                }
            }
            prev = Some(*entry);
        }
        let oldest = self.entries.last().ok_or(Error::Invalid)?;
        if oldest.expiry >= now {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Returns the one or two non-empty covering landmark subtrees for
/// `[prev_tree_size, tree_size)` per `PLANTS-09` §§4.5.1 and 6.4.1.
///
/// # Errors
///
/// Fails if `prev_tree_size >= tree_size` or `tree_size > MAX_LANDMARK_VALUE`.
pub fn landmark_subtrees(prev_tree_size: u64, tree_size: u64) -> Result<Vec<Subtree>, Error> {
    if prev_tree_size >= tree_size || tree_size > MAX_LANDMARK_VALUE {
        return Err(Error::Invalid);
    }
    let (left, right) = Subtree::split_interval(prev_tree_size, tree_size)?;
    let mut subtrees = Vec::with_capacity(2);
    if left.lo() < left.hi() {
        subtrees.push(left);
    }
    if right.lo() < right.hi() {
        subtrees.push(right);
    }
    if subtrees.is_empty() {
        return Err(Error::Invalid);
    }
    Ok(subtrees)
}

/// Selects the unique landmark subtree of `[prev_tree_size, tree_size)` that
/// contains `index` (`PLANTS-09` §6.4.4 step 3).
///
/// # Errors
///
/// Fails if `index` is outside `[prev_tree_size, tree_size)` or the interval is invalid.
pub fn covering_landmark_subtree(
    prev_tree_size: u64,
    tree_size: u64,
    index: u64,
) -> Result<Subtree, Error> {
    if index < prev_tree_size || index >= tree_size || tree_size > MAX_LANDMARK_VALUE {
        return Err(Error::Proof);
    }
    let (left, right) = Subtree::split_interval(prev_tree_size, tree_size)?;
    if left.lo() < left.hi() && left.contains(index) {
        Ok(left)
    } else if right.lo() < right.hi() && right.contains(index) {
        Ok(right)
    } else {
        Err(Error::Proof)
    }
}

fn parse_canonical_u64(text: &str) -> Result<u64, Error> {
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(Error::Invalid);
    }
    text.parse().map_err(|_| Error::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_document_matches_mtc_tlog_spec() -> Result<(), Error> {
        let doc = LandmarkDocument::empty();
        let encoded = doc.encode(1_700_000_000)?;
        assert_eq!(encoded, "0\n0 0\n");
        let parsed = LandmarkDocument::parse(encoded.as_bytes(), 1_700_000_000)?;
        assert_eq!(parsed, doc);
        assert!(
            parsed
                .active_intervals(1_700_000_000, CQRP_MAX_ACTIVE_LANDMARKS)
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn mtc_tlog_spec_examples_round_trip() -> Result<(), Error> {
        let now = 1_700_000_000;
        let example1 = "\
42
1234567 1700009800
1230000 1700006200
1225000 1700002600
1220000 1699999000
";
        let doc1 = LandmarkDocument::parse(example1.as_bytes(), now)?;
        assert_eq!(doc1.latest_landmark, 42);
        assert_eq!(doc1.entries.len(), 4);
        assert_eq!(doc1.encode(now)?, example1);
        let active1 = doc1.active_intervals(now, CQRP_MAX_ACTIVE_LANDMARKS);
        assert_eq!(active1.len(), 3);
        // Oldest active first: 40 (prev=1220000), 41 (prev=1225000), 42 (prev=1230000).
        assert_eq!(active1[0].0.number, 40);
        assert_eq!(active1[0].1, 1_220_000);
        assert_eq!(active1[1].0.number, 41);
        assert_eq!(active1[1].1, 1_225_000);
        assert_eq!(active1[2].0.number, 42);
        assert_eq!(active1[2].1, 1_230_000);
        // Cap discards newest active landmarks first (PLANTS-09 §7.4).
        let capped = doc1.active_intervals(now, 2);
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[0].0.number, 40);
        assert_eq!(capped[1].0.number, 41);

        let example2 = "\
3
1234567 1700009800
1230000 1700006200
1225000 1700002600
0 0
";
        let doc2 = LandmarkDocument::parse(example2.as_bytes(), now)?;
        assert_eq!(doc2.encode(now)?, example2);
        let active2 = doc2.active_intervals(now, CQRP_MAX_ACTIVE_LANDMARKS);
        assert_eq!(active2.len(), 3);
        assert_eq!(active2[0].0.number, 1);
        assert_eq!(active2[0].1, 0);
        Ok(())
    }

    #[test]
    fn from_history_emits_sentinel_expired_tail_and_all_expired() -> Result<(), Error> {
        let now = 1_700_000_000;
        let all_active = vec![
            Landmark {
                number: 1,
                tree_size: 10,
                expiry: now + 100,
            },
            Landmark {
                number: 2,
                tree_size: 20,
                expiry: now + 100,
            },
        ];
        let doc = LandmarkDocument::from_history(&all_active, now)?;
        assert_eq!(
            doc.encode(now)?,
            format!("2\n20 {}\n10 {}\n0 0\n", now + 100, now + 100)
        );

        let mixed = vec![
            Landmark {
                number: 1,
                tree_size: 5,
                expiry: now - 100,
            },
            Landmark {
                number: 2,
                tree_size: 10,
                expiry: now - 10,
            },
            Landmark {
                number: 3,
                tree_size: 20,
                expiry: now + 50,
            },
        ];
        let doc = LandmarkDocument::from_history(&mixed, now)?;
        assert_eq!(
            doc.encode(now)?,
            format!("3\n20 {}\n10 {}\n", now + 50, now - 10)
        );

        // When every allocated landmark has expired, emit only the latest landmark.
        let all_expired = vec![
            Landmark {
                number: 1,
                tree_size: 5,
                expiry: now - 100,
            },
            Landmark {
                number: 2,
                tree_size: 10,
                expiry: now - 10,
            },
        ];
        let doc = LandmarkDocument::from_history(&all_expired, now)?;
        assert_eq!(doc.encode(now)?, format!("2\n10 {}\n", now - 10));
        assert!(
            doc.active_intervals(now, CQRP_MAX_ACTIVE_LANDMARKS)
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_mtc_tlog_documents() {
        let now = 1_700_000_000;
        // Missing expired landmark.
        assert!(LandmarkDocument::parse(b"1\n10 1700001000\n", now).is_err());
        // Duplicate tree sizes violate strict monotonicity.
        assert!(LandmarkDocument::parse(b"2\n10 1700001000\n10 1700000500\n0 0\n", now).is_err());
        // Increasing expiry violates weak monotonicity.
        assert!(LandmarkDocument::parse(b"2\n20 1700000500\n10 1700001000\n0 0\n", now).is_err());
        // More than latest_landmark + 1 lines.
        assert!(LandmarkDocument::parse(b"1\n20 1700001000\n10 1700000500\n0 0\n", now).is_err());
        // Non-zero landmark 0.
        assert!(LandmarkDocument::parse(b"0\n1 0\n", now).is_err());
        assert!(LandmarkDocument::parse(b"0\n0 1\n", now).is_err());
        // Extraneous whitespace, CRLF, missing trailing LF, leading zeros.
        assert!(LandmarkDocument::parse(b"0\r\n0 0\r\n", now).is_err());
        assert!(LandmarkDocument::parse(b"0\n0 0", now).is_err());
        assert!(LandmarkDocument::parse(b"0\n0  0\n", now).is_err());
        assert!(LandmarkDocument::parse(b"01\n1 1700001000\n0 0\n", now).is_err());
        // Tree size > 2^48 - 1.
        let overflow = format!("1\n{} 1700001000\n0 0\n", 1u64 << 48);
        assert!(LandmarkDocument::parse(overflow.as_bytes(), now).is_err());
    }

    #[test]
    fn landmark_subtree_selection_matches_plants_figure_10() -> Result<(), Error> {
        let subtrees = landmark_subtrees(5, 13)?;
        assert_eq!(subtrees.len(), 2);
        assert_eq!((subtrees[0].lo(), subtrees[0].hi()), (4, 8));
        assert_eq!((subtrees[1].lo(), subtrees[1].hi()), (8, 13));
        for index in 5..8 {
            let sub = covering_landmark_subtree(5, 13, index)?;
            assert_eq!((sub.lo(), sub.hi()), (4, 8));
        }
        for index in 8..13 {
            let sub = covering_landmark_subtree(5, 13, index)?;
            assert_eq!((sub.lo(), sub.hi()), (8, 13));
        }
        assert!(covering_landmark_subtree(5, 13, 4).is_err());
        assert!(covering_landmark_subtree(5, 13, 13).is_err());

        // Single-entry interval yields only one non-empty subtree.
        let single = landmark_subtrees(0, 1)?;
        assert_eq!(single.len(), 1);
        assert_eq!((single[0].lo(), single[0].hi()), (0, 1));
        Ok(())
    }
}
