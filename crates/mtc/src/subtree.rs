//! Serial packing and subtree inclusion, delegated to `tlog_core`.

use tlog_core::{Subtree, evaluate_subtree_inclusion_proof};

use crate::Error;
use crate::proof::MtcProof;

/// Smallest subscriber serial: log 1, index 0.
pub const MIN_SERIAL: u64 = 1u64 << 48;

/// Maximum zero-based entry index in a single issuance log (PLANTS §5.2: at
/// most `2^48 - 1` entries, so `end = index + 1 <= 2^48 - 1` fits in `uint48`).
pub const MAX_LOG_INDEX: u64 = (1u64 << 48) - 2;

/// Inclusive upper serial bound asserted in the default `MTCCertificationAuthority`
/// extension (covering logs 1..=5; per PLANTS-09 §5.2 each log holds at most `2^48 - 1`
/// entries indexed `0..=MAX_LOG_INDEX`).
pub const MAX_SERIAL: u64 = (5u64 << 48) | ((1u64 << 48) - 1);

/// `(log_number << 48) | index`.
///
/// # Errors
///
/// Fails when `log_number` is 0 or `index` exceeds [`MAX_LOG_INDEX`].
pub fn pack_serial(log_number: u16, index: u64) -> Result<u64, Error> {
    if log_number == 0 || index > MAX_LOG_INDEX {
        return Err(Error::Serial);
    }
    Ok((u64::from(log_number) << 48) | index)
}

/// Inverse of [`pack_serial`].
///
/// # Errors
///
/// Fails when the high 16 bits are 0.
pub fn unpack_serial(serial: u64) -> Result<(u16, u64), Error> {
    let log_number = u16::try_from(serial >> 48).map_err(|_| Error::Serial)?;
    let index = serial & (MIN_SERIAL - 1);
    if pack_serial(log_number, index)? != serial {
        return Err(Error::Serial);
    }
    Ok((log_number, index))
}

/// Evaluate `proof` for `leaf` at `index`, returning the derived subtree hash.
///
/// # Errors
///
/// Fails when `[start, end)` is not a subtree or the proof does not match the leaf.
pub fn evaluate_inclusion(
    proof: &MtcProof,
    index: u64,
    leaf: tlog_core::Hash,
) -> Result<tlog_core::Hash, Error> {
    let subtree = Subtree::new(proof.start, proof.end)?;
    Ok(evaluate_subtree_inclusion_proof(
        &proof.inclusion_proof,
        &subtree,
        index,
        leaf,
    )?)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::digest::{Context, SHA256};
    use tlog_core::{
        HASH_SIZE, Hash, HashReader, Subtree, TlogError, record_hash, stored_hashes,
        subtree_consistency_proof, subtree_hash, subtree_inclusion_proof, tree_hash,
        verify_subtree_consistency_proof, verify_subtree_inclusion_proof,
    };

    use super::*;

    struct Storage {
        hashes: Vec<Hash>,
    }

    impl HashReader for Storage {
        fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
            let mut out = Vec::with_capacity(indexes.len());
            for index in indexes {
                let slot = usize::try_from(*index).map_err(|_| TlogError::BadMath)?;
                let hash = self
                    .hashes
                    .get(slot)
                    .copied()
                    .ok_or(TlogError::IndexesNotInTree)?;
                out.push(hash);
            }
            Ok(out)
        }
    }

    fn leaf_byte(index: u64) -> Result<[u8; 1], Error> {
        let byte = u8::try_from(index).map_err(|_| Error::Invalid)?;
        Ok([byte])
    }

    /// Appendix C leaves are the single byte `d[i] = i`, hashed by `record_hash`.
    fn build_vector_tree(count: u64) -> Result<(Storage, Vec<Hash>), Error> {
        let mut storage = Storage { hashes: Vec::new() };
        let mut leaves = Vec::new();
        for index in 0..count {
            let data = leaf_byte(index)?;
            leaves.push(record_hash(&data));
            let hashes = stored_hashes(index, &data, &storage)?;
            storage.hashes.extend(hashes);
        }
        Ok((storage, leaves))
    }

    fn update_hash_hex(hasher: &mut Context, hash: Hash) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in hash.0 {
            hasher.update(&[HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0x0f)]]);
        }
    }

    fn hex_digest(hasher: Context) -> String {
        let mut out = String::with_capacity(HASH_SIZE * 2);
        for &byte in hasher.finish().as_ref() {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }

    fn index_usize(index: u64) -> Result<usize, Error> {
        usize::try_from(index).map_err(|_| Error::Invalid)
    }

    #[test]
    fn serial_round_trip() -> Result<(), Error> {
        assert_eq!(pack_serial(1, 0)?, MIN_SERIAL);
        assert_eq!(pack_serial(1, 0)?, 0x1_0000_0000_0000);
        assert_eq!(unpack_serial(MIN_SERIAL)?, (1, 0));
        assert_eq!(pack_serial(5, MAX_LOG_INDEX)?, MAX_SERIAL - 1);
        assert!(pack_serial(1, MIN_SERIAL - 1).is_err());
        assert!(pack_serial(0, 0).is_err());
        assert!(pack_serial(1, MIN_SERIAL).is_err());
        assert!(unpack_serial(0).is_err());
        assert!(unpack_serial(MAX_SERIAL).is_err());
        Ok(())
    }

    #[test]
    fn appendix_c_subtree_hashes() -> Result<(), Error> {
        const MAX: u64 = 130;
        let (storage, _) = build_vector_tree(MAX)?;
        let mut hasher = Context::new(&SHA256);
        for end in 0..=MAX {
            for start in 0..=end {
                let Ok(subtree) = Subtree::new(start, end) else {
                    continue;
                };
                hasher.update(format!("[{start}, {end}) ").as_bytes());
                update_hash_hex(&mut hasher, subtree_hash(&subtree, &storage)?);
                hasher.update(b"\n");
            }
        }
        assert_eq!(
            hex_digest(hasher),
            "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81"
        );
        Ok(())
    }

    #[test]
    fn appendix_c_inclusion_proofs() -> Result<(), Error> {
        const MAX: u64 = 130;
        let (storage, leaves) = build_vector_tree(MAX)?;
        let mut hasher = Context::new(&SHA256);
        for end in 0..=MAX {
            for start in 0..=end {
                let Ok(subtree) = Subtree::new(start, end) else {
                    continue;
                };
                let root = subtree_hash(&subtree, &storage)?;
                for index in start..end {
                    let proof = subtree_inclusion_proof(&subtree, index, &storage)?;
                    let leaf = leaves[index_usize(index)?];
                    assert!(
                        evaluate_subtree_inclusion_proof(&proof, &subtree, index, leaf)? == root
                    );
                    if !proof.is_empty() {
                        let truncated = proof[..proof.len() - 1].to_vec();
                        assert!(
                            verify_subtree_inclusion_proof(&truncated, &subtree, root, index, leaf)
                                .is_err()
                        );
                    }
                    let mut extended = proof.clone();
                    extended.push(Hash::default());
                    assert!(
                        verify_subtree_inclusion_proof(&extended, &subtree, root, index, leaf)
                            .is_err()
                    );
                    hasher.update(format!("{index} [{start}, {end})").as_bytes());
                    for hash in proof {
                        hasher.update(b" ");
                        update_hash_hex(&mut hasher, hash);
                    }
                    hasher.update(b"\n");
                }
            }
        }
        assert_eq!(
            hex_digest(hasher),
            "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f"
        );
        Ok(())
    }

    #[test]
    fn appendix_c_consistency_and_covering() -> Result<(), Error> {
        const MAX: u64 = 130;
        let (storage, _) = build_vector_tree(MAX)?;
        let mut consistency = Context::new(&SHA256);
        for tree_size in 0..=MAX {
            let root = tree_hash(tree_size, &storage)?;
            for end in 0..=tree_size {
                for start in 0..=end {
                    let Ok(subtree) = Subtree::new(start, end) else {
                        continue;
                    };
                    let sub_hash = subtree_hash(&subtree, &storage)?;
                    let proof = subtree_consistency_proof(tree_size, &subtree, &storage)?;
                    verify_subtree_consistency_proof(&proof, tree_size, root, &subtree, sub_hash)?;
                    consistency.update(format!("[{start}, {end}) {tree_size}").as_bytes());
                    for hash in proof {
                        consistency.update(b" ");
                        update_hash_hex(&mut consistency, hash);
                    }
                    consistency.update(b"\n");
                }
            }
        }
        assert_eq!(
            hex_digest(consistency),
            "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74"
        );

        let mut covering = Context::new(&SHA256);
        for end in 0..=MAX {
            for start in 0..=end {
                let (left, right) = Subtree::split_interval(start, end)?;
                covering.update(
                    format!(
                        "[{}, {}) [{}, {})\n",
                        left.lo(),
                        left.hi(),
                        right.lo(),
                        right.hi()
                    )
                    .as_bytes(),
                );
            }
        }
        assert_eq!(
            hex_digest(covering),
            "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0"
        );
        Ok(())
    }
}
