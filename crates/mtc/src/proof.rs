//! `MTCProof` in the TLS presentation of PLANTS §6.2.

use std::cmp::Ordering;

use crate::Error;
use crate::log::{MtcLogEntryExtension, decode_extensions, encode_extensions};
use crate::tls::{Cursor, push_u48, push_vec_u16, push_vec_u24};
use crate::trust_anchor::TrustAnchorId;

/// One subtree cosignature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cosignature {
    /// Cosigner trust anchor id, length prefix excluded from the ordering.
    pub cosigner_id: TrustAnchorId,
    /// Signature bytes.
    pub signature: Vec<u8>,
}

/// Standalone proof carried in `signatureValue`.
///
/// `Hash` is not `Eq`, so this type is not either.
#[derive(Clone, Debug, PartialEq)]
pub struct MtcProof {
    /// Log-entry extensions, copied from the certified entry.
    pub extensions: Vec<MtcLogEntryExtension>,
    /// Subtree start index.
    pub start: u64,
    /// Subtree end index, exclusive.
    pub end: u64,
    /// Concatenated SHA-256 inclusion-proof hashes.
    pub inclusion_proof: Vec<tlog_core::Hash>,
    /// Cosignatures, shorter ids first, then lexicographic.
    pub signatures: Vec<Cosignature>,
}

impl MtcProof {
    /// Encode the draft-09 structure, including the extensions vector.
    ///
    /// # Errors
    ///
    /// Fails when a field does not fit, `start` exceeds `end`, or cosignatures are unordered.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.start > self.end {
            return Err(Error::Proof);
        }
        check_cosigner_order(&self.signatures)?;
        let mut out = Vec::new();
        encode_extensions(&mut out, &self.extensions)?;
        push_u48(&mut out, self.start)?;
        push_u48(&mut out, self.end)?;
        let mut proof = Vec::with_capacity(
            self.inclusion_proof
                .len()
                .saturating_mul(tlog_core::HASH_SIZE),
        );
        for hash in &self.inclusion_proof {
            proof.extend_from_slice(&hash.0);
        }
        push_limited(&mut out, &proof)?;
        let mut signatures = Vec::new();
        for cosignature in &self.signatures {
            let id = cosignature.cosigner_id.contents();
            let len = u8::try_from(id.len()).map_err(|_| Error::TrustAnchor)?;
            if len == 0 {
                return Err(Error::TrustAnchor);
            }
            signatures.push(len);
            signatures.extend_from_slice(id);
            push_limited(&mut signatures, &cosignature.signature)?;
        }
        push_vec_u24(&mut out, &signatures)?;
        Ok(out)
    }

    /// Decode a draft-09 proof. A proof with no extensions vector does not parse.
    ///
    /// # Errors
    ///
    /// Fails on trailing bytes, a non-multiple-of-32 inclusion proof, `start > end`,
    /// duplicate or reordered cosigner ids, or a truncated length.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut cursor = Cursor::new(bytes);
        let extensions = decode_extensions(cursor.vec_u16()?)?;
        let start = cursor.u48()?;
        let end = cursor.u48()?;
        if start > end {
            return Err(Error::Proof);
        }
        let proof_bytes = cursor.vec_u16()?;
        if proof_bytes.len() % tlog_core::HASH_SIZE != 0 {
            return Err(Error::Proof);
        }
        let mut inclusion_proof = Vec::with_capacity(proof_bytes.len() / tlog_core::HASH_SIZE);
        for chunk in proof_bytes.chunks(tlog_core::HASH_SIZE) {
            let mut hash = [0u8; tlog_core::HASH_SIZE];
            hash.copy_from_slice(chunk);
            inclusion_proof.push(tlog_core::Hash(hash));
        }
        let signatures = decode_cosignatures(cursor.vec_u24()?)?;
        cursor.finish()?;
        let proof = Self {
            extensions,
            start,
            end,
            inclusion_proof,
            signatures,
        };
        check_cosigner_order(&proof.signatures)?;
        Ok(proof)
    }
}

fn push_limited(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > usize::from(u16::MAX) {
        return Err(Error::Proof);
    }
    push_vec_u16(out, bytes).map_err(|_| Error::Proof)
}

fn id_order(left: &[u8], right: &[u8]) -> Ordering {
    left.len().cmp(&right.len()).then(left.cmp(right))
}

fn check_cosigner_order(signatures: &[Cosignature]) -> Result<(), Error> {
    for pair in signatures.windows(2) {
        match id_order(
            pair[0].cosigner_id.contents(),
            pair[1].cosigner_id.contents(),
        ) {
            Ordering::Less => {}
            Ordering::Equal => return Err(Error::Duplicate),
            Ordering::Greater => return Err(Error::Order),
        }
    }
    Ok(())
}

fn decode_cosignatures(bytes: &[u8]) -> Result<Vec<Cosignature>, Error> {
    let mut cursor = Cursor::new(bytes);
    let mut signatures = Vec::new();
    while !cursor.is_empty() {
        let len = usize::from(cursor.u8()?);
        if len == 0 || len > crate::trust_anchor::MAX_TRUST_ANCHOR_LEN {
            return Err(Error::TrustAnchor);
        }
        let cosigner_id = TrustAnchorId::from_contents(cursor.take(len)?)?;
        let signature = cursor.vec_u16()?.to_vec();
        signatures.push(Cosignature {
            cosigner_id,
            signature,
        });
    }
    Ok(signatures)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(text: &str) -> Result<TrustAnchorId, Error> {
        TrustAnchorId::from_dotted(text)
    }

    fn cosign(text: &str, signature: u8) -> Result<Cosignature, Error> {
        Ok(Cosignature {
            cosigner_id: id(text)?,
            signature: vec![signature],
        })
    }

    fn proof(signatures: Vec<Cosignature>) -> MtcProof {
        MtcProof {
            extensions: Vec::new(),
            start: 0,
            end: 1,
            inclusion_proof: Vec::new(),
            signatures,
        }
    }

    #[test]
    fn ordered_round_trip() -> Result<(), Error> {
        let value = proof(vec![
            cosign("32473.1", 0x01)?,
            cosign("32473.1001", 0x02)?,
            cosign("32473.1002", 0x03)?,
        ]);
        let encoded = value.encode()?;
        assert_eq!(encoded[0], 0x00);
        let parsed = MtcProof::decode(&encoded)?;
        assert_eq!(parsed, value);
        let mut trailing = encoded;
        trailing.push(0xff);
        assert!(matches!(MtcProof::decode(&trailing), Err(Error::Trailing)));
        Ok(())
    }

    #[test]
    fn reorder_and_duplicate_are_rejected() -> Result<(), Error> {
        let swapped = proof(vec![
            cosign("32473.1002", 0x02)?,
            cosign("32473.1001", 0x01)?,
        ]);
        assert!(matches!(swapped.encode(), Err(Error::Order)));
        let duplicate = proof(vec![
            cosign("32473.1001", 0x01)?,
            cosign("32473.1001", 0x02)?,
        ]);
        assert!(matches!(duplicate.encode(), Err(Error::Duplicate)));

        let first = cosign("32473.1001", 0x01)?;
        let second = cosign("32473.1002", 0x02)?;
        let good = proof(vec![first.clone(), second.clone()]);
        let encoded = good.encode()?;
        let mut bad = encoded.clone();
        let sig_at = bad.len() - 18;
        bad.copy_within(sig_at..sig_at + 9, sig_at + 9);
        bad[sig_at..sig_at + 9].copy_from_slice(&encoded[sig_at + 9..sig_at + 18]);
        assert!(matches!(MtcProof::decode(&bad), Err(Error::Order)));

        let mut dup = encoded.clone();
        dup[sig_at + 9..sig_at + 18].copy_from_slice(&encoded[sig_at..sig_at + 9]);
        assert!(matches!(MtcProof::decode(&dup), Err(Error::Duplicate)));
        Ok(())
    }

    #[test]
    fn draft05_shape_and_bad_lengths_fail() -> Result<(), Error> {
        let draft05 = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(MtcProof::decode(&draft05).is_err());
        assert!(proof_with_inclusion_len(1)?.is_err());
        assert!(proof_with_inclusion_len(32)?.is_ok());
        let mut backwards = vec![0x00, 0x00];
        backwards.extend_from_slice(&2u64.to_be_bytes()[2..]);
        backwards.extend_from_slice(&1u64.to_be_bytes()[2..]);
        backwards.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]);
        assert!(matches!(MtcProof::decode(&backwards), Err(Error::Proof)));
        let mut wide = proof(Vec::new());
        wide.start = (1u64 << 48) - 1;
        wide.end = 1u64 << 48;
        assert!(matches!(wide.encode(), Err(Error::Proof)));
        Ok(())
    }

    fn proof_with_inclusion_len(len: usize) -> Result<Result<MtcProof, Error>, Error> {
        let mut bytes = vec![0x00, 0x00];
        bytes.extend_from_slice(&[0x00; 6]);
        bytes.extend_from_slice(&1u64.to_be_bytes()[2..]);
        let proof_len = u16::try_from(len).map_err(|_| Error::Proof)?;
        bytes.extend_from_slice(&proof_len.to_be_bytes());
        bytes.extend(std::iter::repeat_n(0u8, len));
        bytes.extend_from_slice(&[0x00, 0x00, 0x00]);
        Ok(MtcProof::decode(&bytes))
    }
}
