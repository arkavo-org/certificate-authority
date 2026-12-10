use thiserror::Error;

/// Failures while encoding or decoding Merkle Tree Certificate structures.
#[derive(Debug, Error)]
pub enum Error {
    /// The input ended before a length-prefixed field was complete.
    #[error("truncated encoding")]
    Truncated,
    /// Bytes remain after a value that must consume its input.
    #[error("trailing bytes")]
    Trailing,
    /// A length, integer, or relative OID is not the shortest DER or base-128 form.
    #[error("non-canonical encoding")]
    NonCanonical,
    /// Extensions or cosigner ids are not in the required order.
    #[error("values out of order")]
    Order,
    /// An extension type or cosigner id is repeated.
    #[error("duplicate value")]
    Duplicate,
    /// A critical extension is not part of the profile this decoder accepts.
    #[error("unknown critical data")]
    UnknownCritical,
    /// An [`MTCLogEntry`](crate::MtcLogEntry) is larger than 65535 bytes.
    #[error("log entry exceeds 65535 bytes")]
    EntryTooLarge,
    /// A trust anchor id is empty, longer than 32 bytes, or not a relative OID.
    #[error("invalid trust anchor id")]
    TrustAnchor,
    /// A serial is zero, wider than 64 bits, or not `(log << 48) | index`.
    #[error("invalid serial")]
    Serial,
    /// An [`MTCProof`](crate::MtcProof) is structurally invalid.
    #[error("invalid proof")]
    Proof,
    /// A certificate does not match the subscriber or CA profile.
    #[error("invalid certificate")]
    Certificate,
    /// An algorithm identifier is not one of the profile's ML-DSA encodings.
    #[error("unsupported algorithm")]
    Algorithm,
    /// A schema constraint failed and no more specific variant applies.
    #[error("invalid encoding")]
    Invalid,
    /// ASN.1/DER failure, including non-canonical lengths rejected by the decoder.
    #[error(transparent)]
    Der(#[from] der::Error),
    /// `tlog_core` rejected a subtree or proof.
    #[error(transparent)]
    Tlog(#[from] tlog_core::TlogError),
}
