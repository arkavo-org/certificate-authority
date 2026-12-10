//! Errors while reading a trust bundle.

/// A trust bundle could not be accepted.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bundle failed a structural or policy check.
    #[error("trust bundle: {0}")]
    Bundle(&'static str),
    /// A Merkle Tree Certificate structure was rejected.
    #[error(transparent)]
    Mtc(#[from] mtc::Error),
    /// ASN.1 decoding or encoding failed.
    #[error(transparent)]
    Der(#[from] der::Error),
    /// `bundle.json` was not the expected JSON object.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
