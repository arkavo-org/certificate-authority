//! Arkavo certificate authority. Signing keys stay behind [`signer::Signer`].

pub mod http;
pub mod log;
pub mod mirror;
pub mod policy;
pub mod signer;

pub use http::{public_router, restricted_router};
pub use mirror::{MIRROR_COSIGNER_NAME, MirrorError, publish};

pub use log::{
    Appended, COSIGNER_NAME, Checkpoint, Inclusion, IssuanceLog, LOG_NUMBER, LOG_ORIGIN, LogError,
    SignedSubtree,
};
pub use policy::{Client, IssuanceRecord, IssueError, Issuer, LoggedIssuance};
pub use signer::{Signer, SignerError, SignerRole, SoftwareSigner, require_distinct_spkis};

mod store;
mod tiles;
