//! Arkavo certificate authority. Signing keys stay behind [`signer::Signer`].

pub mod caa;
pub mod http;
pub mod log;
pub mod mirror;
pub mod policy;
pub mod signer;

pub use http::{public_router, restricted_router};
pub use mirror::{MIRROR_COSIGNER_NAME, MirrorError, publish, publish_landmarks};

pub use caa::{CaaResolver, CaaVerdict, CaaVerdicts, DnsCaaResolver, MapCaaResolver};
pub use log::{
    AllocatedLandmark, Appended, COSIGNER_NAME, Checkpoint, Inclusion, IssuanceLog, LOG_NUMBER,
    LOG_ORIGIN, LandmarkInclusion, LogError, SignedSubtree,
};
pub use policy::{
    Client, IssuanceRecord, IssueError, Issuer, LandmarkState, LoggedIssuance, ValidationMethod,
};
pub use signer::{Signer, SignerError, SignerRole, SoftwareSigner, require_distinct_spkis};

mod store;
mod tiles;
