//! Contract between the Arkavo registration authority (RA) and certificate
//! authority (CA).
//!
//! The RA calls the CA's restricted API (`/v1/issue`, `/v1/issue/status`).
//! Every request body is a tagged COSE_Sign1 ([`envelope`])
//! signed with the client's ML-DSA-87 service-identity key (RFC 9052, COSE alg
//! −50 per RFC 9964), over a JSON [`envelope::Claims`] payload. Transport is TLS
//! 1.3 restricted to hybrid/PQ key exchange ([`pqtls`]).
//!
//! The types in [`types`] deliberately contain no ACME concepts: no accounts,
//! orders, authorizations, challenge tokens or key authorizations. The CA
//! receives a PKCS#10 CSR, the identifiers the RA validated, and how and when it
//! validated them. It enforces its own policy independently.

pub mod envelope;
pub mod keys;
pub mod landmarks;
pub mod pqtls;
pub mod types;

pub use envelope::{
    Claims, EnvelopeError, Operation, ReplayGuard, VerifiedRequest, VerifierPolicy,
};
pub use keys::{KeyError, MlDsaKey, MlDsaLevel, MlDsaPublicKey};
pub use landmarks::{
    LANDMARKS_AAD_PREFIX, LANDMARKS_COSE_CONTENT_TYPE, MAX_LANDMARKS_COSE_BYTES, landmarks_aad,
    sign_landmarks, sign_landmarks_with, verify_landmarks,
};
pub use types::*;
