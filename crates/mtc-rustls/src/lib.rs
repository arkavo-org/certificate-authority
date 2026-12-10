//! Relying-party verification of Merkle Tree Certificates for rustls.
//!
//! [`MtcServerVerifier`] checks a subscriber certificate against a pinned
//! `bundle.json`. It does not use WebPKI and it does not treat `id-alg-unsigned`
//! as a signature.

mod bundle;
mod client;
mod error;
mod verify;

pub use bundle::{TRUST_BUNDLE_AAD, TrustedSubtree};
pub use client::client_config;
pub use error::Error;
pub use verify::MtcServerVerifier;

#[cfg(test)]
mod tests;
