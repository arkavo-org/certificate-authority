//! Merkle Tree Certificate encode and decode (draft-ietf-plants-merkle-tree-certs-09).

mod alg;
mod cert;
mod derutil;
mod error;
mod landmarks;
mod log;
mod proof;
mod relative_oid;
mod subtree;
mod tbs;
mod tls;
mod trust_anchor;

pub use alg::{
    ID_ALG_MTC_PROOF, ID_ALG_UNSIGNED, ID_CABF_DV, ID_MTC_TLOG_PREFIX_URLS, ID_PE_MTC_CA_SHA256,
    ID_RDNA_TRUST_ANCHOR_ID, ID_RDNA_UNSIGNED, MlDsaLevel, TLS_EXT_TRUST_ANCHORS,
    TLS_SCHEME_ML_DSA_44, TLS_SCHEME_ML_DSA_65, TLS_SCHEME_ML_DSA_87, absent_parameters,
    ml_dsa_spki, require_ml_dsa, spki_sha256,
};
pub use cert::{
    CaCertificate, SubscriberCertificate, authority_key_identifier, parse_prefix_urls,
    subscriber_extensions, subscriber_extensions_with_aki,
};
pub use error::Error;
pub use landmarks::{
    CQRP_MAX_ACTIVE_LANDMARKS, LANDMARKS_CONTENT_TYPE, Landmark, LandmarkDocument,
    MAX_LANDMARK_VALUE, covering_landmark_subtree, landmark_subtrees,
};
pub use log::{MAX_ENTRY_LEN, MtcLogEntry, MtcLogEntryBody, MtcLogEntryExtension};
pub use proof::{Cosignature, MtcProof};
pub use relative_oid::RelativeOid;
pub use subtree::{
    MAX_LOG_INDEX, MAX_SERIAL, MIN_SERIAL, evaluate_inclusion, pack_serial, unpack_serial,
};
pub use tbs::TbsCertificateLogEntry;
pub use trust_anchor::{MAX_TRUST_ANCHOR_LEN, TrustAnchorId};
