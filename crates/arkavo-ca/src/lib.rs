//! Arkavo certificate authority. Signing keys stay behind [`signer::Signer`].

pub mod caa;
pub mod config;
pub mod fs_guard;
pub mod http;
pub mod hwm;
mod hwm_dynamodb;
pub mod identity;
pub mod log;
pub mod metrics;
pub mod mirror;
pub mod policy;
pub mod signer;
mod signer_aws_kms;
mod signer_envelope;
mod signer_pkcs11;

pub use config::{CaFileConfig, ConfigError, RaClientFileConfig};
pub use fs_guard::{
    FileGuardError, FileGuardPolicy, check_hardened_file, check_hardened_file_with_policy,
    check_hardened_library, check_parent_directory,
};
pub use http::{
    CaHttp, CaHttpConfig, CaHttpError, CaaConfig, ConnectionLimits, MAX_ADMIN_CONNECTIONS,
    MAX_PUBLIC_CONNECTIONS, MAX_PUBLIC_CONNECTIONS_PER_ADDRESS,
    MAX_PUBLIC_CONNECTIONS_PER_ADDRESS_WHEN_BUSY, MAX_RESTRICTED_CONNECTIONS, PublicTrustArtifacts,
    RaClientRegistration, admin_router, public_router, restricted_router, serve_http_until,
    serve_tls, serve_tls_until, serve_tls_until_with_drain, serve_tls_with_limits,
};
pub use hwm::{
    CommandHighWaterMarkStore, DEFAULT_HWM_COMMAND_TIMEOUT, FileHighWaterMarkStore, HighWaterMark,
    HighWaterMarkStore, HwmCommandConfig, HwmError, InMemoryHighWaterMarkStore,
};
pub use hwm_dynamodb::{DynamoDbHwmConfig, DynamoDbHwmStore};
pub use identity::{
    CaIdentity, DEFAULT_CA_TRUST_ANCHOR_ID, DEFAULT_LOG_NUMBER, DEFAULT_MIRROR_TRUST_ANCHOR_ID,
    DOCUMENTATION_PEN, IdentityError, MAX_LOG_NUMBER, MIN_LOG_NUMBER,
};
pub use metrics::{CaMetrics, GaugeSnapshot, PROMETHEUS_CONTENT_TYPE};
pub use mirror::{
    MIRROR_COSIGNER_NAME, MirrorCheckpoint, MirrorError, MirrorStartupCheck,
    parse_verified_mirror_checkpoint, publish, publish_landmarks, recover_tail_from_mirror,
};

pub use caa::{CaaResolver, CaaVerdict, CaaVerdicts, DnsCaaResolver, MapCaaResolver};
pub use log::{
    AllocatedLandmark, Appended, COSIGNER_NAME, Checkpoint, Inclusion, IssuanceLog, LOG_NUMBER,
    LOG_ORIGIN, LandmarkInclusion, LogError, SignedSubtree,
};
pub use policy::{
    Client, IssuanceRecord, IssueError, Issuer, LandmarkState, LoggedIssuance, ValidationMethod,
    namespace_bypasses_caa, namespace_is_private, namespace_is_test, require_production_hwm,
    validate_issuer_domain, validate_namespace_suffix, validate_namespace_suffix_with_private,
};
pub use signer::{
    AwsKmsConfig, AwsKmsSigner, CommandKmsUnwrapper, EnvelopeSealedSigner, FileKekUnwrapper,
    KeyUnwrapper, KmsEnvelopeConfig, MockPkcs11Session, Pkcs11Config, Pkcs11Session, Pkcs11Signer,
    SealedKeyEnvelope, Signer, SignerBackend, SignerConfig, SignerError, SignerRole,
    SoftwareSigner, WrapMetadata, kms_key_spec_for_level, open_signer, require_distinct_spkis,
    seal_key_with_kms_dek, seal_key_with_passphrase, unwrap_dek_with_kek, wrap_dek_with_kek,
    write_envelope_file,
};

mod store;
mod tiles;
